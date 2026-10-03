package transfer_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// captured carries a transfer to CONSENT_CAPTURED: the holder has confirmed
// the consent and is being asked to prove they are the holder.
func (w world) captured(t *testing.T, person string, ask ...func(*transfer.RequestInput)) (transfer.Session, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	sess, transferID := w.toConsent(t, person, ask...)
	view, err := w.svc.Consent(ctx, w.holder(t, sess))
	must(t, err)
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: w.holder(t, sess), Digest: view.Digest,
		CommandID: uuid.NewString()}))
	return sess, transferID
}

// capturedFor carries a fresh transfer for one credential to CONSENT_CAPTURED,
// so several transfers can be run against the same credential.
func (w world) capturedFor(t *testing.T, credentialID uuid.UUID) (transfer.Session, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	r, err := w.ask(transfer.RequestInput{})
	must(t, err)
	sess := w.engage(t, r.RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: w.share(t, credentialID).Code.QR,
		CommandID: uuid.NewString()}))
	w.trusted(t)
	must(t, w.s.Validator.Validate(ctx, r.TransferID))
	view, err := w.svc.Consent(ctx, w.holder(t, sess))
	must(t, err)
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: w.holder(t, sess), Digest: view.Digest,
		CommandID: uuid.NewString()}))
	return sess, r.TransferID
}

// capture answers a challenge as the holder's page would: the code it was
// shown, the nonce it was given, and a capture of the person named.
func (w world) capture(t *testing.T, sess transfer.Session, c transfer.Challenge, person string) error {
	t.Helper()
	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	return w.svc.SubmitCapture(context.Background(), transfer.CaptureInput{
		Holder: w.holder(t, sess), ChallengeID: c.ChallengeID, ServerNonce: c.ServerNonce, VisualCode: c.VisualCode,
		Ref: ref, Digest: sum[:], DurationMS: 5000, CommandID: uuid.NewString(),
	})
}

func (w world) evidenceOf(t *testing.T, transferID uuid.UUID, kind string) (result string, captureID *uuid.UUID, challengeID *uuid.UUID) {
	t.Helper()
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT result, capture_id, challenge_id FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type = $2`, transferID, kind).Scan(&result, &captureID, &challengeID))
	return result, captureID, challengeID
}

// §30.14 rows 14 and 16, §18.2 row 1: the holder answers one challenge with
// one capture; it proves a live person and that person is the holder the
// credential was issued to. Both evidence records name the same capture, the
// consent becomes GRANTED in that same unit, and the holder's session is
// widened.
func TestOneCaptureProvesLivenessAndTheHolder(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "verified-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)

	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	if challenge.ServerNonce == "" || len(challenge.VisualCode) != 4 || len(challenge.ActiveSequence) == 0 {
		t.Fatalf("the challenge: %+v", challenge)
	}
	if got := w.state(t, transferID); got != "HOLDER_VERIFICATION_PENDING" {
		t.Fatalf("after the challenge: %s", got)
	}
	must(t, w.capture(t, sess, challenge, person))

	if got := w.state(t, transferID); got != "HOLDER_VERIFIED" {
		t.Fatalf("after the capture: %s", got)
	}
	state, _, granted, _ := w.consentState(t, transferID)
	if state != string(consent.StateGranted) || !granted {
		t.Fatalf("the consent after verification: %s, granted %v", state, granted)
	}
	if h := w.holder(t, sess); h.Scope != transfer.ScopeVerifiedHolder {
		t.Fatalf("the holder's session is %s", h.Scope)
	}

	liveness, liveCapture, liveChallenge := w.evidenceOf(t, transferID, "LIVENESS")
	match, matchCapture, matchChallenge := w.evidenceOf(t, transferID, "HOLDER_MATCH")
	if liveness != "PASS" || match != "PASS" {
		t.Fatalf("evidence %s and %s", liveness, match)
	}
	if liveCapture == nil || matchCapture == nil || *liveCapture != *matchCapture {
		t.Fatalf("the two evidence records name captures %v and %v", liveCapture, matchCapture)
	}
	if liveChallenge == nil || *liveChallenge != challenge.ChallengeID || *matchChallenge != challenge.ChallengeID {
		t.Fatalf("the evidence names challenges %v and %v", liveChallenge, matchChallenge)
	}
	// And both record the face that was tracked, which is one face: a reviewer
	// can see that the match was of the person liveness saw.
	var liveTrack, matchTrack string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT coalesce(signals ->> 'face_track_id', '') FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type = 'LIVENESS'`, transferID).Scan(&liveTrack))
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT coalesce(signals ->> 'face_track_id', '') FROM evidence
		 WHERE transfer_session_id = $1 AND evidence_type = 'HOLDER_MATCH'`, transferID).Scan(&matchTrack))
	if liveTrack == "" || liveTrack != matchTrack {
		t.Fatalf("the evidence tracked %q and %q", liveTrack, matchTrack)
	}

	var (
		challengeState string
		redeemed       bool
		attempts       int
		captureID      uuid.UUID
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT c.state, c.capture_digest IS NOT NULL, t.holder_verification_attempts, t.capture_id
		  FROM capture_challenges c JOIN credential_transfer_sessions t ON t.transfer_session_id = c.transfer_session_id
		 WHERE c.challenge_id = $1`, challenge.ChallengeID).Scan(&challengeState, &redeemed, &attempts, &captureID))
	if challengeState != "REDEEMED" || !redeemed || attempts != 1 || captureID != *liveCapture {
		t.Fatalf("the challenge is %s (capture %v), attempts %d, capture %s", challengeState, redeemed, attempts, captureID)
	}

	// Only now does the relier learn that a holder was verified, and which
	// institution verified them (§15.6): before this it could have asked a
	// transfer what a credential's status was.
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierHolderVerified || view.IssuerInstitutionID == nil ||
		*view.IssuerInstitutionID != w.issuer.InstitutionID {
		t.Fatalf("the relier's view after verification: %+v", view)
	}
}

func (w world) consentEnd(t *testing.T, transferID uuid.UUID) (state, reason string) {
	t.Helper()
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT state, coalesce(revocation_reason, '') FROM consents
		 WHERE transfer_session_id = $1 AND consent_type = $2`,
		transferID, disclosure).Scan(&state, &reason))
	return state, reason
}

func (w world) evidenceTypes(t *testing.T, transferID uuid.UUID) []string {
	t.Helper()
	rows, err := w.s.Pool.Query(context.Background(), `
		SELECT evidence_type FROM evidence WHERE transfer_session_id = $1 ORDER BY evidence_type`, transferID)
	must(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var typ string
		must(t, rows.Scan(&typ))
		out = append(out, typ)
	}
	must(t, rows.Err())
	return out
}

// §18.2 rows 4 and 2: a capture that does not show a live person ends the
// transfer there, and no match is ever run on it — matching a spoof would make
// the matcher an oracle for "does this media resemble the subject". A capture
// that shows a live person who is not the holder ends it too. Either way the
// consent the holder gave is revoked with the transfer, and the relier is told
// only that holder verification was not passed.
// T-TR-02 (F23): a liveness FAIL ends the transfer at LIVENESS_FAILED.
// T-TR-03 (F24): a live holder who is not the holder ends at HOLDER_MISMATCH.
// T-TR-13 (F26): a split capture — the match computed over other frames — fails
// HG-CAPTURE as a capture-integrity failure, not as a mismatch.
func TestTheOutcomeMatrixEndsATransferAtItsFirstFailure(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		presenter     func(person string) string
		state, reason string
		// evidence is every record the transfer ends with: what validation
		// found, and then what the capture came to. A spoof is never matched,
		// so no HOLDER_MATCH record exists for one.
		evidence       []string
		livenessResult string
		matchResult    string
	}{
		{
			name: "not a live person", presenter: func(string) string { return "spoof-" + uuid.NewString()[:8] },
			state: "LIVENESS_FAILED", reason: transfer.ReasonLivenessFailed,
			evidence: []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY", "LIVENESS"}, livenessResult: "FAIL",
		},
		{
			name: "live, but not the holder", presenter: func(string) string { return "someone-else-" + uuid.NewString()[:8] },
			state: "HOLDER_MISMATCH", reason: transfer.ReasonHolderMismatch,
			evidence:       []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY", "HOLDER_MATCH", "LIVENESS"},
			livenessResult: "PASS", matchResult: "FAIL",
		},
		{
			name: "the challenge was not in the capture", presenter: func(string) string { return "nochallenge-" + uuid.NewString()[:8] },
			state: "LIVENESS_FAILED", reason: transfer.ReasonCaptureIntegrity,
			evidence: []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY", "LIVENESS"}, livenessResult: "FAIL",
		},
		{
			name: "more than one face", presenter: func(string) string { return "twofaces-" + uuid.NewString()[:8] },
			state: "LIVENESS_FAILED", reason: transfer.ReasonCaptureIntegrity,
			evidence: []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY", "LIVENESS"}, livenessResult: "FAIL",
		},
		{
			// The split capture of 00 C1: a live person answers the challenge
			// and the match is computed over other frames entirely.
			name: "the match was of other frames", presenter: func(person string) string { return "split-" + person },
			state: "LIVENESS_FAILED", reason: transfer.ReasonCaptureIntegrity,
			evidence:       []string{"CREDENTIAL_AUTHENTICITY", "CREDENTIAL_VALIDITY", "HOLDER_MATCH", "LIVENESS"},
			livenessResult: "PASS", matchResult: "FAIL",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			person := "holder-" + uuid.NewString()[:8]
			sess, transferID := w.captured(t, person)
			challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
			must(t, err)
			must(t, w.capture(t, sess, challenge, tc.presenter(person)))

			var reason string
			must(t, w.s.Pool.QueryRow(ctx, `
				SELECT state || ' ' || coalesce(terminal_reason_code, '') FROM credential_transfer_sessions
				 WHERE transfer_session_id = $1`, transferID).Scan(&reason))
			if reason != tc.state+" "+tc.reason {
				t.Fatalf("after the capture: %s, want %s %s", reason, tc.state, tc.reason)
			}
			if got := w.evidenceTypes(t, transferID); strings.Join(got, ",") != strings.Join(tc.evidence, ",") {
				t.Fatalf("evidence %v, want %v", got, tc.evidence)
			}
			if got, _, _ := w.evidenceOf(t, transferID, "LIVENESS"); got != tc.livenessResult {
				t.Fatalf("liveness evidence %s, want %s", got, tc.livenessResult)
			}
			if tc.matchResult != "" {
				if got, _, _ := w.evidenceOf(t, transferID, "HOLDER_MATCH"); got != tc.matchResult {
					t.Fatalf("match evidence %s, want %s", got, tc.matchResult)
				}
			}
			// A failed transfer takes the holder's consent with it, and the
			// holder's session is no longer widened.
			if state, reason := w.consentEnd(t, transferID); state != string(consent.StateRevoked) || reason != consent.ReasonSessionFailed {
				t.Fatalf("the consent after the failure: %s (%s)", state, reason)
			}
			view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
			must(t, err)
			if view.Status != transfer.RelierNotCompleted || view.CoarseReason != transfer.CoarseVerificationFailed {
				t.Fatalf("the relier's view: %+v", view)
			}
		})
	}
}

// §18.2 rows 3 and 5, §15.8: a result the provider will not call is never
// treated as a pass or a fail. The holder tries again, and after three
// attempts the transfer is INCONCLUSIVE — not failed, because nothing was
// proved either way.
// T-TR-12 (F25): an UNKNOWN holder result is retried to the cap and then
// INCONCLUSIVE; the relier is told nothing it could read as a verdict.
func TestAnUnknownResultIsRetriedAndThenInconclusive(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.captured(t, "retried-"+uuid.NewString()[:8])
	presenter := "unsure-" + uuid.NewString()[:8]

	for attempt := 1; attempt <= 3; attempt++ {
		challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
		must(t, err)
		must(t, w.capture(t, sess, challenge, presenter))
		var attempts int
		must(t, w.s.Pool.QueryRow(ctx, `
			SELECT holder_verification_attempts FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			transferID).Scan(&attempts))
		want := "HOLDER_VERIFICATION_PENDING"
		if attempt == 3 {
			want = "INCONCLUSIVE"
		}
		if got := w.state(t, transferID); got != want || attempts != attempt {
			t.Fatalf("attempt %d: %s after %d attempts, want %s", attempt, got, attempts, want)
		}
	}
	if state, reason := w.consentEnd(t, transferID); state != string(consent.StateRevoked) || reason != consent.ReasonSessionFailed {
		t.Fatalf("the consent after three unknown attempts: %s (%s)", state, reason)
	}
	// Nothing more is attempted on a transfer that is over.
	if _, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString()); err == nil {
		t.Fatal("a fourth challenge was issued")
	}
}

// §17.1 and F27: what is rejected before evaluation. None of it is a verdict,
// so none of it spends an attempt or moves the transfer: the holder answers
// the same challenge again, or asks for another.
func TestACaptureThatDoesNotAnswerTheChallengeIsRejected(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "rejected-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)

	good := func() transfer.CaptureInput {
		ref := person + ":capture:" + uuid.NewString()
		sum := sha256.Sum256([]byte(ref))
		return transfer.CaptureInput{
			Holder: w.holder(t, sess), ChallengeID: challenge.ChallengeID, ServerNonce: challenge.ServerNonce,
			VisualCode: challenge.VisualCode, Ref: ref, Digest: sum[:], DurationMS: 5000, CommandID: uuid.NewString(),
		}
	}
	for _, tc := range []struct {
		name   string
		spoil  func(*transfer.CaptureInput)
		reason string
	}{
		{"another nonce", func(in *transfer.CaptureInput) { in.ServerNonce = nonce() }, transfer.ReasonChallengeNotOpen},
		{"another code on screen", func(in *transfer.CaptureInput) { in.VisualCode = "ZZZZ" }, transfer.ReasonChallengeNotOpen},
		{"no such challenge", func(in *transfer.CaptureInput) { in.ChallengeID = uuid.Must(uuid.NewV7()) }, transfer.ReasonChallengeNotOpen},
		{"too short", func(in *transfer.CaptureInput) { in.DurationMS = 10 }, transfer.ReasonCaptureRejected},
		{"too long", func(in *transfer.CaptureInput) { in.DurationMS = 600_000 }, transfer.ReasonCaptureRejected},
		{"not a digest", func(in *transfer.CaptureInput) { in.Digest = []byte("short") }, transfer.ReasonCaptureRejected},
	} {
		in := good()
		tc.spoil(&in)
		if err := w.svc.SubmitCapture(ctx, in); reasonOf(err) != tc.reason {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.reason)
		}
	}
	var attempts int
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT holder_verification_attempts FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		transferID).Scan(&attempts))
	if got := w.state(t, transferID); got != "HOLDER_VERIFICATION_PENDING" || attempts != 0 {
		t.Fatalf("after six rejected uploads: %s, %d attempts", got, attempts)
	}

	// Answered once, the transfer has moved past capturing, and neither the
	// spent challenge nor the same capture reopens it.
	answered := good()
	must(t, w.svc.SubmitCapture(ctx, answered))
	for _, second := range []transfer.CaptureInput{good(), func() transfer.CaptureInput {
		in := good()
		in.Digest = answered.Digest
		return in
	}()} {
		// Refused by where the transfer is, not by what the widened session
		// may do: the step is over, not forbidden.
		err := w.svc.SubmitCapture(ctx, second)
		if reasonOf(err) != transfer.ReasonHolderScope && reasonOf(err) != transfer.ReasonCaptureDuplicate {
			t.Fatalf("a second capture after verification: %v", err)
		}
		if fsm.IsCode(err, fsm.CodeForbidden) {
			t.Fatalf("a second capture was refused as forbidden: %v", err)
		}
	}
}

// A challenge stands only while it stands: asking for another puts the
// previous one beyond use, and one that is not answered in time cannot be
// answered late (§30.21).
// T-TR-14 (F27): a replayed or expired challenge is refused; the transfer stays
// where it was until its own TTL.
func TestOnlyTheNewestChallengeCanBeAnswered(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "newest-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)

	first, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	second, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	var state string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM capture_challenges WHERE challenge_id = $1`,
		first.ChallengeID).Scan(&state))
	if state != "REVOKED" {
		t.Fatalf("the superseded challenge is %s", state)
	}
	if err := w.capture(t, sess, first, person); reasonOf(err) != transfer.ReasonChallengeNotOpen {
		t.Fatalf("a superseded challenge was answered: %v", err)
	}
	must(t, w.capture(t, sess, second, person))
	if got := w.state(t, transferID); got != "HOLDER_VERIFIED" {
		t.Fatalf("after the capture: %s", got)
	}
}

// §18.1: a credential whose reference cannot be matched against — suspended
// with its block, expired, revoked or destroyed — is INCONCLUSIVE, not a
// mismatch. The holder is told to go back to the bank that verified them, and
// no relier is told which it was.
func TestAReferenceThatCannotBeOpenedIsInconclusive(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "unreferenced-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	var blockID uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT b.block_id FROM credential_transfer_sessions t JOIN credentials c ON c.credential_id = t.credential_id
		  JOIN holder_biometric_references b ON b.reference_id = c.holder_reference_id
		 WHERE t.transfer_session_id = $1`, transferID).Scan(&blockID))
	must(t, w.s.Blocks.Suspend(ctx, identityblock.LifecycleRequest{TenantID: w.issuer.ID, InstitutionID: w.issuer.InstitutionID,
		BlockID: blockID, Principal: "prin_issuer", ReasonCode: "INVESTIGATION", CommandID: uuid.NewString()}))

	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))

	if got := w.state(t, transferID); got != "INCONCLUSIVE" {
		t.Fatalf("with no reference to match against: %s", got)
	}
	result, capture, _ := w.evidenceOf(t, transferID, "HOLDER_MATCH")
	if result != "UNKNOWN" || capture == nil {
		t.Fatalf("the match evidence: %s (capture %v)", result, capture)
	}
	var reasons []string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT reason_codes FROM evidence WHERE transfer_session_id = $1 AND evidence_type = 'HOLDER_MATCH'`,
		transferID).Scan(&reasons))
	if len(reasons) != 1 || reasons[0] != transfer.ReasonReferenceMissing {
		t.Fatalf("the match evidence says %v", reasons)
	}
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierNotCompleted || view.IssuerInstitutionID != nil {
		t.Fatalf("the relier's view: %+v", view)
	}
}

// §18.1: the issuer's chain records that its reference was opened, under the
// HOLDER_MATCH purpose of use — and records nothing of who asked. Which relier
// wanted the match, and for which transfer, is the platform's alone.
func TestTheIssuerSeesItsReferenceOpenedAndNotWhoAsked(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "audited-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))

	// Every unwrap is on the owning institution's chain, with the purpose of
	// use it was allowed under. The transfer and the relier are not in it: the
	// basis is carried in the payload, which is kept as an HMAC and never
	// stored in the clear.
	rows, err := w.s.Pool.Query(ctx, `
		SELECT a::text FROM audit_records a
		 WHERE a.tenant_id = $1 AND a.audit_type = 'DEK_UNWRAPPED' AND 'USE_HOLDER_MATCH' = ANY (a.reason_codes)`,
		w.issuer.ID)
	must(t, err)
	defer rows.Close()
	var holderMatch int
	for rows.Next() {
		var record string
		must(t, rows.Scan(&record))
		holderMatch++
		for _, leak := range []string{transferID.String(), w.relier.InstitutionID.String(), w.relier.ID.String(),
			sess.SessionID.String()} {
			if strings.Contains(record, leak) {
				t.Errorf("the issuer's record of the match names %s", leak)
			}
		}
	}
	must(t, rows.Err())
	if holderMatch == 0 {
		t.Fatal("the issuer's chain holds no record of its reference being opened")
	}
}

// §15.8: a credential lineage that keeps failing holder verification is
// locked for a day, across every relier — the person whose credential it is
// is not being verified, and whoever is trying should stop. It is a platform
// throttle: the credential's status is untouched, and no relier is told.
// T-TR-03 (F24): the lineage throttle that follows repeated holder mismatches.
func TestALineageThatKeepsFailingIsLocked(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, func(o *transfer.Options) { o.LineageFailures = 2 })
	person := "locked-" + uuid.NewString()[:8]
	credentialID, _ := w.s.IssuedBound(t, w.issuer, person)

	fail := func() {
		t.Helper()
		sess, _ := w.capturedFor(t, credentialID)
		challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
		must(t, err)
		must(t, w.capture(t, sess, challenge, "someone-else-"+uuid.NewString()[:8]))
	}
	fail()
	fail()

	sess, _ := w.capturedFor(t, credentialID)
	if _, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString()); !errors.Is(err, transfer.ErrLineageLocked) {
		t.Fatalf("a third attempt on a locked lineage: %v", err)
	}
	// The credential itself is untouched: a throttle is not a status.
	var state string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM credentials WHERE credential_id = $1`, credentialID).Scan(&state))
	if state != "ACTIVE" {
		t.Fatalf("the credential is %s", state)
	}
}

// A provider that cannot answer is not a verdict: nothing is spent, and the
// holder can answer the same challenge again once it is back.
func TestAProviderThatCannotAnswerSpendsNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "provider-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)

	if err := w.capture(t, sess, challenge, "providerdown-"+uuid.NewString()[:8]); err == nil {
		t.Fatal("a provider outage passed for an answer")
	}
	var (
		state, challengeState string
		attempts              int
	)
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT t.state, t.holder_verification_attempts, c.state FROM credential_transfer_sessions t
		  JOIN capture_challenges c ON c.challenge_id = $2
		 WHERE t.transfer_session_id = $1`, transferID, challenge.ChallengeID).Scan(&state, &attempts, &challengeState))
	if state != "HOLDER_VERIFICATION_PENDING" || attempts != 0 || challengeState != "ISSUED" {
		t.Fatalf("after the outage: %s, %d attempts, challenge %s", state, attempts, challengeState)
	}
	// The same challenge, once the provider is back.
	must(t, w.capture(t, sess, challenge, person))
	if got := w.state(t, transferID); got != "HOLDER_VERIFIED" {
		t.Fatalf("after the retry: %s", got)
	}
}

// §30.14 row 17, finishing what batch 5 could not reach: a holder the platform
// has verified can still take their consent back, and the transfer ends there.
func TestAVerifiedHolderTakesTheirConsentBack(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "regretful-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))

	must(t, w.svc.RevokeConsent(ctx, w.holder(t, sess), uuid.NewString()))
	if got := w.state(t, transferID); got != "CONSENT_REVOKED" {
		t.Fatalf("after revoking: %s", got)
	}
	if state, reason := w.consentEnd(t, transferID); state != string(consent.StateRevoked) || reason != consent.ReasonHolderRevoked {
		t.Fatalf("the consent after revoking: %s (%s)", state, reason)
	}
	// Past holder verification the relier already knows the holder was
	// verified, so it is told plainly that the consent was taken back — there
	// is no status to hide behind a coarse answer any more (§15.6).
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != string(transfer.StateConsentRevoked) || view.IssuerInstitutionID == nil {
		t.Fatalf("the relier's view: %+v", view)
	}
}

// counting is a provider that records how often it was asked, so a test can
// say that a capture was refused before any provider saw it.
type counting struct {
	inner              transfer.PresentationProvider
	liveness, matching int
}

func (c *counting) Liveness(ctx context.Context, capture transfer.Capture) (transfer.Evaluation, error) {
	c.liveness++
	return c.inner.Liveness(ctx, capture)
}

func (c *counting) Match(ctx context.Context, capture transfer.Capture, probe transfer.Probe,
	reference biometricref.Material) (transfer.Evaluation, error) {
	c.matching++
	return c.inner.Match(ctx, capture, probe, reference)
}

// §17.1: the rejections happen before evaluation, which is the point of them —
// a capture that cannot answer the challenge is never sent to a provider at
// all. And a challenge not answered in time cannot be answered late.
func TestARejectedCaptureNeverReachesAProvider(t *testing.T) {
	ctx := context.Background()
	counter := &counting{inner: testenv.Presence{}}
	w := newWorld(t, func(o *transfer.Options) {
		o.Presence = counter
		o.ChallengeTTL = time.Second
	})
	person := "unsent-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)

	ref := person + ":capture:" + uuid.NewString()
	sum := sha256.Sum256([]byte(ref))
	capture := transfer.CaptureInput{
		Holder: w.holder(t, sess), ChallengeID: challenge.ChallengeID, ServerNonce: challenge.ServerNonce,
		VisualCode: challenge.VisualCode, Ref: ref, Digest: sum[:], DurationMS: 5000, CommandID: uuid.NewString(),
	}
	must(t, w.svc.SubmitCapture(ctx, capture))
	if counter.liveness != 1 || counter.matching != 1 {
		t.Fatalf("one capture was evaluated %d and %d times", counter.liveness, counter.matching)
	}

	// The same capture again, on a fresh transfer and a live challenge: one
	// capture answers one challenge, and the refusal costs no provider call.
	second, _ := w.capturedFor(t, w.credentialOf(t, transferID))
	next, err := w.svc.IssueChallenge(ctx, w.holder(t, second), uuid.NewString())
	must(t, err)
	repeat := capture
	repeat.Holder, repeat.ChallengeID, repeat.ServerNonce = w.holder(t, second), next.ChallengeID, next.ServerNonce
	repeat.VisualCode, repeat.CommandID = next.VisualCode, uuid.NewString()
	if err := w.svc.SubmitCapture(ctx, repeat); reasonOf(err) != transfer.ReasonCaptureDuplicate {
		t.Fatalf("the same capture answered a second challenge: %v", err)
	}
	if counter.liveness != 1 || counter.matching != 1 {
		t.Fatalf("a rejected capture reached a provider: %d and %d calls", counter.liveness, counter.matching)
	}

	// And a challenge that ran out of time is not answered late.
	w.waitPast(t, next.RespondBy)
	late := repeat
	late.Digest = sha256.New().Sum([]byte("late"))[:32]
	late.CommandID = uuid.NewString()
	if err := w.svc.SubmitCapture(ctx, late); reasonOf(err) != transfer.ReasonChallengeNotOpen {
		t.Fatalf("a challenge was answered after its time: %v", err)
	}
	if counter.liveness != 1 {
		t.Fatalf("a late capture reached a provider: %d calls", counter.liveness)
	}
}

// §18.2 and contract P5: the match is of the face liveness tracked. A match of
// some other face in the same capture is a capture-integrity failure, not a
// mismatch — it says nothing about who was there.
func TestAMatchOfAnotherFaceIsACaptureFailure(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "tracked-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, "othertrack-"+person))

	var reason string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT state || ' ' || coalesce(terminal_reason_code, '') FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1`, transferID).Scan(&reason))
	if reason != "LIVENESS_FAILED "+transfer.ReasonCaptureIntegrity {
		t.Fatalf("a match of another face: %s", reason)
	}
}

// credentialOf is the credential a transfer chose.
func (w world) credentialOf(t *testing.T, transferID uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT credential_id FROM credential_transfer_sessions WHERE transfer_session_id = $1`, transferID).Scan(&id))
	return id
}

// waitPast waits for a moment to pass, for the challenge that expires at it.
func (w world) waitPast(t *testing.T, moment time.Time) {
	t.Helper()
	if d := time.Until(moment) + 50*time.Millisecond; d > 0 {
		time.Sleep(d)
	}
}

// A challenge asked for before there is a consent to bind it to is refused,
// not an error: the holder has simply got ahead of the platform.
func TestAChallengeBeforeThereIsAConsentIsRefused(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess := w.engage(t, w.request(t).RequestCode.QR)

	_, err := w.svc.IssueChallenge(ctx, sess.Holder, uuid.NewString())
	if reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a challenge before selection: %v", err)
	}
	cred, _ := w.s.IssuedBound(t, w.issuer, "early-"+uuid.NewString()[:8])
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: w.share(t, cred).Code.QR,
		CommandID: uuid.NewString()}))
	if _, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString()); reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a challenge before the credential was validated: %v", err)
	}
}
