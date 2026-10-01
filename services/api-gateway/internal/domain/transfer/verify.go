package transfer

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Holder verification (§17, §18, §30.14 rows 14–19).
//
// One capture answers one challenge and is evaluated twice: a live person now,
// and the person this credential was issued to. Both evaluations name the same
// capture, because a live person answering the challenge while a photograph of
// someone else is matched is exactly the attack the single capture exists to
// prevent (00 C1).
//
// The platform decides; the provider reports. Liveness runs first and the
// match runs only on PASS, so a matcher never answers "does this media
// resemble the subject" for media that was not a live person.

// Reason codes holder verification records.
const (
	ReasonCaptureIntegrity   = "CAPTURE_INTEGRITY"
	ReasonLivenessFailed     = "LIVENESS_FAILED"
	ReasonHolderMismatch     = "HOLDER_MISMATCH"
	ReasonHolderUnknown      = "HOLDER_VERIFICATION_UNKNOWN"
	ReasonReferenceMissing   = "HOLDER_REFERENCE_UNAVAILABLE"
	ReasonChallengeNotOpen   = "CHALLENGE_NOT_OPEN"
	ReasonCaptureRejected    = "CAPTURE_REJECTED"
	ReasonCaptureDuplicate   = "CAPTURE_ALREADY_SUBMITTED"
	ReasonAttemptsExhausted  = "HOLDER_VERIFICATION_ATTEMPTS_EXHAUSTED"
	ReasonVerificationLocked = "HOLDER_VERIFICATION_LOCK"
)

// ErrLineageLocked is a credential lineage that has failed holder verification
// too often in a day, across every relier (§15.8). It is a platform throttle,
// not a credential status: nothing about the credential has changed.
var ErrLineageLocked = errors.New("transfer: this credential is locked for holder verification")

// challengeKind names challenge secrets in the digest keyring.
const challengeKind = "capture-challenge"

// activeActions is what a challenge may ask the holder to do. The sequence is
// drawn per challenge, so a recorded video of one challenge answers no other.
var activeActions = []string{"BLINK", "TURN_LEFT", "TURN_RIGHT", "NOD", "SMILE"}

// IssueChallenge starts or retries holder verification (§30.14 rows 14–15):
// the platform draws a challenge, the holder's page shows it, and the capture
// that answers it is bound to it. Only one challenge is live per transfer.
func (s *Service) IssueChallenge(ctx context.Context, h Holder, commandID string) (Challenge, error) {
	if !h.AtLeast(ScopeSelected) {
		return Challenge{}, scopeError(ScopeSelected, h)
	}
	if commandID == "" {
		return Challenge{}, errors.New("transfer: a challenge names its command")
	}
	if s.opts.Presence == nil || s.opts.Evidence == nil || s.opts.References == nil {
		return Challenge{}, fsm.PreconditionFailed("HOLDER_VERIFICATION_UNAVAILABLE",
			"this deployment cannot verify a holder")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return Challenge{}, fmt.Errorf("transfer: draw a nonce: %w", err)
	}
	visual, err := randomHuman(4)
	if err != nil {
		return Challenge{}, err
	}
	sequence, err := randomSequence()
	if err != nil {
		return Challenge{}, err
	}
	out := Challenge{
		ChallengeID: uuid.Must(uuid.NewV7()), ServerNonce: base64.RawURLEncoding.EncodeToString(nonce), VisualCode: visual,
		ActiveSequence: sequence, RespondBy: time.Now().Add(s.opts.ChallengeTTL).UTC().Truncate(time.Microsecond),
		MinCaptureMS: s.opts.MinCaptureMS, MaxCaptureMS: s.opts.MaxCaptureMS,
	}
	nonceHash, err := codeDigest(s.digests, challengeKind, "nonce", out.ServerNonce)
	if err != nil {
		return Challenge{}, err
	}
	visualHash, err := codeDigest(s.digests, challengeKind, "visual", visual)
	if err != nil {
		return Challenge{}, err
	}

	err = s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		t, err := s.verificationRow(ctx, u.Tx(), h.TransferID)
		if err != nil {
			return err
		}
		live, err := s.liveChallenge(ctx, u.Tx(), h.TransferID)
		if err != nil {
			return err
		}
		refs := []applier.LockRef{s.lock(h.TransferID)}
		if live != uuid.Nil {
			refs = append(refs, codeLock(ChallengeMachine, "capture_challenges", s.platform, live))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		trigger := TriggerIssueChallenge
		switch t.state {
		case StateConsentCaptured:
		case StateHolderVerificationPending:
			trigger = TriggerReissueChallenge
		default:
			return fsm.PreconditionFailed(ReasonHolderScope, "this transfer is %s, not waiting for a capture", t.state)
		}
		if t.attempts >= s.opts.HolderAttempts {
			return fsm.PreconditionFailed(ReasonAttemptsExhausted, "this transfer has used its attempts")
		}
		locked, err := s.lineageLocked(ctx, u.Tx(), t.lineage)
		if err != nil {
			return err
		}
		if locked {
			return ErrLineageLocked
		}
		// One live challenge per transfer: asking again puts the previous one
		// beyond use, so a capture can only ever answer the newest.
		if live != uuid.Nil {
			if _, err := applier.ApplyIn(ctx, u, applier.Change[TokenState]{
				Machine: ChallengeMachine, Table: "capture_challenges", IDColumn: "challenge_id", ID: live, TenantID: s.platform,
				Command: applier.Command{Trigger: TriggerRevokeToken, Actor: s.service(), CommandID: commandID + ":revoke-challenge"},
			}); err != nil {
				return err
			}
		}
		if _, err := applier.CreateIn(ctx, u, applier.Creation[TokenState]{
			Machine: ChallengeMachine, Table: "capture_challenges", IDColumn: "challenge_id", ID: out.ChallengeID,
			TenantID: s.platform,
			Command:  applier.Command{Trigger: TriggerIssueToken, Actor: s.service(), CommandID: commandID + ":challenge"},
			Insert: func(ctx context.Context, tx pgx.Tx, state TokenState) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO capture_challenges (challenge_id, tenant_id, context, transfer_session_id, server_nonce_hash,
						visual_code_hash, active_sequence, consent_artefact_digest, min_capture_ms, max_capture_ms, state, respond_by)
					VALUES ($1,$2,'CREDENTIAL_PRESENTATION',$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
					out.ChallengeID, s.platform, h.TransferID, nonceHash, visualHash, sequence, t.artefactDigest,
					out.MinCaptureMS, out.MaxCaptureMS, string(state), out.RespondBy)
				return err
			},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: h.TransferID,
			TenantID: s.platform,
			Command:  applier.Command{Trigger: trigger, Actor: holderActor(h), CommandID: commandID},
		})
		return err
	})
	if err != nil {
		return Challenge{}, err
	}
	return out, nil
}

func randomSequence() ([]string, error) {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("transfer: draw a sequence: %w", err)
	}
	out := make([]string, 0, len(b))
	used := map[string]bool{}
	for _, v := range b {
		for i := range activeActions {
			action := activeActions[(int(v)+i)%len(activeActions)]
			if !used[action] {
				used[action] = true
				out = append(out, action)
				break
			}
		}
	}
	return out, nil
}

// verificationRow is what holder verification reads about a transfer.
type verificationRow struct {
	id             uuid.UUID
	state          State
	relier         uuid.UUID
	credential     uuid.UUID
	lineage        uuid.UUID
	attempts       int
	consentID      uuid.UUID
	consentState   consent.State
	artefactDigest []byte
	holderSession  uuid.UUID
}

func (s *Service) verificationRow(ctx context.Context, q Reader, transferID uuid.UUID) (verificationRow, error) {
	var t verificationRow
	var state string
	// A transfer has no consent until it is validated, so the consent's own
	// columns are read as absent rather than assumed.
	var consentState *string
	err := q.QueryRow(ctx, `
		SELECT t.transfer_session_id, t.state, t.relying_institution_id, coalesce(t.credential_id, '00000000-0000-0000-0000-000000000000'),
		       coalesce(t.credential_lineage_id, '00000000-0000-0000-0000-000000000000'), t.holder_verification_attempts,
		       coalesce(c.consent_id, '00000000-0000-0000-0000-000000000000'), c.state, c.artefact_digest,
		       coalesce(t.holder_session_id, '00000000-0000-0000-0000-000000000000')
		  FROM credential_transfer_sessions t
		  LEFT JOIN consents c ON c.transfer_session_id = t.transfer_session_id
		 WHERE t.transfer_session_id = $1`, transferID).
		Scan(&t.id, &state, &t.relier, &t.credential, &t.lineage, &t.attempts, &t.consentID, &consentState, &t.artefactDigest,
			&t.holderSession)
	if errors.Is(err, pgx.ErrNoRows) {
		return verificationRow{}, fsm.NotFound("no such transfer")
	}
	if err != nil {
		return verificationRow{}, fmt.Errorf("transfer: read the transfer: %w", err)
	}
	t.state = State(state)
	if consentState != nil {
		t.consentState = consent.State(*consentState)
	}
	return t, nil
}

// liveChallenge is the transfer's outstanding challenge, if it has one.
func (s *Service) liveChallenge(ctx context.Context, q Reader, transferID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `
		SELECT challenge_id FROM capture_challenges WHERE transfer_session_id = $1 AND state = 'ISSUED'`, transferID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("transfer: read the challenge: %w", err)
	}
	return id, nil
}

// lineageLocked reports whether a credential lineage has failed holder
// verification too often in a day (§15.8). The count is across every relier,
// and no relier can see it: it is the platform's own record.
func (s *Service) lineageLocked(ctx context.Context, q Reader, lineage uuid.UUID) (bool, error) {
	if lineage == uuid.Nil {
		return false, nil
	}
	var failures int
	if err := q.QueryRow(ctx, `
		SELECT count(*) FROM credential_transfer_sessions
		 WHERE credential_lineage_id = $1 AND state IN ('LIVENESS_FAILED', 'HOLDER_MISMATCH')
		   AND updated_at > now() - interval '24 hours'`, lineage).Scan(&failures); err != nil {
		return false, fmt.Errorf("transfer: count holder-verification failures: %w", err)
	}
	return failures >= s.opts.LineageFailures, nil
}

// CaptureInput is the holder's capture, answering the challenge they were
// shown. Phase 1 carries no media: Ref names it in the channel that holds it.
type CaptureInput struct {
	Holder      Holder
	ChallengeID uuid.UUID
	ServerNonce string
	// VisualCode is the code the holder's page showed during the capture. The
	// platform proves it is the code it issued, and the provider says whether
	// it was visible in the capture itself.
	VisualCode string
	Ref        string
	// Digest is the SHA-256 of the capture, which no other capture may repeat.
	Digest     []byte
	DurationMS int
	CommandID  string
}

// challengeRow is a live challenge, as a capture must answer it.
type challengeRow struct {
	id             uuid.UUID
	transfer       uuid.UUID
	state          TokenState
	nonceHash      []byte
	visualHash     []byte
	sequence       []string
	artefactDigest []byte
	minMS, maxMS   int
	respondBy      time.Time
}

func (s *Service) challenge(ctx context.Context, q Reader, id uuid.UUID) (challengeRow, error) {
	var c challengeRow
	var state string
	err := q.QueryRow(ctx, `
		SELECT challenge_id, transfer_session_id, state, server_nonce_hash, visual_code_hash, active_sequence,
		       consent_artefact_digest, min_capture_ms, max_capture_ms, respond_by
		  FROM capture_challenges WHERE challenge_id = $1`, id).
		Scan(&c.id, &c.transfer, &state, &c.nonceHash, &c.visualHash, &c.sequence, &c.artefactDigest, &c.minMS, &c.maxMS,
			&c.respondBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return challengeRow{}, fsm.PreconditionFailed(ReasonChallengeNotOpen, "this challenge cannot be answered")
	}
	if err != nil {
		return challengeRow{}, fmt.Errorf("transfer: read the challenge: %w", err)
	}
	c.state = TokenState(state)
	return c, nil
}

// SubmitCapture evaluates one capture against the challenge it answers
// (§30.14 rows 16–19, §18.2). Liveness runs first; the match runs only if a
// live person was there, against the issuer's reference, opened for this one
// comparison. What the relier is told is a state, never a distance.
func (s *Service) SubmitCapture(ctx context.Context, in CaptureInput) error {
	if !in.Holder.AtLeast(ScopeSelected) {
		return scopeError(ScopeSelected, in.Holder)
	}
	if in.CommandID == "" {
		return errors.New("transfer: a capture names its command")
	}
	if s.opts.Presence == nil || s.opts.Evidence == nil || s.opts.References == nil {
		return fsm.PreconditionFailed("HOLDER_VERIFICATION_UNAVAILABLE", "this deployment cannot verify a holder")
	}
	if done, err := s.replayed(ctx, s.db, in.Holder.TransferID, in.CommandID); err != nil || done {
		return err
	}
	t, err := s.verificationRow(ctx, s.db, in.Holder.TransferID)
	if err != nil {
		return err
	}
	if t.state != StateHolderVerificationPending {
		return fsm.PreconditionFailed(ReasonHolderScope, "this transfer is %s, not waiting for a capture", t.state)
	}
	c, err := s.challenge(ctx, s.db, in.ChallengeID)
	if err != nil {
		return err
	}
	if err := s.acceptable(c, in, t); err != nil {
		return err
	}
	// One capture answers one challenge, once: a capture already submitted —
	// here or in any other transfer — is not an answer to this one.
	var seen bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM capture_challenges WHERE capture_digest = $1)`, in.Digest).
		Scan(&seen); err != nil {
		return fmt.Errorf("transfer: look for the capture: %w", err)
	}
	if seen {
		return fsm.PreconditionFailed(ReasonCaptureDuplicate, "this capture has been submitted already")
	}

	// The capture is the platform's to name: both evaluations of it carry the
	// same id, so a split capture cannot pass itself off as one.
	capture := Capture{
		TransferID: t.id, CaptureID: uuid.Must(uuid.NewV7()), Ref: in.Ref, DurationMS: in.DurationMS,
		Challenge: Challenge{ChallengeID: c.id, ActiveSequence: c.sequence, RespondBy: c.respondBy,
			MinCaptureMS: c.minMS, MaxCaptureMS: c.maxMS, ServerNonce: in.ServerNonce, VisualCode: in.VisualCode},
	}
	outcome, err := s.evaluate(ctx, capture, t)
	if err != nil {
		return err
	}
	err = s.settleVerification(ctx, t, c, capture, in, outcome)
	if isUnique(err, "capture_challenges_capture_digest_key") {
		// Two uploads of one capture, racing: the second is not an answer.
		return fsm.PreconditionFailed(ReasonCaptureDuplicate, "this capture has been submitted already")
	}
	return err
}

// acceptable is §17.1's rejections before evaluation: a challenge that is not
// open, a capture that does not answer it, one outside the time bounds, and a
// capture already submitted. None of them is an evaluation, so none of them
// spends an attempt; the holder answers the same challenge again, or asks for
// a new one.
func (s *Service) acceptable(c challengeRow, in CaptureInput, t verificationRow) error {
	switch {
	case c.transfer != t.id || c.state != TokenIssued || !c.respondBy.After(time.Now()):
		return fsm.PreconditionFailed(ReasonChallengeNotOpen, "this challenge cannot be answered")
	case len(in.Digest) != 32:
		return fsm.PreconditionFailed(ReasonCaptureRejected, "a capture is named by its SHA-256")
	case in.DurationMS < c.minMS || in.DurationMS > c.maxMS:
		return fsm.PreconditionFailed(ReasonCaptureRejected, "a capture lasts between %d and %d ms", c.minMS, c.maxMS)
	}
	nonceHash, err := codeDigest(s.digests, challengeKind, "nonce", in.ServerNonce)
	if err != nil {
		return err
	}
	visualHash, err := codeDigest(s.digests, challengeKind, "visual", in.VisualCode)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(nonceHash, c.nonceHash) != 1 ||
		subtle.ConstantTimeCompare(visualHash, c.visualHash) != 1 {
		return fsm.PreconditionFailed(ReasonChallengeNotOpen, "this capture does not answer this challenge")
	}
	// The consent the challenge was issued for must still be the consent that
	// was captured (control C5): a capture cannot be carried to another one.
	if t.consentState != consent.StateCaptured || subtle.ConstantTimeCompare(c.artefactDigest, t.artefactDigest) != 1 {
		return fsm.PreconditionFailed(ReasonConsentNotOpen, "this capture's consent is not the one that was confirmed")
	}
	return nil
}

// outcome is what one capture came to: the evidence to record, the transfer's
// next state, and what the consent becomes.
type outcome struct {
	liveness *verification.Finding
	match    *verification.Finding
	trigger  fsm.Trigger
	reason   string
	// granted is holder verification passing: the consent becomes GRANTED and
	// the holder's session is widened.
	granted bool
}

// evaluate runs §18.2's matrix over one capture. Liveness first, and the match
// only if a live person was there.
func (s *Service) evaluate(ctx context.Context, capture Capture, t verificationRow) (outcome, error) {
	live, err := s.opts.Presence.Liveness(ctx, capture)
	if err != nil {
		// A provider that cannot answer is not a verdict. Nothing is spent:
		// the same challenge can be answered again.
		return outcome{}, fmt.Errorf("transfer: the liveness provider could not evaluate this capture: %w", err)
	}
	liveness := s.bind(live.Finding, capture, live.Assertions)
	out := outcome{liveness: &liveness}

	// HG-CAPTURE: what the platform cannot see for itself, the provider must
	// assert. Without it a live person answers the challenge while a
	// photograph of someone else is matched.
	if !live.Assertions.ChallengeObserved || !live.Assertions.SingleFaceThroughout {
		liveness.Result, liveness.ReasonCodes = verification.ResultFail, []string{ReasonCaptureIntegrity}
		out.liveness = &liveness
		out.trigger, out.reason = TriggerLivenessFailed, ReasonCaptureIntegrity
		return out, nil
	}
	switch liveness.Result {
	case verification.ResultFail:
		out.trigger, out.reason = TriggerLivenessFailed, ReasonLivenessFailed
		return out, nil
	case verification.ResultUnknown:
		out.trigger, out.reason = s.retryOr(t, TriggerRecordUnknown), ReasonHolderUnknown
		return out, nil
	}

	reference, err := s.opts.References.ForCredential(ctx, t.credential, t.id.String())
	if errors.Is(err, biometricref.ErrReferenceUnavailable) {
		// There is nothing to match against. The holder is told to refresh
		// with the bank that verified them; no relier learns why.
		unknown := s.bind(verification.Finding{
			Result: verification.ResultUnknown, ReasonCodes: []string{ReasonReferenceMissing},
			Provenance: s.platformProvenance(), ObservedAt: time.Now().UTC(), ValidFor: time.Hour,
		}, capture, Assertions{})
		out.match = &unknown
		out.trigger, out.reason = TriggerInconclusive, ReasonReferenceMissing
		return out, nil
	}
	if err != nil {
		return outcome{}, err
	}
	defer reference.Zero()

	matched, err := s.opts.Presence.Match(ctx, capture, Probe{FaceTrackID: live.Assertions.FaceTrackID}, reference)
	if err != nil {
		return outcome{}, fmt.Errorf("transfer: the matcher could not evaluate this capture: %w", err)
	}
	match := s.bind(matched.Finding, capture, matched.Assertions)
	out.match = &match
	// The match must have been computed over the frames liveness was computed
	// over, and over the face liveness tracked (F26, contract P5): otherwise
	// the two evaluations are of two different people.
	if !matched.Assertions.SameFramesAsLiveness || matched.Assertions.FaceTrackID != live.Assertions.FaceTrackID {
		match.Result, match.ReasonCodes = verification.ResultFail, []string{ReasonCaptureIntegrity}
		out.match = &match
		out.trigger, out.reason = TriggerLivenessFailed, ReasonCaptureIntegrity
		return out, nil
	}
	switch match.Result {
	case verification.ResultPass:
		out.trigger, out.granted = TriggerHolderVerified, true
	case verification.ResultFail:
		out.trigger, out.reason = TriggerHolderMismatch, ReasonHolderMismatch
	default:
		out.trigger, out.reason = s.retryOr(t, TriggerRecordUnknown), ReasonHolderUnknown
	}
	return out, nil
}

// retryOr is the attempt cap: another attempt while the transfer has one left,
// and INCONCLUSIVE when it has not.
func (s *Service) retryOr(t verificationRow, retry fsm.Trigger) fsm.Trigger {
	if t.attempts+1 < s.opts.HolderAttempts {
		return retry
	}
	return TriggerInconclusive
}

// bind ties a finding to the capture and challenge the platform issued, not to
// whatever a provider says they were, and records the face that was tracked,
// so a reviewer can see that both evaluations were of one face.
func (s *Service) bind(f verification.Finding, capture Capture, a Assertions) verification.Finding {
	captureID, challengeID := capture.CaptureID, capture.Challenge.ChallengeID
	f.CaptureID, f.ChallengeID = &captureID, &challengeID
	if a.FaceTrackID != "" {
		if f.Signals == nil {
			f.Signals = map[string]any{}
		}
		f.Signals["face_track_id"] = a.FaceTrackID
	}
	return f
}

// platformProvenance is the platform speaking for itself, where there is no
// provider to speak: a reference that cannot be opened is the platform's own
// finding.
func (s *Service) platformProvenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: "ukyc-transfer", ProviderVersion: "v1", ProviderClass: verification.ClassValidated,
		ThresholdsVersion: "transfer-v1", ModelID: "none", ModelVersion: "none", WeightsDigest: "sha256:none",
	}
}

// settleVerification writes what the capture came to: the challenge spent, the
// evidence recorded, the transfer moved, and the consent granted or revoked —
// one unit, so a holder is never verified without their consent being granted,
// and a failure never leaves a consent standing (§30.14 rows 16–19).
func (s *Service) settleVerification(ctx context.Context, t verificationRow, c challengeRow, capture Capture, in CaptureInput,
	out outcome) error {
	// The standing permission is granted or revoked with the disclosure, so
	// its lock is taken with the rest.
	standing, err := s.standingLocks(ctx, t.id)
	if err != nil {
		return err
	}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, append([]applier.LockRef{s.lock(t.id),
			codeLock(ChallengeMachine, "capture_challenges", s.platform, c.id),
			consent.LockRef(s.platform, t.consentID)}, standing...)...); err != nil {
			return err
		}
		fresh, err := s.verificationRow(ctx, u.Tx(), t.id)
		if err != nil {
			return err
		}
		live, err := s.liveChallenge(ctx, u.Tx(), t.id)
		if err != nil {
			return err
		}
		if fresh.state != StateHolderVerificationPending || live != c.id {
			// Another capture answered first, or the transfer moved on. This
			// evaluation is of a challenge that no longer stands.
			return fsm.PreconditionFailed(ReasonChallengeNotOpen, "this challenge cannot be answered")
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[TokenState]{
			Machine: ChallengeMachine, Table: "capture_challenges", IDColumn: "challenge_id", ID: c.id, TenantID: s.platform,
			Columns: map[string]any{"redeemed_at": applier.Now, "capture_digest": in.Digest},
			// The platform spends the challenge, because the platform is what
			// evaluated the capture that answers it.
			Command: applier.Command{Trigger: TriggerRedeemToken, Actor: s.service(), CommandID: in.CommandID + ":challenge"},
		}); err != nil {
			return err
		}

		columns := map[string]any{
			"capture_id": capture.CaptureID, "holder_verification_attempts": fresh.attempts + 1,
		}
		record := func(kind verification.EvidenceType, f *verification.Finding, column string) error {
			if f == nil {
				return nil
			}
			f.InputDigest = in.Digest
			id, err := s.opts.Evidence.RecordTransferEvidenceIn(ctx, u, verification.TransferEvidence{
				TenantID: s.platform, InstitutionID: t.relier, TransferID: t.id, Type: kind, Finding: *f,
				CommandID: in.CommandID + ":" + string(kind),
			})
			if err != nil {
				return err
			}
			columns[column] = id
			return nil
		}
		if err := record(verification.EvidenceLiveness, out.liveness, "liveness_evidence_id"); err != nil {
			return err
		}
		if err := record(verification.EvidenceHolderMatch, out.match, "holder_match_evidence_id"); err != nil {
			return err
		}

		var reasons []string
		if out.reason != "" {
			reasons = []string{out.reason}
			if out.trigger != TriggerRecordUnknown {
				columns["terminal_reason_code"] = out.reason
			}
		}
		if out.granted {
			// From here the relier may know which institution verified its
			// customer: the holder has been verified, so the transfer is no
			// longer something a relier could probe for a credential's status
			// (§15.6).
			columns["holder_verified_at"] = applier.Now
			// The grant and the verification are one fact (B3): the consent
			// becomes usable exactly when the holder has been verified for the
			// transfer it was given for.
			if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
				Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: t.consentID, TenantID: s.platform,
				Columns: map[string]any{"granted_at": applier.Now, "granted_by": "holder:" + in.Holder.SessionID.String()},
				Command: applier.Command{Trigger: consent.TriggerVerify, Actor: s.service(),
					CommandID: in.CommandID + ":consent"},
			}); err != nil {
				return err
			}
			// The standing permission the holder gave alongside it becomes
			// usable at the same moment and for the same reason: it was given
			// for this holder, verified for this presentation.
			if err := s.grantStanding(ctx, u, in, t.id); err != nil {
				return err
			}
			if _, err := u.Tx().Exec(ctx, `UPDATE holder_sessions SET scope = 'VERIFIED_HOLDER' WHERE holder_session_id = $1`,
				in.Holder.SessionID); err != nil {
				return fmt.Errorf("transfer: widen the holder session: %w", err)
			}
		}
		if terminal(out.trigger) {
			// The transfer is over: a consent the holder gave for it goes with
			// it, so nothing can be used afterwards.
			if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
				Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: t.consentID, TenantID: s.platform,
				Columns: map[string]any{"revoked_at": applier.Now, "revocation_reason": consent.ReasonSessionFailed},
				Command: applier.Command{Trigger: consent.TriggerRevoke, Actor: s.service(),
					CommandID: in.CommandID + ":consent", ReasonCodes: []string{consent.ReasonSessionFailed}},
			}); err != nil {
				return err
			}
			if err := s.endStanding(ctx, u, t.id, consent.TriggerRevoke, consent.ReasonSessionFailed,
				in.CommandID, s.service()); err != nil {
				return err
			}
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: t.id,
			TenantID: s.platform, Columns: columns,
			Command: applier.Command{Trigger: out.trigger, Actor: s.service(), CommandID: in.CommandID, ReasonCodes: reasons},
		})
		return err
	})
}

// terminal says whether a holder-verification outcome ends the transfer.
func terminal(trigger fsm.Trigger) bool {
	switch trigger {
	case TriggerLivenessFailed, TriggerHolderMismatch, TriggerInconclusive:
		return true
	}
	return false
}
