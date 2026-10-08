package transfer_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// toConsent carries a transfer to CREDENTIAL_VALIDATED, where a consent is
// drafted and the holder is asked, and returns the holder's live session.
func (w world) toConsent(t *testing.T, person string, ask ...func(*transfer.RequestInput)) (transfer.Session, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	cred, _ := w.s.IssuedBound(t, w.issuer, person)
	in := transfer.RequestInput{}
	for _, fn := range ask {
		fn(&in)
	}
	r, err := w.ask(in)
	must(t, err)
	sess := w.engage(t, r.RequestCode.QR)
	must(t, w.svc.Select(ctx, transfer.SelectInput{Holder: sess.Holder, Code: w.share(t, cred).Code.QR, CommandID: uuid.NewString()}))
	w.trusted(t)
	must(t, w.s.Validator.Validate(ctx, r.TransferID))
	return sess, r.TransferID
}

// holder re-reads a session, so its scope is the one the database holds and
// not the one the test remembers.
func (w world) holder(t *testing.T, sess transfer.Session) transfer.Holder {
	t.Helper()
	h, err := w.svc.Authenticate(context.Background(), sess.Token)
	must(t, err)
	return h
}

// disclosure names the consent these tests mean. A transfer carries two: the
// disclosure the holder answers, and the standing update permission offered
// beside it — which is DENIED whenever the holder does not opt in, as these
// tests' holders do not. Selecting by transfer alone returns whichever row the
// database happens to yield first, which is not a property of the code.
var disclosure = string(consent.TypeTransferDisclosure)

func (w world) consentState(t *testing.T, transferID uuid.UUID) (state string, captured, granted, denied bool) {
	t.Helper()
	must(t, w.s.Pool.QueryRow(context.Background(), `
		SELECT state, captured_at IS NOT NULL, granted_at IS NOT NULL, denied_at IS NOT NULL
		  FROM consents WHERE transfer_session_id = $1 AND consent_type = $2`,
		transferID, disclosure).Scan(&state, &captured, &granted, &denied))
	return state, captured, granted, denied
}

// §23.4 and §30.14 row 12: the holder reads the platform's own text, and
// confirms it by the digest of what they were shown. The text names both
// institutions as the registry names them, says what would be sent, and says
// that the issuer is not told. Confirming records CAPTURED, not GRANTED: the
// grant waits for holder verification.
func TestTheHolderConfirmsTheTextTheyWereShown(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "consent-"+uuid.NewString()[:8])

	view, err := w.svc.Consent(ctx, w.holder(t, sess))
	must(t, err)
	if view.State != consent.StateRequested || view.RecipientName != "Relying Bank" || view.ProviderName != "Issuing Bank" {
		t.Fatalf("the consent the holder is shown: %+v", view)
	}
	for _, want := range []string{
		"Relying Bank asks to receive information about you that Issuing Bank has already verified",
		"to open an account for you",
		"your development test reference",
		"Issuing Bank is not told that you did this.",
		"You can say no",
	} {
		if !strings.Contains(view.Text, want) {
			t.Errorf("the text does not say %q:\n%s", want, view.Text)
		}
	}
	// The digest is of the text as the holder receives it, and it is the digest
	// the artefact committed to when the consent was drafted.
	sum := sha256.Sum256([]byte(view.Text))
	if view.Digest != base64.RawURLEncoding.EncodeToString(sum[:]) || view.Digest != view.Artefact.RenderedTextDigest {
		t.Fatalf("digest %s, artefact %s", view.Digest, view.Artefact.RenderedTextDigest)
	}

	command := uuid.NewString()
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: w.holder(t, sess), Digest: view.Digest, CommandID: command}))
	state, captured, granted, denied := w.consentState(t, transferID)
	if state != string(consent.StateCaptured) || !captured || granted || denied {
		t.Fatalf("the consent after confirming: %s, captured %v, granted %v, denied %v", state, captured, granted, denied)
	}
	if got := w.state(t, transferID); got != "CONSENT_CAPTURED" {
		t.Fatalf("the transfer after confirming: %s", got)
	}
	// The same command again changes nothing: a holder's retry is not a second
	// consent.
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: w.holder(t, sess), Digest: view.Digest, CommandID: command}))
	if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateCaptured) {
		t.Fatalf("a repeated command left the consent %s", state)
	}

	// The audit names the session, never a person: the platform drafted the
	// consent, and the holder answered it.
	seen := map[string]string{}
	rows, err := w.s.Pool.Query(ctx, `
		SELECT audit_type, actor_type || ' ' || actor_id FROM audit_records
		 WHERE tenant_id = $1 AND target_id = ANY($2) AND audit_type LIKE '%CONSENT%'`,
		w.s.Platform, []string{transferID.String(), view.ConsentID.String()})
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var auditType, actor string
		must(t, rows.Scan(&auditType, &actor))
		seen[auditType] = actor
	}
	must(t, rows.Err())
	holderActor := "HOLDER holder:" + sess.SessionID.String()
	for auditType, want := range map[string]string{
		"CONSENT_REQUESTED": "SERVICE svc_transfer", "CONSENT_CAPTURED": holderActor,
		"TRANSFER_CONSENT_CAPTURED": holderActor,
	} {
		if seen[auditType] != want {
			t.Errorf("%s was recorded by %q, want %q", auditType, seen[auditType], want)
		}
	}

	var elsewhere int
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_records WHERE target_id = $1 AND tenant_id <> $2`,
		transferID.String(), w.s.Platform).Scan(&elsewhere))
	if elsewhere != 0 {
		t.Fatalf("%d records of this transfer live in another tenant's chain", elsewhere)
	}
}

// Binding guarantee B1: what is recorded is what was shown. A confirmation
// that does not present the digest of the text shown is refused, and so is one
// from a holder the platform has not carried that far, or one for a consent
// that has already been answered.
func TestAConsentIsOnlyTheTextThatWasShown(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "mismatch-"+uuid.NewString()[:8])
	h := w.holder(t, sess)
	view, err := w.svc.Consent(ctx, h)
	must(t, err)

	wrong := base64.RawURLEncoding.EncodeToString(sha256.New().Sum(nil))
	err = w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: wrong, CommandID: uuid.NewString()})
	if reasonOf(err) != transfer.ReasonConsentTextMismatch {
		t.Fatalf("a confirmation of other text: %v", err)
	}
	if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateRequested) {
		t.Fatalf("the refused confirmation left the consent %s", state)
	}
	if got := w.state(t, transferID); got != "CREDENTIAL_VALIDATED" {
		t.Fatalf("the refused confirmation left the transfer %s", got)
	}

	// A holder who has not chosen a credential sees no consent and confirms
	// none: this is the first step that needs more than ENGAGED.
	engaged := w.engage(t, w.request(t).RequestCode.QR)
	if _, err := w.svc.Consent(ctx, engaged.Holder); reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a holder at ENGAGED read a consent: %v", err)
	}
	if err := w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: engaged.Holder, Digest: view.Digest,
		CommandID: uuid.NewString()}); reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a holder at ENGAGED confirmed a consent: %v", err)
	}

	// Answered once, it is closed: a second answer is refused whichever way it
	// goes, and the transfer stays where the first answer left it.
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest, CommandID: uuid.NewString()}))
	for _, second := range []func() error{
		func() error {
			return w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest, CommandID: uuid.NewString()})
		},
		func() error {
			return w.svc.DenyConsent(ctx, transfer.ConsentDecision{Holder: h, CommandID: uuid.NewString()})
		},
	} {
		if err := second(); reasonOf(err) != transfer.ReasonConsentNotOpen {
			t.Fatalf("a consent was answered twice: %v", err)
		}
	}
	if got := w.state(t, transferID); got != "CONSENT_CAPTURED" {
		t.Fatalf("the transfer after a refused second answer: %s", got)
	}
}

// The text is shown only while it is still the text the artefact committed to.
// A recipient renamed in the registry after the consent was drafted would
// render other words, so the holder is shown nothing rather than words their
// confirmation was not asked for — and the artefact itself cannot be moved to
// match, because a consent is immutable but for its lifecycle.
func TestAConsentWhoseTextWouldRenderDifferentlyIsNotShown(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "renamed-"+uuid.NewString()[:8])
	h := w.holder(t, sess)
	view, err := w.svc.Consent(ctx, h)
	must(t, err)

	if _, err := w.s.Pool.Exec(ctx, `
		UPDATE consents SET artefact = jsonb_set(artefact, '{rendered_text_digest}', '"other"') WHERE consent_id = $1`,
		view.ConsentID); err == nil {
		t.Fatal("the consent artefact was changed under the holder")
	}
	_, err = w.s.Pool.Exec(ctx, `UPDATE institutions SET display_name = $2 WHERE institution_id = $1`,
		w.relier.InstitutionID, "Relying Bank (renamed)")
	must(t, err)

	if _, err := w.svc.Consent(ctx, h); err == nil {
		t.Fatal("a consent was shown whose text is not the text it committed to")
	}
	if err := w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest,
		CommandID: uuid.NewString()}); err == nil {
		t.Fatal("a consent was confirmed whose text is not the text it committed to")
	}
	if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateRequested) {
		t.Fatalf("the refused confirmation left the consent %s", state)
	}
}

// A consent is open only while its transfer is, and the transfer's end takes
// it along (§30.14): cancelling revokes a consent the holder had answered,
// with the reason that ended it, and nothing more can be answered after.
func TestACancelledTransferTakesItsConsentWithIt(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "cancelled-"+uuid.NewString()[:8])
	h := w.holder(t, sess)
	view, err := w.svc.Consent(ctx, h)
	must(t, err)
	must(t, w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest, CommandID: uuid.NewString()}))
	must(t, w.svc.Cancel(ctx, transfer.CancelInput{TransferID: transferID,
		Actor: applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + h.SessionID.String()}, CommandID: uuid.NewString()}))

	var state, reason string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT state, coalesce(revocation_reason, '') FROM consents
		 WHERE transfer_session_id = $1 AND consent_type = $2`,
		transferID, disclosure).Scan(&state, &reason))
	if state != string(consent.StateRevoked) || reason != consent.ReasonSessionCancelled {
		t.Fatalf("the consent of a cancelled transfer: %s (%s)", state, reason)
	}
	if err := w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest,
		CommandID: uuid.NewString()}); reasonOf(err) != transfer.ReasonConsentNotOpen {
		t.Fatalf("a cancelled transfer's consent was answered: %v", err)
	}
}

// And a transfer whose time ran out expires the consent it was asked for, so
// nothing stays open behind it.
func TestAnExpiredTransferExpiresItsConsent(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, func(o *transfer.Options) { o.TransferTTL = 2 * time.Second })
	sess, transferID := w.toConsent(t, "timed-out-"+uuid.NewString()[:8])
	h := w.holder(t, sess)
	view, err := w.svc.Consent(ctx, h)
	must(t, err)
	w.waitUntilOver(t, transferID)

	// Past its validity, a consent is not open to answer, whoever asks and
	// whatever they present — before any sweep has touched it.
	if err := w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: view.Digest,
		CommandID: uuid.NewString()}); reasonOf(err) != transfer.ReasonConsentNotOpen {
		t.Fatalf("a consent past its validity was answered: %v", err)
	}
	must(t, w.svc.Expire(ctx, transferID))
	var state string
	must(t, w.s.Pool.QueryRow(ctx, `SELECT state FROM consents
		 WHERE transfer_session_id = $1 AND consent_type = $2`, transferID, disclosure).Scan(&state))
	if state != string(consent.StateExpired) {
		t.Fatalf("the consent of an expired transfer: %s", state)
	}
}

// waitUntilOver waits for a transfer's time — and with it its consent's
// validity — to run out.
func (w world) waitUntilOver(t *testing.T, transferID uuid.UUID) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var over bool
		must(t, w.s.Pool.QueryRow(context.Background(), `
			SELECT valid_until <= now() FROM consents
			 WHERE transfer_session_id = $1 AND consent_type = $2`, transferID, disclosure).Scan(&over))
		if over {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the transfer's time did not run out")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// §30.14 row 13: declining ends the transfer, with its reason, and nothing is
// sent. The relier is told only that the holder did not complete.
// T-TR-01 (F28): the holder declines, and the transfer ends at CONSENT_DENIED.
func TestTheHolderDeclinesAndTheTransferEnds(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "declined-"+uuid.NewString()[:8])
	h := w.holder(t, sess)

	must(t, w.svc.DenyConsent(ctx, transfer.ConsentDecision{Holder: h, CommandID: uuid.NewString()}))
	state, captured, granted, denied := w.consentState(t, transferID)
	if state != string(consent.StateDenied) || captured || granted || !denied {
		t.Fatalf("the consent after declining: %s, captured %v, granted %v, denied %v", state, captured, granted, denied)
	}
	var reason string
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT state || ' ' || coalesce(terminal_reason_code, '') FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1`, transferID).Scan(&reason))
	if reason != "CONSENT_DENIED "+transfer.ReasonConsentDenied {
		t.Fatalf("the transfer after declining: %s", reason)
	}
	view, err := transfer.RelierProjection(ctx, w.s.Pool, w.relier.InstitutionID, transferID)
	must(t, err)
	if view.Status != transfer.RelierNotCompleted || view.CoarseReason != transfer.CoarseHolderIncomplete {
		t.Fatalf("the relier's view of a declined transfer: %+v", view)
	}
	// A declined transfer is over: the holder's session no longer carries it.
	if err := w.svc.CaptureConsent(ctx, transfer.ConsentDecision{Holder: h, Digest: "any", CommandID: uuid.NewString()}); err == nil {
		t.Fatal("a declined consent was confirmed afterwards")
	}
}

// §30.14 row 17: taking a consent back is for a holder the platform has
// verified, and for a consent that was granted. Nothing else revokes.
// (The grant itself is holder verification's, and the path from there is
// tested with it.)
func TestOnlyAVerifiedHolderRevokesAGrantedConsent(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	sess, transferID := w.toConsent(t, "revoke-"+uuid.NewString()[:8])
	h := w.holder(t, sess)

	if err := w.svc.RevokeConsent(ctx, h, uuid.NewString()); reasonOf(err) != transfer.ReasonHolderScope {
		t.Fatalf("a holder at %s revoked a consent: %v", h.Scope, err)
	}
	if state, _, _, _ := w.consentState(t, transferID); state != string(consent.StateRequested) {
		t.Fatalf("the refused revocation left the consent %s", state)
	}
	if err := w.svc.RevokeConsent(ctx, transfer.Holder{SessionID: h.SessionID, TransferID: h.TransferID,
		Scope: transfer.ScopeVerifiedHolder}, uuid.NewString()); reasonOf(err) != transfer.ReasonConsentNotOpen {
		t.Fatalf("a consent that was never granted was revoked: %v", err)
	}
	if err := w.svc.RevokeConsent(ctx, transfer.Holder{SessionID: h.SessionID, TransferID: h.TransferID,
		Scope: transfer.ScopeVerifiedHolder}, ""); err == nil {
		t.Fatal("a revocation without a command was accepted")
	}
}

// B5: a change carries a token derived from the session, so a page on another
// origin, holding only the cookie, cannot make one. The token is the session's
// alone and is not stored.
func TestTheHoldersTokenIsTheirSessions(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	first := w.engage(t, w.request(t).RequestCode.QR)
	second := w.engage(t, w.request(t).RequestCode.QR)

	token, err := w.svc.CSRFToken(first.Holder)
	must(t, err)
	again, err := w.svc.CSRFToken(first.Holder)
	must(t, err)
	other, err := w.svc.CSRFToken(second.Holder)
	must(t, err)
	if token == "" || token != again || token == other {
		t.Fatalf("tokens %q, %q, %q", token, again, other)
	}
	must(t, w.svc.CheckCSRF(first.Holder, token))
	for _, wrong := range []string{"", other, token + "x", strings.ToUpper(token)} {
		err := w.svc.CheckCSRF(first.Holder, wrong)
		if !fsm.IsCode(err, fsm.CodeForbidden) || reasonOf(err) != "CSRF_TOKEN_INVALID" {
			t.Fatalf("token %q was accepted: %v", wrong, err)
		}
	}
	// Nothing of the token is in the session's row: it is derived, not kept.
	var stored int
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM holder_sessions h WHERE h.holder_session_id = $1 AND h::text LIKE '%' || $2 || '%'`,
		first.SessionID, token).Scan(&stored))
	if stored != 0 {
		t.Fatal("the token is stored")
	}
}
