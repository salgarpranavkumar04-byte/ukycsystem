package transfer_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// §34.2 F: a transfer consent is the recipient's to read, and only once the
// holder has been verified. Before that a transfer says nothing at all, and a
// consent that could be read would say that the credential validated — which
// is the status oracle §15.6 exists to prevent.
func TestATransferConsentIsReadOnlyByItsRecipientAndOnlyAfterVerification(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	person := "read-consent-" + uuid.NewString()[:8]
	sess, transferID := w.captured(t, person)
	view, err := w.svc.Consent(ctx, w.holder(t, sess))
	must(t, err)

	// Before holder verification: not found, for the recipient as for anyone.
	for _, institution := range []uuid.UUID{w.relier.InstitutionID, w.issuer.InstitutionID} {
		if _, err := transfer.ReadConsent(ctx, w.s.Pool, institution, view.ConsentID); !fsm.IsCode(err, fsm.CodeNotFound) {
			t.Fatalf("institution %s read a consent before verification: %v", institution, err)
		}
	}

	challenge, err := w.svc.IssueChallenge(ctx, w.holder(t, sess), uuid.NewString())
	must(t, err)
	must(t, w.capture(t, sess, challenge, person))

	// After it: the recipient reads what it was given — the purpose, the exact
	// claims, the digest of the text the holder saw — and no one else does.
	record, err := transfer.ReadConsent(ctx, w.s.Pool, w.relier.InstitutionID, view.ConsentID)
	must(t, err)
	if record.Purpose != "ACCOUNT_OPENING" || len(record.Claims) != 1 || record.Claims[0] != "subject_token" {
		t.Fatalf("the consent the recipient reads: %+v", record)
	}
	if record.TextDigest != view.Digest || record.TransferID == nil || *record.TransferID != transferID ||
		record.State != "GRANTED" || record.GrantedAt == nil || record.CapturedAt == nil {
		t.Fatalf("the consent record: %+v", record)
	}
	if record.SessionID != nil {
		t.Fatalf("a transfer consent named a verification session: %v", record.SessionID)
	}
	for _, other := range []uuid.UUID{w.issuer.InstitutionID, w.s.RelyingTenant(t).InstitutionID} {
		if _, err := transfer.ReadConsent(ctx, w.s.Pool, other, view.ConsentID); !fsm.IsCode(err, fsm.CodeNotFound) {
			t.Fatalf("institution %s read another's consent: %v", other, err)
		}
	}
}

// An onboarding consent stays its own institution's, and is not visible to a
// relier that happens to know its id.
func TestAnOnboardingConsentIsOnlyItsInstitutionsToRead(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	session, _ := w.s.Enrolled(t, w.issuer.Tenant, "onboarding-consent-"+uuid.NewString()[:8])
	var consentID uuid.UUID
	must(t, w.s.Pool.QueryRow(ctx, `
		SELECT consent_id FROM consents WHERE session_id = $1 AND consent_type = 'BIOMETRIC_REUSE_ENROLLMENT'`,
		session).Scan(&consentID))

	record, err := transfer.ReadConsent(ctx, w.s.Pool, w.issuer.InstitutionID, consentID)
	must(t, err)
	if record.Type != "BIOMETRIC_REUSE_ENROLLMENT" || record.SessionID == nil || *record.SessionID != session ||
		record.TransferID != nil {
		t.Fatalf("the consent record: %+v", record)
	}
	if record.Claims != nil || record.Purpose != "" {
		t.Fatalf("an onboarding consent carried a transfer's fields: %+v", record)
	}
	if _, err := transfer.ReadConsent(ctx, w.s.Pool, w.relier.InstitutionID, consentID); !fsm.IsCode(err, fsm.CodeNotFound) {
		t.Fatalf("a relier read another institution's onboarding consent: %v", err)
	}
}
