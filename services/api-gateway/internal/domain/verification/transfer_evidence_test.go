package verification_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// A transfer records the four findings §15.4 gives it, and nothing else: an
// onboarding check's evidence has no place on a transfer, and a finding must
// name the transfer it belongs to.
func TestATransferRecordsOnlyItsOwnKindsOfEvidence(t *testing.T) {
	ctx := context.Background()
	f := newChecksFixture(t)
	app, err := applier.New(f.pool, keyring(t), applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	finding := verification.Finding{
		Result: verification.ResultPass, InputDigest: make([]byte, 32),
		Provenance: verification.Provenance{ProviderID: "ukyc-verifier", ProviderVersion: "v1",
			ProviderClass: verification.ClassValidated, ThresholdsVersion: "verifier-v1"},
		ObservedAt: time.Now().UTC(), ValidFor: time.Hour,
	}
	record := func(e verification.TransferEvidence) error {
		return app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			_, err := f.checks.RecordTransferEvidenceIn(ctx, u, e)
			return err
		})
	}
	base := verification.TransferEvidence{TenantID: f.tenantID, InstitutionID: f.instID, TransferID: uuid.New(),
		Type: verification.EvidenceCredentialAuthenticity, Finding: finding, CommandID: uuid.NewString()}

	wrongType := base
	wrongType.Type = verification.EvidenceDocumentExpiry
	// Refused for what it is, before any row is attempted.
	if err := record(wrongType); err == nil || !strings.Contains(err.Error(), "liveness or holder-match") {
		t.Errorf("a transfer recorded a document check's evidence: %v", err)
	}
	noTransfer := base
	noTransfer.TransferID = uuid.Nil
	if err := record(noTransfer); err == nil {
		t.Error("evidence was recorded for no transfer")
	}
	noReason := base
	noReason.Finding.Result = verification.ResultFail
	if err := record(noReason); err == nil {
		t.Error("a failing finding was recorded with no reason")
	}
}
