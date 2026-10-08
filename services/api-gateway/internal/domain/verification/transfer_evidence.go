package verification

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/kernel/applier"
)

// TransferEvidence is a finding a credential transfer records (docs/phase-1/04
// §15.4): the credential's authenticity and validity, and the presenter's
// liveness and holder match. It belongs to the transfer, not to a
// verification session, and is always in the presentation context.
type TransferEvidence struct {
	// TenantID is the transfer's tenant (the platform's); InstitutionID the
	// relier's, under whose key the input digest is kept.
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	TransferID    uuid.UUID
	Type          EvidenceType
	Finding       Finding
	CommandID     string
}

var transferEvidence = []EvidenceType{EvidenceCredentialAuthenticity, EvidenceCredentialValidity, EvidenceLiveness, EvidenceHolderMatch}

// RecordTransferEvidenceIn records a transfer's evidence inside the caller's
// unit, so the finding and the transfer's move are one fact.
func (c *Checks) RecordTransferEvidenceIn(ctx context.Context, u *applier.Unit, e TransferEvidence) (uuid.UUID, error) {
	if e.TenantID == uuid.Nil || e.InstitutionID == uuid.Nil || e.TransferID == uuid.Nil || e.CommandID == "" {
		return uuid.Nil, errors.New("verification: transfer evidence names its tenant, institution, transfer and command")
	}
	if !slices.Contains(transferEvidence, e.Type) {
		return uuid.Nil, errors.New("verification: a transfer records authenticity, validity, liveness or holder-match evidence")
	}
	if err := e.Finding.validate(e.Type); err != nil {
		return uuid.Nil, err
	}
	keyed, _, err := c.keys.Index(e.InstitutionID.String(), "evidence_input", e.Finding.InputDigest)
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.Must(uuid.NewV7())
	transfer := e.TransferID
	return id, c.recordEvidence(ctx, u, evidenceRecord{
		evidenceID: id, tenantID: e.TenantID, institutionID: e.InstitutionID, transferID: &transfer,
		evidenceType: e.Type, context: ContextCredentialPresentation, finding: e.Finding,
		keyedDigest: keyed, keyVersion: c.keys.Version(), commandID: e.CommandID,
	})
}
