//go:build dev

package e2e_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/testenv"
)

// Phase 2B (ADR-028, ADR-029): an initial KYC and an issuance in institution
// custody leave the institution holding the document, the claims and the
// signed credential, and uKYC holding none of them — only references,
// digests, the anchor and the credential's digest, status and receipt.
func TestInstitutionCustodyLeavesUKYCHoldingNoKYCData(t *testing.T) {
	s := testenv.New(t, testenv.WithInstitutionCustody())
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	credID, blockID := s.Issued(t, issuer, "custody-"+uuid.NewString()[:8])
	ctx := context.Background()

	var stored struct{ ovdClaims, blockClaims, credBytes, disclosures int }
	must(t, s.Pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM ovd_records o JOIN identity_block_versions v ON o.ovd_id = ANY(v.ovd_record_ids)
		         WHERE v.block_id = $1 AND (o.normalised_claims_ct IS NOT NULL OR o.material_id IS NOT NULL)),
		       (SELECT count(*) FROM identity_block_versions WHERE block_id = $1 AND claims_ct IS NOT NULL),
		       (SELECT count(*) FROM credentials WHERE credential_id = $2 AND signed_bytes IS NOT NULL),
		       (SELECT count(*) FROM credential_disclosures WHERE credential_id = $2)`, blockID, credID).
		Scan(&stored.ovdClaims, &stored.blockClaims, &stored.credBytes, &stored.disclosures))
	if stored.ovdClaims+stored.blockClaims+stored.credBytes+stored.disclosures != 0 {
		t.Fatalf("uKYC still holds KYC data: %+v", stored)
	}

	var anchor []byte
	must(t, s.Pool.QueryRow(ctx, `SELECT version_digest FROM identity_block_versions WHERE block_id = $1 AND version_no = 1`,
		blockID).Scan(&anchor))
	if len(anchor) != 32 {
		t.Fatal("the block version carries no anchor commitment")
	}

	inst := issuer.InstitutionID
	for _, k := range []institution.Kind{institution.KindSourceDocument, institution.KindDocumentClaims,
		institution.KindBlockClaims, institution.KindCredential, institution.KindCredentialOpenings} {
		if s.InstitutionMock.Count(inst, k) == 0 {
			t.Errorf("the institution holds no %s", k)
		}
	}
	raw, err := s.Institutions.Get(ctx, inst, institution.KindCredential, credID.String())
	must(t, err)
	var held credential.HeldCredential
	must(t, json.Unmarshal(raw, &held))
	var obj struct {
		Payload json.RawMessage `json:"payload"`
	}
	must(t, json.Unmarshal(held.SignedBytes, &obj))
	p, err := portable.ParsePayload(obj.Payload)
	must(t, err)
	if p.Schema != portable.SchemaV2 || p.AnchorCommitment == "" {
		t.Fatalf("the credential is %s with anchor %q, want v2 carrying the block's anchor", p.Schema, p.AnchorCommitment)
	}
	// Nor does the issuance job keep it: the signed bytes and signature went to
	// the issuer, and the job keeps the claim names.
	var jobBytes, jobSig bool
	var names []string
	must(t, s.Pool.QueryRow(ctx, `SELECT j.signing_object IS NOT NULL, j.signature IS NOT NULL, j.claim_names
		FROM issuance_jobs j JOIN credentials c ON c.issuance_job_id = j.issuance_job_id WHERE c.credential_id = $1`,
		credID).Scan(&jobBytes, &jobSig, &names))
	if jobBytes || jobSig || len(names) == 0 {
		t.Fatalf("the issuance job keeps bytes %v, signature %v, names %v", jobBytes, jobSig, names)
	}
	// Another institution holds none of it.
	if s.InstitutionMock.Count(uuid.New(), institution.KindCredential) != 0 {
		t.Fatal("an unrelated institution holds credentials")
	}
}
