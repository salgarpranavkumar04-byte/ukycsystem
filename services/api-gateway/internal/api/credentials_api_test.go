package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

func decoded(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("not base64url: %q", s)
	}
	return b
}

// §34.2 C and H over HTTP: an issuer asks for a credential for a VERIFIED
// session, reads it back — the exact bytes its key signed, and the receipt —
// suspends, reinstates and revokes it; and any other tenant reads the whole
// signed status list that shows it, never one index of it.
func TestAnIssuerIssuesReadsAndChangesItsCredentialOverTheAPI(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	bank := w.stack.IssuingTenant(t, false)
	w.agents.Add(t, bank.InstitutionID, "dev", bank.CredentialKey, bank.StatusKey)
	admin := client{t, w.srv, w.stack.Key(t, bank.Tenant, auth.RoleIssuerAdmin)}
	session, _ := w.stack.Verified(t, bank.Tenant, "api-issued-"+uuid.NewString()[:8])

	key := "issue-" + uuid.NewString()
	job := admin.do(http.MethodPost, "/api/v1/verification-sessions/"+session.String()+"/issuance-jobs", nil, key).must(t, http.StatusCreated)
	if job.str("state") != "REQUESTED" {
		t.Fatalf("job %s", job.raw)
	}
	again := admin.post("/api/v1/verification-sessions/"+session.String()+"/issuance-jobs", nil).must(t, http.StatusCreated)
	if again.str("issuance_job_id") != job.str("issuance_job_id") {
		t.Fatalf("a second request made job %s beside %s", again.str("issuance_job_id"), job.str("issuance_job_id"))
	}
	if err := w.stack.Issuer.Advance(ctx, uuid.MustParse(job.str("issuance_job_id"))); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	done := admin.get("/api/v1/issuance-jobs/"+job.str("issuance_job_id")).must(t, http.StatusOK)
	if done.str("state") != "COMPLETED" || done.str("credential_id") == "" {
		t.Fatalf("job %s", done.raw)
	}

	id := done.str("credential_id")
	c := admin.get("/api/v1/credentials/"+id).must(t, http.StatusOK)
	var view struct {
		Envelope struct {
			SignedBytes string `json:"signed_bytes"`
			Sig         string `json:"sig"`
		} `json:"envelope"`
		Receipt struct {
			SignedBytes string `json:"signed_bytes"`
			LogSeq      int64  `json:"log_seq"`
		} `json:"receipt"`
		State        string `json:"state"`
		Digest       string `json:"credential_digest"`
		StatusListID string `json:"status_list_id"`
		StatusIndex  int    `json:"status_index"`
	}
	if err := json.Unmarshal(c.raw, &view); err != nil {
		t.Fatal(err)
	}
	signed := decoded(t, view.Envelope.SignedBytes)
	if _, err := signing.Verify(signing.Key{KeyID: bank.CredentialKey.KeyID(), Purpose: signing.PurposeCredentialSigning,
		Algorithm: signing.Ed25519, Public: bank.CredentialKey.PublicKey()}, signing.CtxCredential, signed, decoded(t, view.Envelope.Sig)); err != nil {
		t.Fatalf("the envelope is not the bytes the bank's key signed: %v", err)
	}
	sum := sha256.Sum256(signed)
	var receipt struct {
		Payload portable.ReceiptPayload `json:"payload"`
	}
	if err := json.Unmarshal(decoded(t, view.Receipt.SignedBytes), &receipt); err != nil {
		t.Fatal(err)
	}
	if view.State != "ACTIVE" || view.Digest != base64.RawURLEncoding.EncodeToString(sum[:]) ||
		receipt.Payload.CredentialDigest != view.Digest || receipt.Payload.LogSeq != view.Receipt.LogSeq {
		t.Fatalf("credential %s", c.raw)
	}

	if bad := admin.post("/api/v1/credentials/"+id+"/suspend", map[string]any{"reason_code": "BLOCK_SUSPENDED"}); bad.status != http.StatusUnprocessableEntity {
		t.Fatalf("an issuer giving the block's reason: %d %s", bad.status, bad.raw)
	}
	for _, step := range []struct{ op, reason, want string }{
		{"suspend", "INVESTIGATION", "SUSPENDED"}, {"reinstate", "INVESTIGATION_CLOSED", "ACTIVE"}, {"revoke", "ISSUER_REVOKED", "REVOKED"},
	} {
		got := admin.post("/api/v1/credentials/"+id+"/"+step.op, map[string]any{"reason_code": step.reason}).must(t, http.StatusOK)
		if got.str("state") != step.want {
			t.Fatalf("%s: %s", step.op, got.raw)
		}
	}

	// The credential routes are the issuer's: a key without issuer_admin, or
	// an institution that may not issue, is refused.
	w.onboarding.get("/api/v1/credentials/"+id).must(t, http.StatusForbidden)
	w.admin.get("/api/v1/credentials/"+id).must(t, http.StatusForbidden)

	if _, err := w.stack.Publisher.PublishDue(ctx, []uuid.UUID{bank.ID}, 10); err != nil {
		t.Fatalf("PublishDue: %v", err)
	}
	path := "/api/v1/trust/status-lists/" + bank.InstitutionID.String() + "/" + view.StatusListID
	list := w.onboarding.get(path).must(t, http.StatusOK)
	listSigned := decoded(t, list.str("signed_bytes"))
	obj, err := signing.Verify(signing.Key{KeyID: bank.StatusKey.KeyID(), Purpose: signing.PurposeStatusSigning, Algorithm: signing.Ed25519,
		Public: bank.StatusKey.PublicKey()}, signing.CtxStatusList, listSigned, decoded(t, list.str("sig")))
	if err != nil {
		t.Fatalf("the list is not the bank's: %v", err)
	}
	var p portable.StatusListPayload
	if err := portable.Strict(obj.Payload, &p); err != nil {
		t.Fatal(err)
	}
	bits, err := portable.DecodeBits(p)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := portable.Entry(bits, view.StatusIndex); v != portable.StatusRevoked {
		t.Fatalf("the list shows %d for a revoked credential", v)
	}
	w.onboarding.get("/api/v1/trust/status-lists/"+bank.InstitutionID.String()+"/sl-"+uuid.NewString()).must(t, http.StatusNotFound)
	// A list is read under the issuer that published it, and no other.
	w.onboarding.get("/api/v1/trust/status-lists/"+w.tenant.InstitutionID.String()+"/"+view.StatusListID).must(t, http.StatusNotFound)
	// §34.3: there is no per-index read.
	w.onboarding.get(path+"/"+strconv.Itoa(view.StatusIndex)).must(t, http.StatusNotFound)
}
