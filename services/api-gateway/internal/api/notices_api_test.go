package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/testenv"
)

// A relier pulls what it has been told about its own links and acknowledges it.
// An issuer asking the same endpoint is told about its own records and nobody
// else's — which, for a credential its reliers rely on, is nothing.
func TestAnInstitutionPullsItsOwnNotices(t *testing.T) {
	ctx := t.Context()
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "noticed-" + uuid.NewString()[:8]
	delivered := s.Delivered(t, issuer, relier, person)
	s.Retrieve(t, relier, delivered.TransferID)

	srv := s.Server(t)
	rp := client{t, srv, s.Key(t, relier, auth.RoleOnboarding)}
	created := rp.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "CLAIMS", "transfer_session_id": delivered.TransferID.String(),
	}).must(t, http.StatusCreated)
	s.Drive(t, relier, uuid.MustParse(created.str("session_id")))

	// The issuer revokes, and the router carries it to the relier.
	if err := s.Statuses.Revoke(ctx, credential.StatusRequest{TenantID: issuer.ID,
		CredentialID: delivered.CredentialID, Actor: applier.Actor{Kind: fsm.ActorIssuer, ID: "prin_issuer"},
		ReasonCode: credential.ReasonIssuerRevoked, CommandID: uuid.NewString()}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	s.Route(t, issuer.ID, s.Platform)

	list := rp.get("/api/v1/notices?unacknowledged=true").must(t, http.StatusOK)
	notices, _ := list.body["notices"].([]any)
	if len(notices) != 1 {
		t.Fatalf("the relier sees %s", list.raw)
	}
	first, _ := notices[0].(map[string]any)
	if first["notice_type"] != "UPSTREAM_CREDENTIAL_REVOKED" || first["subject_type"] != "reliance_link" {
		t.Fatalf("notice %v", first)
	}
	// Nothing of the issuer's is in it: not its institution, not its credential.
	if body := string(list.raw); strings.Contains(body, issuer.InstitutionID.String()) ||
		strings.Contains(body, delivered.CredentialID.String()) {
		t.Fatalf("the notice names the issuer's records: %s", body)
	}

	noticeID, _ := first["notice_id"].(string)
	acked := rp.post("/api/v1/notices/"+noticeID+"/acknowledge", nil).must(t, http.StatusOK)
	if acked.str("acknowledged_at") == "" {
		t.Fatalf("acknowledgement %s", acked.raw)
	}
	if after := rp.get("/api/v1/notices?unacknowledged=true").must(t, http.StatusOK); len(after.raw) > 0 {
		list, _ := after.body["notices"].([]any)
		if len(list) != 0 {
			t.Fatalf("an acknowledged notice is still outstanding: %s", after.raw)
		}
	}

	// The issuer has been told nothing, and cannot acknowledge what it was not
	// told: another institution's notice does not exist.
	issuerKey := client{t, srv, s.Key(t, issuer.Tenant, auth.RoleIssuerAdmin)}
	if got := issuerKey.get("/api/v1/notices").must(t, http.StatusOK); len(got.body["notices"].([]any)) != 0 {
		t.Fatalf("the issuer sees %s", got.raw)
	}
	issuerKey.post("/api/v1/notices/"+noticeID+"/acknowledge", nil).must(t, http.StatusNotFound)
}
