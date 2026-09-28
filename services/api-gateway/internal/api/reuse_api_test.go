package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/testenv"
)

// Bank B opens its reuse session over the API, on a delivery it collected, and
// is told what the session is waiting for — never anything about the issuer's
// records beyond what the delivery already carried.
func TestAnInstitutionOnboardsOnADeliveryOverTheAPI(t *testing.T) {
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	delivered := s.Delivered(t, issuer, relier, "api-reuse-"+uuid.NewString()[:8])
	s.Retrieve(t, relier, delivered.TransferID)

	srv := s.Server(t)
	c := client{t, srv, s.Key(t, relier, auth.RoleOnboarding)}

	created := c.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "CLAIMS", "transfer_session_id": delivered.TransferID.String(),
	}).must(t, http.StatusCreated)
	if created.str("session_type") != "ONBOARDING_REUSE" || created.str("subtype") != "CLAIMS" {
		t.Fatalf("created %s", created.raw)
	}
	if created.str("transfer_session_id") != delivered.TransferID.String() {
		t.Fatalf("the session does not name its delivery: %s", created.raw)
	}
	if created.str("block_id") == "" {
		t.Fatalf("the session provisioned no block: %s", created.raw)
	}

	// A reuse session names its delivery, and a full one does not have one.
	c.post("/api/v1/verification-sessions", map[string]any{"subtype": "CLAIMS"}).must(t, http.StatusUnprocessableEntity)
	c.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "INITIAL", "transfer_session_id": delivered.TransferID.String(),
	}).must(t, http.StatusUnprocessableEntity)

	// And the session runs to its decision and its effects.
	session := uuid.MustParse(created.str("session_id"))
	s.Drive(t, relier, session)
	got := c.get("/api/v1/verification-sessions/"+session.String()).must(t, http.StatusOK)
	if got.str("state") != "VERIFIED" {
		t.Fatalf("the session is %s", got.raw)
	}
	decision, _ := got.body["decision"].(map[string]any)
	if decision == nil || decision["outcome"] != "VERIFIED" {
		t.Fatalf("decision %v", got.body["decision"])
	}
	// The relier's view carries no claim of the issuer's and no issuer id.
	if body := string(got.raw); strings.Contains(body, issuer.InstitutionID.String()) {
		t.Fatalf("the session view names the issuer: %s", body)
	}
}
