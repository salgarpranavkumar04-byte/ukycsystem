package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/testenv"
)

// A relier reads its own graph over the API, and manages it: its links for its
// own block, one link with the presentations behind it, and the lifecycle with
// a reason. The issuer, asking the same endpoints, finds nothing.
func TestARelierReadsAndManagesItsOwnLinksOverTheAPI(t *testing.T) {
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	delivered := s.Delivered(t, issuer, relier, "graph-"+uuid.NewString()[:8])
	s.Retrieve(t, relier, delivered.TransferID)

	srv := s.Server(t)
	rp := client{t, srv, s.Key(t, relier, auth.RoleOnboarding, auth.RoleRelier)}
	created := rp.post("/api/v1/verification-sessions", map[string]any{
		"subtype": "CLAIMS", "transfer_session_id": delivered.TransferID.String(),
	}).must(t, http.StatusCreated)
	block := created.str("block_id")
	s.Drive(t, relier, uuid.MustParse(created.str("session_id")))

	list := rp.get("/api/v1/reliance-links?block_id="+block).must(t, http.StatusOK)
	links, _ := list.body["links"].([]any)
	if len(links) != 1 {
		t.Fatalf("the relier sees %s", list.raw)
	}
	first, _ := links[0].(map[string]any)
	linkID, _ := first["link_id"].(string)
	if first["state"] != "ACTIVE" || first["link_type"] != "CREDENTIAL_RELIANCE" {
		t.Fatalf("link %v", first)
	}
	if first["issuer_institution_id"] != issuer.InstitutionID.String() {
		t.Fatalf("the link names issuer %v", first["issuer_institution_id"])
	}

	detail := rp.get("/api/v1/reliance-links/"+linkID).must(t, http.StatusOK)
	basis, _ := detail.body["basis"].([]any)
	if len(basis) != 1 {
		t.Fatalf("%d basis rows: %s", len(basis), detail.raw)
	}
	// The relier's own record of what it relied on names nothing of the
	// issuer's: not its block, not its credential.
	if body := string(detail.raw); strings.Contains(body, delivered.BlockID.String()) ||
		strings.Contains(body, delivered.CredentialID.String()) {
		t.Fatalf("the link's detail names the issuer's records: %s", body)
	}

	// The lifecycle, with a reason each time.
	rp.post("/api/v1/reliance-links/"+linkID+"/suspend", map[string]any{"reason_code": "INVESTIGATION"}).
		must(t, http.StatusOK)
	if got := rp.get("/api/v1/reliance-links/"+linkID).must(t, http.StatusOK); got.body["link"].(map[string]any)["state"] != "SUSPENDED" {
		t.Fatalf("after suspending: %s", got.raw)
	}
	rp.post("/api/v1/reliance-links/"+linkID+"/reinstate", map[string]any{"reason_code": "INVESTIGATION"}).
		must(t, http.StatusOK)
	reinstated := rp.post("/api/v1/reliance-links/"+linkID+"/revoke", map[string]any{"reason_code": "RELIER_DECISION"}).
		must(t, http.StatusOK)
	if reinstated.str("state") != "REVOKED" {
		t.Fatalf("after revoking: %s", reinstated.raw)
	}
	// A reason is required, and the history holds every change.
	rp.post("/api/v1/reliance-links/"+linkID+"/suspend", map[string]any{}).must(t, http.StatusBadRequest)
	history := rp.get("/api/v1/reliance-links/"+linkID).must(t, http.StatusOK)
	events, _ := history.body["events"].([]any)
	if len(events) != 3 {
		t.Fatalf("%d events: %s", len(events), history.raw)
	}

	// The issuer sees none of it: not the list, not the link.
	issuerClient := client{t, srv, s.Key(t, issuer.Tenant, auth.RoleOnboarding, auth.RoleRelier)}
	if got := issuerClient.get("/api/v1/reliance-links?block_id="+block).must(t, http.StatusOK); len(got.body["links"].([]any)) != 0 {
		t.Fatalf("the issuer sees %s", got.raw)
	}
	issuerClient.get("/api/v1/reliance-links/"+linkID).must(t, http.StatusNotFound)
	issuerClient.post("/api/v1/reliance-links/"+linkID+"/suspend", map[string]any{"reason_code": "INVESTIGATION"}).
		must(t, http.StatusNotFound)
}
