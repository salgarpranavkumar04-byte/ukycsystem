package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/testenv"
)

// A relier reads its inbox over the API, reads one notice — which is what
// delivers it — and answers. Nothing in the answer or the notice names the
// issuer's customer, the issuer's lineage or another institution.
func TestARelierReadsAndAnswersItsInbox(t *testing.T) {
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	person := "inbox-" + uuid.NewString()[:8]
	relied := s.Linked(t, issuer, relier, person)

	// The customer is re-verified as someone else: a material change, in the
	// scope this relier was disclosed.
	ch := s.Change(t, issuer, relied.BlockID, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	s.Propagate(t, issuer.ID, s.Platform)
	if ch == uuid.Nil {
		t.Fatal("no change was recorded")
	}

	srv := s.Server(t)
	rp := client{t, srv, s.Key(t, relier, auth.RoleRelier)}
	list := rp.get("/api/v1/change-notifications?unanswered=true").must(t, http.StatusOK)
	notices, _ := list.body["notifications"].([]any)
	if len(notices) != 1 {
		t.Fatalf("the inbox holds %s", list.raw)
	}
	first, _ := notices[0].(map[string]any)
	id, _ := first["notification_id"].(string)
	if first["class"] != "REISSUED" || first["state"] != "DISPATCHED" || first["link_id"] != relied.LinkID.String() {
		t.Fatalf("the notice is %v", first)
	}
	// Nothing of the issuer's records, and no claim value.
	if body := string(list.raw); strings.Contains(body, relied.LineageID.String()) ||
		strings.Contains(body, relied.CredentialID.String()) || strings.Contains(body, person) ||
		strings.Contains(body, issuer.ID.String()) {
		t.Fatalf("the inbox names the issuer's records: %s", body)
	}

	// Reading one is what delivers it.
	read := rp.get("/api/v1/change-notifications/"+id).must(t, http.StatusOK)
	if read.str("state") != "DELIVERED" {
		t.Fatalf("the notice is %s after being read", read.str("state"))
	}

	// And the relier answers.
	answered := rp.post("/api/v1/change-notifications/"+id+"/acknowledge", map[string]any{
		"outcome": "APPLIED", "lineage_seq": 2,
	}).must(t, http.StatusOK)
	if answered.str("state") != "ACKNOWLEDGED" || answered.str("outcome") != "APPLIED" {
		t.Fatalf("the answer is %s", answered.raw)
	}
	// The unanswered view is empty now.
	after := rp.get("/api/v1/change-notifications?unanswered=true").must(t, http.StatusOK)
	if left, _ := after.body["notifications"].([]any); len(left) != 0 {
		t.Fatalf("%d notices are still open", len(left))
	}
}

// Who may read an inbox and who may answer: the relying principal, and not an
// auditor. An issuer reading the same route sees its own inbox, which — for a
// credential it issued — is empty.
func TestTheInboxIsTheReliersOwn(t *testing.T) {
	s := testenv.New(t)
	agents := s.Issuing(t)
	issuer := s.IssuingTenant(t, false)
	agents.Add(t, issuer.InstitutionID, "dev", issuer.CredentialKey, issuer.StatusKey)
	relier := s.RelyingTenant(t)
	relied := s.Linked(t, issuer, relier, "owned-"+uuid.NewString()[:8])
	s.Change(t, issuer, relied.BlockID, "CONTACT_CHANGE", "subject_token",
		testenv.AsPerson("renamed-"+uuid.NewString()[:8]))
	s.Sign(t, issuer.ID)
	s.Follow(t, issuer.ID)
	s.Propagate(t, issuer.ID, s.Platform)

	srv := s.Server(t)
	// The issuer's own inbox holds nothing about the credential it issued.
	bank := client{t, srv, s.Key(t, issuer.Tenant, auth.RoleRelier)}
	mine := bank.get("/api/v1/change-notifications").must(t, http.StatusOK)
	if notices, _ := mine.body["notifications"].([]any); len(notices) != 0 {
		t.Fatalf("the issuer's inbox holds %s", mine.raw)
	}
	// An auditor may read its institution's inbox but not answer for it.
	auditor := client{t, srv, s.Key(t, relier, auth.RoleAuditReader)}
	auditor.get("/api/v1/change-notifications").must(t, http.StatusForbidden)

	rp := client{t, srv, s.Key(t, relier, auth.RoleRelier)}
	// A material change makes two pieces of news for one dependent: the
	// predecessor was revoked, and a successor exists. The newer supersedes
	// the older, so exactly one is still the relier's to act on.
	list := rp.get("/api/v1/change-notifications?unanswered=true").must(t, http.StatusOK)
	notices, _ := list.body["notifications"].([]any)
	if len(notices) != 1 {
		t.Fatalf("the relier's inbox holds %s", list.raw)
	}
	first, _ := notices[0].(map[string]any)
	if first["class"] != "REISSUED" {
		t.Fatalf("the open notice is %v", first)
	}
	id, _ := first["notification_id"].(string)
	reviewer := client{t, srv, s.Key(t, relier, auth.RoleReviewer)}
	reviewer.post("/api/v1/change-notifications/"+id+"/acknowledge", map[string]any{
		"outcome": "APPLIED", "lineage_seq": 2,
	}).must(t, http.StatusForbidden)
}
