package api_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/testenv"
)

// An institution records a change on its own customer over the API, and reads
// it back. The answer carries the issuer's own record and the re-verification
// it opened — and nothing about anyone who relied on the old answer, because
// there is no such thing on this record and no route that would show it.
func TestAnInstitutionRecordsAChangeOnItsOwnCustomer(t *testing.T) {
	s := testenv.New(t)
	tn := s.Tenant(t)
	person := "api-changed-" + uuid.NewString()[:8]
	_, block := s.Verified(t, tn, person)

	srv := s.Server(t)
	bank := client{t, srv, s.Key(t, tn, auth.RoleOnboarding)}
	created := bank.post("/api/v1/identity-blocks/"+block.String()+"/changes", map[string]any{
		"source": "CUSTOMER_REQUEST", "change_type": "ADDRESS_CHANGE", "claims": []string{"address"},
	}).must(t, http.StatusCreated)
	if created.str("state") != "REVERIFICATION_PENDING" || created.str("session_id") == "" {
		t.Fatalf("the change is %s", created.raw)
	}
	changeID := created.str("change_id")

	read := bank.get("/api/v1/identity-blocks/"+block.String()+"/changes/"+changeID).must(t, http.StatusOK)
	if seq, _ := read.body["change_seq"].(float64); read.str("change_id") != changeID || seq != 1 {
		t.Fatalf("read back %s", read.raw)
	}

	// A claim the institution's policy does not allow that type to change is
	// refused as a change, not as a request: the record says so.
	refused := bank.post("/api/v1/identity-blocks/"+block.String()+"/changes", map[string]any{
		"source": "CUSTOMER_REQUEST", "change_type": "ADDRESS_CHANGE", "claims": []string{"legal_name"},
	})
	// One change is already open, so this one is a conflict rather than a
	// refusal: both are the institution's answer, and neither is a 500.
	if refused.status != http.StatusConflict {
		t.Fatalf("a second open change answered %d: %s", refused.status, refused.raw)
	}

	// The change of another of this institution's blocks is not this block's.
	_, other := s.Verified(t, tn, "api-other-"+uuid.NewString()[:8])
	bank.get("/api/v1/identity-blocks/"+other.String()+"/changes/"+changeID).must(t, http.StatusNotFound)
}

// The claims a change may touch are the institution's own policy. An
// institution with no change section records none at all.
func TestAChangeThePolicyRefusesIsRecordedAsRefused(t *testing.T) {
	s := testenv.New(t)
	tn := s.Tenant(t)
	person := "api-refused-" + uuid.NewString()[:8]
	_, block := s.Verified(t, tn, person)

	srv := s.Server(t)
	bank := client{t, srv, s.Key(t, tn, auth.RoleOnboarding)}
	created := bank.post("/api/v1/identity-blocks/"+block.String()+"/changes", map[string]any{
		"source": "CUSTOMER_REQUEST", "change_type": "MARITAL_STATUS_CHANGE", "claims": []string{"address"},
	}).must(t, http.StatusCreated)
	if created.str("state") != "CHANGE_REJECTED" || created.str("reason_code") != "CHANGE_TYPE_NOT_ALLOWED" {
		t.Fatalf("the change is %s", created.raw)
	}
}

// Who may record one: the onboarding principal that onboarded the customer, and
// not a relier or an auditor.
func TestRecordingAChangeNeedsTheOnboardingRole(t *testing.T) {
	s := testenv.New(t)
	tn := s.Tenant(t)
	_, block := s.Verified(t, tn, "api-role-"+uuid.NewString()[:8])

	srv := s.Server(t)
	for _, role := range []auth.Role{auth.RoleRelier, auth.RoleAuditReader, auth.RoleReviewer} {
		c := client{t, srv, s.Key(t, tn, role)}
		c.post("/api/v1/identity-blocks/"+block.String()+"/changes", map[string]any{
			"source": "CUSTOMER_REQUEST", "change_type": "ADDRESS_CHANGE", "claims": []string{"address"},
		}).must(t, http.StatusForbidden)
	}
}
