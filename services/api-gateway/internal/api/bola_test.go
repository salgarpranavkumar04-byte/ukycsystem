package api_test

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/auth"
)

// bodies are valid request bodies for every mutating object route, so a refusal
// comes from ownership and not from a malformed request. A new object route
// without an entry fails the suite rather than being skipped.
var bodies = map[string]any{
	"POST /api/v1/verification-sessions/{session_id}/consents": map[string]any{
		"consent_type": "BIOMETRIC_AUTH", "text_version": "v1", "valid_until": "2099-01-01T00:00:00Z"},
	"POST /api/v1/verification-sessions/{session_id}/ovd-sources": map[string]any{
		"subject_ref": "intruder", "document_type": "PAN"},
	"POST /api/v1/verification-sessions/{session_id}/captures": map[string]any{
		"capture_ref": "intruder:capture:" + uuid.NewString()},
	"POST /api/v1/verification-sessions/{session_id}/manual-review-resolutions": map[string]any{
		"resolution": "VERIFIED", "reason_codes": []string{"INTRUDER"}},
	"POST /api/v1/verification-sessions/{session_id}/cancel":      nil,
	"POST /api/v1/ovds/{ovd_id}/claims:read":                      map[string]any{"purpose_of_use": "CDD_REVIEW"},
	"POST /api/v1/identity-blocks/{block_id}/claims:read":         map[string]any{"purpose_of_use": "CDD_REVIEW"},
	"POST /api/v1/identity-blocks/{block_id}/suspend":             map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/reinstate":           map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/close":               map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/identity-blocks/{block_id}/revoke":              map[string]any{"reason_code": "INTRUDER"},
	"POST /api/v1/audit/checkpoints/{checkpoint_seq}/acknowledge": map[string]any{"head_hash": "AAAA"},
	"POST /api/v1/trust/keys/{key_id}/revoke":                     map[string]any{"revocation_reason": "ADMINISTRATIVE", "admin_signature": "AAAA"},
}

var idPattern = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d+\b`)

// T-AZ-02: every object route, called by another tenant holding every role,
// answers exactly as it does for a resource that does not exist, and changes
// nothing that belongs to the owner.
func TestEveryObjectRouteHidesAnotherTenantsResources(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	// The owner's resources: a verified session with its document and block,
	// and two audit checkpoints.
	session := w.toCapture(t, "bola-person-"+uuid.NewString()[:8])
	w.onboarding.post("/api/v1/verification-sessions/"+session+"/captures", map[string]any{"capture_ref": "o:capture:" + uuid.NewString()}).
		must(t, http.StatusAccepted)
	w.stack.Drive(t, w.tenant, uuid.MustParse(session))
	view := w.onboarding.get("/api/v1/verification-sessions/"+session).must(t, http.StatusOK)
	block := view.str("block_id")
	var ovd string
	if err := w.stack.Pool.QueryRow(ctx, `SELECT ovd_id::text FROM ovd_records WHERE session_id = $1`, session).Scan(&ovd); err != nil {
		t.Fatalf("read document: %v", err)
	}
	for range 2 {
		w.onboarding.post("/api/v1/verification-sessions", map[string]any{"subtype": "INITIAL"}).must(t, http.StatusCreated)
		if _, _, err := w.stack.Checkpoints.Issue(ctx, w.tenant.ID); err != nil {
			t.Fatalf("Issue: %v", err)
		}
	}
	// A signing key belongs to a registry bank, not to the world's tenant; the
	// intruder is neither.
	key := registeredKeyOverAPI(t, w)
	owned := map[string]string{"session_id": session, "ovd_id": ovd, "block_id": block, "checkpoint_seq": "2", "key_id": key}
	absent := map[string]string{"session_id": uuid.NewString(), "ovd_id": uuid.NewString(), "block_id": uuid.NewString(),
		"checkpoint_seq": "999999", "key_id": uuid.NewString() + ".credential_signing.v1"}

	// The intruder: another tenant, every role the matrix has.
	other := w.stack.Tenant(t)
	intruder := client{t, w.srv, w.stack.Key(t, other,
		auth.RoleOnboarding, auth.RoleReviewer, auth.RoleIssuerAdmin, auth.RoleAuditReader)}

	before := w.snapshot(t, session, block)

	var routes []string
	for route, spec := range api.Routes {
		if spec.Object {
			routes = append(routes, route)
		}
	}
	sort.Strings(routes)
	if len(routes) < 15 {
		t.Fatalf("only %d object routes; the suite is not reading the route table", len(routes))
	}

	param := regexp.MustCompile(`\{([a-z_]+)\}`)
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			method, template, _ := strings.Cut(route, " ")
			body, known := bodies[route]
			if method == http.MethodPost && !known {
				t.Fatalf("no request body for %s; add one so the route is tested", route)
			}
			fill := func(values map[string]string) string {
				return param.ReplaceAllStringFunc(template, func(m string) string {
					v, ok := values[m[1:len(m)-1]]
					if !ok {
						t.Fatalf("no value for %s in %s", m, route)
					}
					return v
				})
			}

			call := func(path string) response {
				if method == http.MethodGet {
					return intruder.get(path)
				}
				return intruder.post(path, body)
			}
			foreign, missing := call(fill(owned)), call(fill(absent))

			if foreign.status != http.StatusNotFound || foreign.str("code") != "NOT_FOUND" {
				t.Fatalf("another tenant's resource answered %d: %s", foreign.status, foreign.raw)
			}
			if foreign.status != missing.status || foreign.str("code") != missing.str("code") ||
				idPattern.ReplaceAllString(foreign.str("message"), "ID") != idPattern.ReplaceAllString(missing.str("message"), "ID") {
				t.Fatalf("another tenant's resource is distinguishable from a missing one:\nforeign %s\nmissing %s", foreign.raw, missing.raw)
			}
		})
	}

	if after := w.snapshot(t, session, block); after != before {
		t.Fatalf("the intruder changed the owner's data:\nbefore %s\nafter  %s", before, after)
	}
}

// snapshot is everything an intruder's request could have changed.
func (w *world) snapshot(t *testing.T, session, block string) string {
	t.Helper()
	var out string
	err := w.stack.Pool.QueryRow(context.Background(), `
		SELECT concat_ws('|',
		  (SELECT state || ':' || version FROM verification_sessions WHERE session_id = $1),
		  (SELECT state || ':' || version FROM identity_blocks WHERE block_id = $2),
		  (SELECT count(*) FROM consents WHERE session_id = $1),
		  (SELECT count(*) FROM ovd_records WHERE session_id = $1),
		  (SELECT count(*) FROM decisions WHERE session_id = $1),
		  (SELECT count(*) FROM audit_checkpoint_acknowledgments WHERE tenant_id = $3),
		  (SELECT max(seq) FROM audit_records WHERE tenant_id = $3))`,
		session, block, w.tenant.ID).Scan(&out)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return out
}
