// Package api implements the Phase 1A tenant API
// (docs/phase-1/12-api-contract.md §34.2 groups A and B, and the audit routes).
//
// Handlers translate between the contract and the domain services; they hold
// no rules of their own. Every route's protection — authentication, the
// authorization action, idempotency — is declared once in Routes, and a route
// missing from that table is refused rather than served.
package api

import (
	"log/slog"
	"net/http"

	"ukyc/services/api-gateway/internal/authz"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/idempotency"
)

// RouteSpec is how one route is protected.
type RouteSpec struct {
	// Public routes need no credential. Only the health check is public.
	Public bool
	// Action is the authorization action the principal must be permitted.
	Action authz.Action
	// Idempotent routes require an Idempotency-Key and replay a completed
	// request's response instead of running it again.
	Idempotent bool
	// Object routes name a tenant-owned resource in their path, and must
	// answer 404 for another tenant's (the BOLA suite reads this).
	Object bool
	// Platform routes name a record the platform owns — the trust registry —
	// not a tenant's. Every authenticated tenant may read the registry; only
	// the platform tenant's governance principals change it. The BOLA suite
	// does not apply; TestPlatformRoutesRefuseOtherTenants does.
	Platform bool
}

// Routes is every route the contract defines, keyed by the pattern the router
// registers ("METHOD /path/{param}").
var Routes = map[string]RouteSpec{
	"GET /healthz": {Public: true},
	// No route matched: the catch-all answers NOT_FOUND (or 405) without a
	// credential, as an unknown path reveals nothing a known one would not.
	"/": {Public: true},
	"":  {Public: true},

	"POST /api/v1/verification-sessions":                                        {Action: authz.ActionSessionCreate, Idempotent: true},
	"GET /api/v1/verification-sessions/{session_id}":                            {Action: authz.ActionSessionRead, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/consents":                  {Action: authz.ActionCheckSubmit, Idempotent: true, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/ovd-sources":               {Action: authz.ActionCheckSubmit, Idempotent: true, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/captures":                  {Action: authz.ActionCheckSubmit, Idempotent: true, Object: true},
	"GET /api/v1/verification-sessions/{session_id}/checks":                     {Action: authz.ActionSessionRead, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/manual-review-resolutions": {Action: authz.ActionReviewResolve, Idempotent: true, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/cancel":                    {Action: authz.ActionSessionCancel, Idempotent: true, Object: true},

	"GET /api/v1/ovds/{ovd_id}":              {Action: authz.ActionSessionRead, Object: true},
	"POST /api/v1/ovds/{ovd_id}/claims:read": {Action: authz.ActionOVDRead, Idempotent: true, Object: true},

	"GET /api/v1/identity-blocks/{block_id}":              {Action: authz.ActionBlockRead, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/claims:read": {Action: authz.ActionBlockClaimsRead, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/suspend":     {Action: authz.ActionBlockSuspend, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/reinstate":   {Action: authz.ActionBlockSuspend, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/close":       {Action: authz.ActionBlockClose, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/revoke":      {Action: authz.ActionBlockRevoke, Idempotent: true, Object: true},

	"POST /api/v1/admin/institutions":                               {Action: authz.ActionInstitutionRegister, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/verification": {Action: authz.ActionInstitutionRegister, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/activate":     {Action: authz.ActionInstitutionApprove, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/reject":       {Action: authz.ActionInstitutionReject, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/suspend":      {Action: authz.ActionInstitutionSuspend, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/reinstate":    {Action: authz.ActionInstitutionReinstate, Idempotent: true, Platform: true},
	"POST /api/v1/admin/institutions/{institution_id}/revoke":       {Action: authz.ActionInstitutionRevoke, Idempotent: true, Platform: true},
	"POST /api/v1/trust/registry/nonces":                            {Action: authz.ActionKeyRegister, Idempotent: true},
	"POST /api/v1/trust/suspensions":                                {Action: authz.ActionInstitutionSuspend, Idempotent: true},
	"POST /api/v1/trust/key-registrations":                          {Action: authz.ActionKeyRegister, Idempotent: true},
	"GET /api/v1/trust/keys/{key_id}":                               {Action: authz.ActionInstitutionRead, Platform: true},
	"POST /api/v1/trust/keys/{key_id}/revoke":                       {Action: authz.ActionKeyRevoke, Idempotent: true, Object: true},
	"POST /api/v1/admin/trust/keys/{key_id}/activate":               {Action: authz.ActionKeyActivate, Idempotent: true, Platform: true},
	"POST /api/v1/admin/trust/keys/{key_id}/reject":                 {Action: authz.ActionKeyReject, Idempotent: true, Platform: true},
	"POST /api/v1/admin/trust/keys/{key_id}/compromise":             {Action: authz.ActionKeyCompromise, Idempotent: true, Platform: true},
	"GET /api/v1/trust/registry/entries":                            {Action: authz.ActionInstitutionRead, Platform: true},
	"GET /api/v1/trust/registry/checkpoints/latest":                 {Action: authz.ActionInstitutionRead, Platform: true},

	"POST /api/v1/verification-sessions/{session_id}/issuance-jobs": {Action: authz.ActionCredentialIssue, Idempotent: true, Object: true},
	"GET /api/v1/issuance-jobs/{job_id}":                            {Action: authz.ActionCredentialRead, Object: true},
	"GET /api/v1/credentials/{credential_id}":                       {Action: authz.ActionCredentialRead, Object: true},
	"POST /api/v1/credentials/{credential_id}/suspend":              {Action: authz.ActionCredentialStatus, Idempotent: true, Object: true},
	"POST /api/v1/credentials/{credential_id}/reinstate":            {Action: authz.ActionCredentialStatus, Idempotent: true, Object: true},
	"POST /api/v1/credentials/{credential_id}/revoke":               {Action: authz.ActionCredentialStatus, Idempotent: true, Object: true},
	// An issuer's lists are for every relier: the whole list, never one index.
	"GET /api/v1/trust/status-lists/{issuer_institution_id}/{list_id}": {Action: authz.ActionInstitutionRead, Platform: true},

	"GET /api/v1/audit/checkpoints/latest":                        {Action: authz.ActionCheckpointRead},
	"POST /api/v1/audit/checkpoints/{checkpoint_seq}/acknowledge": {Action: authz.ActionCheckpointAck, Idempotent: true, Object: true},
	"GET /api/v1/audit/records":                                   {Action: authz.ActionAuditExport},
}

// Protect applies each route's protection from Routes. It must run inside the
// router, where the matched pattern is known (after httpapi.Route).
func Protect(authn httpapi.Authenticator, store *idempotency.Store, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := httpapi.RouteFrom(r.Context())
			spec, ok := Routes[route]
			if !ok {
				// A route the contract generated but nobody classified. Serving
				// it unprotected is the failure this table exists to prevent.
				httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeInternal, "this route has no protection rule"))
				return
			}
			if spec.Public {
				next.ServeHTTP(w, r)
				return
			}
			if authn == nil || (spec.Idempotent && store == nil) {
				httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the API is not configured"))
				return
			}
			h := next
			if spec.Idempotent {
				h = httpapi.Idempotent(store, logger)(h)
			}
			h = httpapi.Authorize(spec.Action, logger)(h)
			h = httpapi.Authenticate(authn, logger)(h)
			h.ServeHTTP(w, r)
		})
	}
}
