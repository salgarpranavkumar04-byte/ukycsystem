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
	"net"
	"net/http"
	"time"

	"ukyc/services/api-gateway/internal/authz"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/idempotency"
	"ukyc/services/api-gateway/internal/ratelimit"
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

	// Holder routes are the holder channel (§34.2 E): authenticated by the
	// holder session cookie, not a tenant key, at no less than this scope.
	Holder transfer.Scope
	// HolderEntry is the route that opens a holder session: it takes no
	// cookie, and is a holder route in every other way.
	HolderEntry bool
	// Redeems routes redeem a code, and are rate-limited per source (§24.6).
	Redeems bool
}

// IsHolder reports whether a route is in the holder channel.
func (s RouteSpec) IsHolder() bool { return s.Holder != "" || s.HolderEntry }

// Code redemption limit per source (§24.6: 20 per IP per minute).
const (
	RedemptionsPerSource = 20
	redemptionWindow     = time.Minute
)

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
	"POST /api/v1/verification-sessions/{session_id}/step-up-submissions":       {Action: authz.ActionCheckSubmit, Idempotent: true, Object: true},
	"POST /api/v1/verification-sessions/{session_id}/cancel":                    {Action: authz.ActionSessionCancel, Idempotent: true, Object: true},

	"GET /api/v1/ovds/{ovd_id}":              {Action: authz.ActionSessionRead, Object: true},
	"POST /api/v1/ovds/{ovd_id}/claims:read": {Action: authz.ActionOVDRead, Idempotent: true, Object: true},

	// §34.2 F: a consent as the institution that may see it is shown it. The
	// read decides ownership itself — an onboarding consent is its
	// institution's, a transfer consent its recipient's — so it is not a
	// tenant object route.
	"GET /api/v1/consents/{consent_id}": {Action: authz.ActionConsentRead, Platform: true},

	"GET /api/v1/identity-blocks/{block_id}":              {Action: authz.ActionBlockRead, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/claims:read": {Action: authz.ActionBlockClaimsRead, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/suspend":     {Action: authz.ActionBlockSuspend, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/reinstate":   {Action: authz.ActionBlockSuspend, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/close":       {Action: authz.ActionBlockClose, Idempotent: true, Object: true},
	"POST /api/v1/identity-blocks/{block_id}/revoke":      {Action: authz.ActionBlockRevoke, Idempotent: true, Object: true},

	"POST /api/v1/identity-blocks/{block_id}/changes":            {Action: authz.ActionChangeRecord, Idempotent: true, Object: true},
	"GET /api/v1/identity-blocks/{block_id}/changes/{change_id}": {Action: authz.ActionChangeRead, Object: true},

	"GET /api/v1/change-notifications":                                {Action: authz.ActionChangeNoticeRead},
	"GET /api/v1/change-notifications/{notification_id}":              {Action: authz.ActionChangeNoticeRead, Object: true},
	"POST /api/v1/change-notifications/{notification_id}/acknowledge": {Action: authz.ActionChangeNoticeAck, Idempotent: true, Object: true},
	"POST /api/v1/change-notifications/{notification_id}/retrieve":    {Action: authz.ActionChangeRetrieve, Idempotent: true, Object: true},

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

	// §34.2 C: the issuer hands its customer a share code for its credential.
	"POST /api/v1/credentials/{credential_id}/share-codes": {Action: authz.ActionShareCodeIssue, Idempotent: true, Object: true},
	// §34.2 D: the relier's transfer, found by its own institution only.
	"POST /api/v1/credential-transfer-sessions":                          {Action: authz.ActionTransferCreate, Idempotent: true},
	"GET /api/v1/credential-transfer-sessions/{presentation_id}":         {Action: authz.ActionTransferRead, Object: true},
	"POST /api/v1/credential-transfer-sessions/{presentation_id}/cancel": {Action: authz.ActionTransferCancel, Idempotent: true, Object: true},
	"POST /api/v1/credential-transfer-sessions/{presentation_id}/delivery:retrieve": {Action: authz.ActionDeliveryRetrieve,
		Idempotent: true, Object: true},
	// §34.2 E: the holder channel.
	"POST /api/v1/holder/sessions":                              {HolderEntry: true, Idempotent: true, Redeems: true},
	"GET /api/v1/holder/sessions/current":                       {Holder: transfer.ScopeEngaged},
	"POST /api/v1/holder/sessions/current/credential-selection": {Holder: transfer.ScopeEngaged, Idempotent: true, Redeems: true},
	"POST /api/v1/holder/sessions/current/cancel":               {Holder: transfer.ScopeEngaged, Idempotent: true},
	"GET /api/v1/holder/sessions/current/consent":               {Holder: transfer.ScopeSelected},
	"POST /api/v1/holder/sessions/current/consent":              {Holder: transfer.ScopeSelected, Idempotent: true},
	"POST /api/v1/holder/sessions/current/challenges":           {Holder: transfer.ScopeSelected, Idempotent: true},
	// The holder's own device keys (P2.4). Enrolment needs a verified holder —
	// a device key adds to the holder check and does not replace it (OD-25) —
	// while a proof is given at SELECTED, before the capture, because what it
	// approves is the disclosure.
	"POST /api/v1/holder/sessions/current/device-keys:register": {Holder: transfer.ScopeVerifiedHolder,
		Idempotent: true},
	"POST /api/v1/holder/sessions/current/device-keys": {Holder: transfer.ScopeVerifiedHolder,
		Idempotent: true},
	"POST /api/v1/holder/sessions/current/device-assertions:challenge": {Holder: transfer.ScopeSelected,
		Idempotent: true},
	"POST /api/v1/holder/sessions/current/device-assertions": {Holder: transfer.ScopeSelected,
		Idempotent: true},
	"POST /api/v1/holder/sessions/current/captures":         {Holder: transfer.ScopeSelected, Idempotent: true},
	"POST /api/v1/holder/sessions/current/consent:revoke":   {Holder: transfer.ScopeVerifiedHolder, Idempotent: true},
	"POST /api/v1/holder/sessions/current/consent:withdraw": {Holder: transfer.ScopeVerifiedHolder, Idempotent: true},
	// The holder's own history, and the one thing they can do about it.
	"GET /api/v1/holder/sessions/current/consents": {Holder: transfer.ScopeVerifiedHolder},
	"POST /api/v1/holder/reliance-challenges":      {Holder: transfer.ScopeVerifiedHolder, Idempotent: true},
	// The development holder page itself, which is no API operation.
	HolderPageRoute: {Public: true},

	// §34.2 G: a relier's own reliance graph. No traversal, no counts: its own
	// links for its own block, and one of its own links.
	// An institution's own webhook endpoints (P2.3). Configuring one names a
	// URL the platform will post to, so it is an admin act.
	"POST /api/v1/webhook-endpoints":                       {Action: authz.ActionWebhookConfigure, Idempotent: true},
	"GET /api/v1/webhook-endpoints":                        {Action: authz.ActionWebhookRead},
	"POST /api/v1/webhook-endpoints/{endpoint_id}/disable": {Action: authz.ActionWebhookConfigure, Idempotent: true, Object: true},
	"GET /api/v1/reliance-links":                           {Action: authz.ActionLinkRead},
	"GET /api/v1/reliance-links/{link_id}":                 {Action: authz.ActionLinkRead, Object: true},
	"POST /api/v1/reliance-links/{link_id}/suspend":        {Action: authz.ActionLinkLifecycle, Idempotent: true, Object: true},
	"POST /api/v1/reliance-links/{link_id}/reinstate": {Action: authz.ActionLinkLifecycle, Idempotent: true,
		Object: true},
	"POST /api/v1/reliance-links/{link_id}/revoke": {Action: authz.ActionLinkLifecycle, Idempotent: true, Object: true},

	// §34.2 G: notices are pulled, and acknowledged by their recipient.
	"GET /api/v1/notices":                          {Action: authz.ActionNoticeRead},
	"POST /api/v1/notices/{notice_id}/acknowledge": {Action: authz.ActionNoticeAck, Idempotent: true, Object: true},

	// P2.9 (R-24): withdrawing a finding, and answering what it asked.
	"POST /api/v1/evidence/{evidence_id}/invalidate": {Action: authz.ActionEvidenceInvalidate, Idempotent: true, Object: true},
	// Phase 2B (ADR-030): a relier reusing another institution's verification.
	"POST /api/v1/reuse-requests":                           {Action: authz.ActionReuseRequest, Idempotent: true},
	"POST /api/v1/reuse-requests/{request_id}/acceptance":   {Action: authz.ActionReuseRequest, Idempotent: true, Object: true},
	"GET /api/v1/reuse-notices":                             {Action: authz.ActionReuseRequest},
	"POST /api/v1/reuse-notices/{change_notice_id}/release": {Action: authz.ActionReuseRequest, Idempotent: true, Object: true},
	"POST /api/v1/reuse-notices/{change_notice_id}/acknowledgement": {Action: authz.ActionReuseRequest, Idempotent: true,
		Object: true},
	"GET /api/v1/review-tasks":                    {Action: authz.ActionReviewTaskRead},
	"POST /api/v1/review-tasks/{task_id}/resolve": {Action: authz.ActionReviewTaskResolve, Idempotent: true, Object: true},

	"GET /api/v1/audit/checkpoints/latest":                        {Action: authz.ActionCheckpointRead},
	"POST /api/v1/audit/checkpoints/{checkpoint_seq}/acknowledge": {Action: authz.ActionCheckpointAck, Idempotent: true, Object: true},
	"GET /api/v1/audit/records":                                   {Action: authz.ActionAuditExport},
}

// ProtectOptions are what Protect checks requests with.
type ProtectOptions struct {
	Authenticator httpapi.Authenticator
	Idempotency   *idempotency.Store
	// Holders authenticates holder sessions; Limiter counts code redemptions.
	Holders HolderAuthenticator
	Limiter ratelimit.Limiter
	Logger  *slog.Logger
}

// Protect applies each route's protection from Routes. It must run inside the
// router, where the matched pattern is known (after httpapi.Route).
func Protect(o ProtectOptions) func(http.Handler) http.Handler {
	authn, store, logger := o.Authenticator, o.Idempotency, o.Logger
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := httpapi.RouteFrom(r.Context())
			// Traced wraps every decision below, so a request refused by
			// authentication is as followable as one that succeeded — the
			// refusals are usually what an operator is looking for.
			httpapi.Traced(route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				if spec.IsHolder() {
					protectHolder(o, spec, next).ServeHTTP(w, r)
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
			}), w, r)
		})
	}
}

// holderHeaders are the holder channel's (§24.6): not framed, not sniffed, no
// referrer, not cached.
func holderHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
}

// protectHolder protects a holder route: its headers, the redemption limit
// (failing closed), an Idempotency-Key, and the holder session at the route's
// scope. The idempotency key is not stored: a holder is no API principal, and
// the handlers derive their domain command ids from it instead.
func protectHolder(o ProtectOptions, spec RouteSpec, next http.Handler) http.Handler {
	logger := o.Logger
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		holderHeaders(w)
		if o.Holders == nil || o.Limiter == nil {
			httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the holder channel is not configured"))
			return
		}
		if spec.Redeems {
			source, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				source = r.RemoteAddr
			}
			allowed, err := o.Limiter.Allow(r.Context(), "redeem:"+source, RedemptionsPerSource, redemptionWindow)
			switch {
			case err != nil:
				httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "codes cannot be redeemed now").WithCause(err))
				return
			case !allowed:
				httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeRateLimited, "too many codes tried; wait a minute"))
				return
			}
		}
		if spec.Idempotent && !httpapi.ValidIdempotencyKey(r.Header.Get(httpapi.IdempotencyKeyHeader)) {
			httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeIdempotencyKeyRequired,
				"%s is required on mutating requests", httpapi.IdempotencyKeyHeader))
			return
		}
		if spec.HolderEntry {
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie(HolderCookie)
		if err != nil {
			httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeUnauthenticated, "a holder session is required"))
			return
		}
		holder, err := o.Holders.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeUnauthenticated, "the holder session is not valid").WithCause(err))
			return
		}
		if !holder.AtLeast(spec.Holder) {
			httpapi.Write(w, r, logger, httpapi.Errorf(httpapi.CodeForbidden, "this step needs a holder session at %s", spec.Holder).
				WithDetails(map[string]string{"reason_code": transfer.ReasonHolderScope}))
			return
		}
		// A change must come from the holder's own page (§23.4, B5). The cookie
		// is SameSite=Strict already; this is the second lock on that door.
		if r.Method != http.MethodGet {
			if err := o.Holders.CheckCSRF(holder, r.Header.Get(HolderCSRFHeader)); err != nil {
				httpapi.Write(w, r, logger, httpapi.FromKernel(err))
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(withHolder(r.Context(), holder)))
	})
}
