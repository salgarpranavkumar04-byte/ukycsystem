package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// sessionView reads a session the caller's tenant owns.
func (h *Handlers) sessionView(ctx context.Context, c caller, sessionID uuid.UUID) (generated.VerificationSessionView, error) {
	var (
		v           generated.VerificationSessionView
		sessionType string
		subtype     string
		reviewDue   *time.Time
	)
	err := h.deps.DB.QueryRow(ctx, `
		SELECT session_id, session_type, subtype, state, block_id, transfer_session_id, check_plan_version,
		       expires_at, review_due_at
		  FROM verification_sessions WHERE session_id = $1 AND tenant_id = $2`, sessionID, c.TenantID).
		Scan(&v.SessionId, &sessionType, &subtype, &v.State, &v.BlockId, &v.TransferSessionId, &v.CheckPlanVersion,
			&v.ExpiresAt, &reviewDue)
	if isNoRows(err) {
		return v, notFound("session " + sessionID.String())
	}
	if err != nil {
		return v, fmt.Errorf("api: read session: %w", err)
	}
	v.SessionType = generated.VerificationSessionViewSessionType(sessionType)
	v.Subtype = generated.VerificationSessionViewSubtype(subtype)
	v.ExpiresAt = v.ExpiresAt.UTC()
	v.ReviewDueAt = optTime(reviewDue)
	v.WaitingFor = waitingFor(verification.State(v.State))

	d, err := policy.Current(ctx, h.deps.DB, c.TenantID, sessionID)
	switch {
	case err == nil:
		v.Decision = &generated.DecisionSummary{
			DecisionId: d.DecisionID, DecisionType: generated.DecisionSummaryDecisionType(d.Decision.Type),
			Outcome: generated.DecisionSummaryOutcome(d.Decision.Outcome), Rule: string(d.Decision.Rule),
			ReasonCodes: nonNil(d.Decision.ReasonCodes), Basis: generated.DecisionSummaryBasis(d.Decision.Basis),
			PolicyVersion: d.Decision.PolicyVersion, DecidedAt: d.DecidedAt.UTC(),
		}
	case !fsm.IsCode(err, fsm.CodeNotFound):
		return v, err
	}
	return v, nil
}

func waitingFor(s verification.State) *string {
	switch s {
	case verification.StateCreated:
		return ptr(onboarding.WaitingForDocument)
	case verification.StateReuseEvidencePending, verification.StateReuseEvidenceVerified:
		return ptr(onboarding.WaitingForChecks)
	case verification.StateDocumentVerified:
		return ptr(onboarding.WaitingForCapture)
	case verification.StateDocumentPending, verification.StateLivenessPending, verification.StateIdentityPending,
		verification.StateIdentityVerified, verification.StateLivenessVerified, verification.StateScoring, verification.StateDecisionMade:
		return ptr(onboarding.WaitingForChecks)
	case verification.StateManualReview:
		return ptr(onboarding.WaitingForReviewer)
	}
	return nil
}

// reuseSubtype reports whether a subtype opens a reuse session.
func reuseSubtype(s generated.CreateVerificationSessionRequestSubtype) bool {
	return s == generated.CreateVerificationSessionRequestSubtypeCLAIMS ||
		s == generated.CreateVerificationSessionRequestSubtypeLINKONLY
}

// CreateVerificationSession implements the generated interface.
func (h *Handlers) CreateVerificationSession(ctx context.Context, req generated.CreateVerificationSessionRequestObject) (generated.CreateVerificationSessionResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	var created onboarding.Created
	if reuseSubtype(req.Body.Subtype) {
		// A reuse session decides on a delivery this institution collected, so
		// it names that delivery rather than a document of its own.
		if req.Body.TransferSessionId == nil {
			return nil, fsm.PreconditionFailed("TRANSFER_REQUIRED", "a %s session names the delivery it onboards on", req.Body.Subtype)
		}
		created, err = h.deps.Orchestrator.CreateReuseSession(ctx, onboarding.ReuseRequest{
			TenantID: c.TenantID, InstitutionID: c.institutionID, TransferID: *req.Body.TransferSessionId,
			Subtype: string(req.Body.Subtype), BlockID: req.Body.BlockId, Principal: c.AuditID(),
			CommandID: c.command(req.Params.IdempotencyKey, "create-session"),
		})
	} else {
		if req.Body.TransferSessionId != nil {
			return nil, fsm.PreconditionFailed("TRANSFER_NOT_EXPECTED", "a %s session onboards on documents, not on a delivery", req.Body.Subtype)
		}
		created, err = h.deps.Orchestrator.CreateSession(ctx, onboarding.CreateRequest{
			TenantID: c.TenantID, InstitutionID: c.institutionID, Subtype: string(req.Body.Subtype), BlockID: req.Body.BlockId,
			Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "create-session"),
		})
	}
	if err != nil {
		return nil, err
	}
	v, err := h.sessionView(ctx, c, created.SessionID)
	if err != nil {
		return nil, err
	}
	return generated.CreateVerificationSession201JSONResponse(v), nil
}

// GetVerificationSession implements the generated interface.
func (h *Handlers) GetVerificationSession(ctx context.Context, req generated.GetVerificationSessionRequestObject) (generated.GetVerificationSessionResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.sessionView(ctx, c, req.SessionId)
	if err != nil {
		return nil, err
	}
	return generated.GetVerificationSession200JSONResponse(v), nil
}

// RecordSessionConsent implements the generated interface.
func (h *Handlers) RecordSessionConsent(ctx context.Context, req generated.RecordSessionConsentRequestObject) (generated.RecordSessionConsentResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	id, err := h.deps.Consents.Grant(ctx, consent.GrantRequest{
		TenantID: c.TenantID, InstitutionID: c.institutionID, SessionID: req.SessionId,
		Type: consent.Type(req.Body.ConsentType), TextVersion: req.Body.TextVersion, Principal: c.AuditID(),
		ValidUntil: req.Body.ValidUntil, CommandID: c.command(req.Params.IdempotencyKey, "consent"),
	})
	if err != nil {
		return nil, err
	}
	var v generated.ConsentView
	if err := h.deps.DB.QueryRow(ctx, `
		SELECT consent_id, consent_type, state, valid_until FROM consents WHERE consent_id = $1 AND tenant_id = $2`,
		id, c.TenantID).Scan(&v.ConsentId, &v.ConsentType, &v.State, &v.ValidUntil); err != nil {
		return nil, fmt.Errorf("api: read consent: %w", err)
	}
	v.ValidUntil = v.ValidUntil.UTC()
	return generated.RecordSessionConsent201JSONResponse(v), nil
}

// ReasonConsentRequired refuses a document pull without the holder's consent.
const ReasonConsentRequired = "SOURCE_DOCUMENT_FETCH_CONSENT_REQUIRED"

// PullSourceDocument implements the generated interface.
func (h *Handlers) PullSourceDocument(ctx context.Context, req generated.PullSourceDocumentRequestObject) (generated.PullSourceDocumentResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Source == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "no document source is configured")
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}

	var consentID uuid.UUID
	err = h.deps.DB.QueryRow(ctx, `
		SELECT consent_id FROM consents
		 WHERE tenant_id = $1 AND session_id = $2 AND consent_type = 'SOURCE_DOCUMENT_FETCH' AND state = 'GRANTED' AND valid_until > now()`,
		c.TenantID, req.SessionId).Scan(&consentID)
	if isNoRows(err) {
		return nil, fsm.PreconditionFailed(ReasonConsentRequired, "the session has no current SOURCE_DOCUMENT_FETCH consent")
	}
	if err != nil {
		return nil, fmt.Errorf("api: read consent: %w", err)
	}

	fetchCtx, cancel := context.WithTimeout(ctx, SourceFetchTimeout)
	doc, err := h.deps.Source.Fetch(fetchCtx, consentID.String(), req.Body.SubjectRef, string(req.Body.DocumentType))
	cancel()
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the document source did not return a document").WithCause(err)
	}
	ovdID, err := h.deps.Records.Receive(ctx, ovd.ReceiveRequest{
		TenantID: c.TenantID, InstitutionID: c.institutionID, SessionID: req.SessionId,
		SourceRef: "consent:" + consentID.String(), SourceProviderClass: h.deps.Source.ProviderClass(),
		DocumentIssuerID: h.deps.Source.IssuerID(), Document: doc,
		CommandID: c.command(req.Params.IdempotencyKey, "receive-document"),
	})
	if err != nil {
		return nil, err
	}
	if err := h.deps.Consents.Consume(ctx, c.TenantID, consentID, ovdID, c.command(req.Params.IdempotencyKey, "consume-consent")); err != nil &&
		!fsm.IsCode(err, fsm.CodeIllegalTransition) {
		return nil, err
	}
	if _, err := h.deps.Orchestrator.Advance(ctx, c.TenantID, req.SessionId); err != nil {
		return nil, err
	}
	v, err := h.ovdView(ctx, c, ovdID)
	if err != nil {
		return nil, err
	}
	return generated.PullSourceDocument201JSONResponse(v), nil
}

// SubmitCapture implements the generated interface.
func (h *Handlers) SubmitCapture(ctx context.Context, req generated.SubmitCaptureRequestObject) (generated.SubmitCaptureResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	if _, err := h.deps.Orchestrator.SubmitCapture(ctx, c.TenantID, req.SessionId, req.Body.CaptureRef); err != nil {
		return nil, err
	}
	v, err := h.sessionView(ctx, c, req.SessionId)
	if err != nil {
		return nil, err
	}
	return generated.SubmitCapture202JSONResponse(v), nil
}

// ListSessionChecks implements the generated interface.
func (h *Handlers) ListSessionChecks(ctx context.Context, req generated.ListSessionChecksRequestObject) (generated.ListSessionChecksResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	rows, err := h.deps.DB.Query(ctx, `
		SELECT k.check_id, k.check_type, k.attempt_no, k.attempt_cap, k.state, e.result, coalesce(e.reason_codes, '{}')
		  FROM verification_checks k LEFT JOIN evidence e ON e.check_id = k.check_id
		 WHERE k.tenant_id = $1 AND k.session_id = $2
		 ORDER BY k.check_type, k.subject_ref, k.attempt_no`, c.TenantID, req.SessionId)
	if err != nil {
		return nil, fmt.Errorf("api: list checks: %w", err)
	}
	defer rows.Close()
	out := generated.CheckList{Checks: []generated.CheckView{}}
	for rows.Next() {
		var (
			v      generated.CheckView
			result *string
		)
		if err := rows.Scan(&v.CheckId, &v.CheckType, &v.AttemptNo, &v.AttemptCap, &v.State, &result, &v.ReasonCodes); err != nil {
			return nil, fmt.Errorf("api: scan check: %w", err)
		}
		if result != nil {
			v.Result = ptr(generated.CheckViewResult(*result))
		}
		out.Checks = append(out.Checks, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return generated.ListSessionChecks200JSONResponse(out), nil
}

// Reason codes for review requests.
const (
	ReasonCheckRequired   = "CHECK_ID_REQUIRED"
	ReasonReasonsRequired = "REASON_CODES_REQUIRED"
)

// ResolveManualReview implements the generated interface.
func (h *Handlers) ResolveManualReview(ctx context.Context, req generated.ResolveManualReviewRequestObject) (generated.ResolveManualReviewResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	var reasons []string
	if req.Body.ReasonCodes != nil {
		reasons = *req.Body.ReasonCodes
	}
	cmd := c.command(req.Params.IdempotencyKey, "review")

	switch req.Body.Resolution {
	case "VERIFIED", "REJECTED":
		if len(reasons) == 0 {
			return nil, fsm.PreconditionFailed(ReasonReasonsRequired, "a resolution must say why")
		}
		if _, err := h.deps.Orchestrator.ResolveReview(ctx, onboarding.ResolveRequest{
			TenantID: c.TenantID, SessionID: req.SessionId, ReviewerID: c.AuditID(),
			Outcome: policy.Outcome(req.Body.Resolution), ReasonCodes: reasons, CommandID: cmd,
		}); err != nil {
			return nil, err
		}
	case "RECHECK":
		if req.Body.CheckId == nil {
			return nil, fsm.PreconditionFailed(ReasonCheckRequired, "a re-check names the check to run again")
		}
		var checkType, subject string
		err := h.deps.DB.QueryRow(ctx, `
			SELECT check_type, subject_ref FROM verification_checks WHERE check_id = $1 AND session_id = $2 AND tenant_id = $3`,
			*req.Body.CheckId, req.SessionId, c.TenantID).Scan(&checkType, &subject)
		if isNoRows(err) {
			return nil, notFound("check " + req.Body.CheckId.String())
		}
		if err != nil {
			return nil, fmt.Errorf("api: read check: %w", err)
		}
		if err := h.deps.Orchestrator.RequestCheck(ctx, c.TenantID, req.SessionId, verification.EvidenceType(checkType), subject, cmd); err != nil {
			return nil, err
		}
	case "RESCORE":
		if _, err := h.deps.Orchestrator.RequestRescore(ctx, c.TenantID, req.SessionId, c.AuditID(), cmd); err != nil {
			return nil, err
		}
		// Scoring and deciding need no further input; carry the session as far
		// as it goes.
		for range 3 {
			step, err := h.deps.Orchestrator.Advance(ctx, c.TenantID, req.SessionId)
			if err != nil {
				return nil, err
			}
			if !step.Moved() {
				break
			}
		}
	default:
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "unknown resolution %q", req.Body.Resolution)
	}

	v, err := h.sessionView(ctx, c, req.SessionId)
	if err != nil {
		return nil, err
	}
	return generated.ResolveManualReview200JSONResponse(v), nil
}

// CancelVerificationSession implements the generated interface.
func (h *Handlers) CancelVerificationSession(ctx context.Context, req generated.CancelVerificationSessionRequestObject) (generated.CancelVerificationSessionResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	if _, err := h.deps.Orchestrator.Cancel(ctx, c.TenantID, req.SessionId, c.AuditID()); err != nil {
		return nil, err
	}
	v, err := h.sessionView(ctx, c, req.SessionId)
	if err != nil {
		return nil, err
	}
	return generated.CancelVerificationSession200JSONResponse(v), nil
}

// ---------------------------------------------------------------- documents

func (h *Handlers) ovdView(ctx context.Context, c caller, ovdID uuid.UUID) (generated.OvdView, error) {
	var (
		v      generated.OvdView
		masked *string
		expiry *time.Time
	)
	err := h.deps.DB.QueryRow(ctx, `
		SELECT ovd_id, session_id, document_type, source_type, state, claim_names, document_number_masked, document_expiry
		  FROM ovd_records WHERE ovd_id = $1 AND tenant_id = $2`, ovdID, c.TenantID).
		Scan(&v.OvdId, &v.SessionId, &v.DocumentType, &v.SourceType, &v.State, &v.ClaimNames, &masked, &expiry)
	if isNoRows(err) {
		return v, notFound("document " + ovdID.String())
	}
	if err != nil {
		return v, fmt.Errorf("api: read document: %w", err)
	}
	v.NumberMasked = masked
	if expiry != nil {
		v.ExpiresOn = ptr(dateOf(*expiry))
	}
	v.ClaimNames = nonNil(v.ClaimNames)
	return v, nil
}

// GetOvd implements the generated interface.
func (h *Handlers) GetOvd(ctx context.Context, req generated.GetOvdRequestObject) (generated.GetOvdResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.ovdView(ctx, c, req.OvdId)
	if err != nil {
		return nil, err
	}
	return generated.GetOvd200JSONResponse(v), nil
}

// ReadOvdClaims implements the generated interface.
func (h *Handlers) ReadOvdClaims(ctx context.Context, req generated.ReadOvdClaimsRequestObject) (generated.ReadOvdClaimsResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	doc, err := h.ovdView(ctx, c, req.OvdId)
	if err != nil {
		return nil, err
	}
	claims, err := h.deps.Records.ReadClaims(ctx, c.TenantID, req.OvdId, c.reviewAuthz(doc.SessionId, ctx))
	if err != nil {
		return nil, decryptError(err)
	}
	return generated.ReadOvdClaims200JSONResponse(generated.OvdClaimsView{
		DocumentType: claims.DocumentType, SubjectToken: optString(claims.SubjectToken),
		DocumentNumber: optString(claims.DocumentNumber), IssuedOn: optString(claims.IssuedOn), ExpiresOn: optString(claims.ExpiresOn),
	}), nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// SubmitStepUpEvidence implements the generated interface.
//
// The institution names the check its customer has answered again; the platform
// runs it and scores the session again once the evidence lands. There is no
// second call: making an institution poll for a moment the platform can see for
// itself would be asking it to do the platform's waiting.
func (h *Handlers) SubmitStepUpEvidence(ctx context.Context, req generated.SubmitStepUpEvidenceRequestObject) (generated.SubmitStepUpEvidenceResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := h.sessionView(ctx, c, req.SessionId); err != nil {
		return nil, err
	}
	var checkType, subject string
	err = h.deps.DB.QueryRow(ctx, `
		SELECT check_type, subject_ref FROM verification_checks
		 WHERE check_id = $1 AND session_id = $2 AND tenant_id = $3`,
		req.Body.CheckId, req.SessionId, c.TenantID).Scan(&checkType, &subject)
	if isNoRows(err) {
		return nil, notFound("check " + req.Body.CheckId.String())
	}
	if err != nil {
		return nil, fmt.Errorf("api: read check: %w", err)
	}
	cmd := c.command(req.Params.IdempotencyKey, "step-up")
	if err := h.deps.Orchestrator.RequestCheck(ctx, c.TenantID, req.SessionId,
		verification.EvidenceType(checkType), subject, cmd); err != nil {
		return nil, err
	}
	v, err := h.sessionView(ctx, c, req.SessionId)
	if err != nil {
		return nil, err
	}
	return generated.SubmitStepUpEvidence202JSONResponse(v), nil
}
