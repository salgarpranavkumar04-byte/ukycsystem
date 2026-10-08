package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The holder channel (docs/phase-1/12-api-contract.md §34.2 E). A holder is
// authenticated by the session cookie, before the handler runs (Protect); the
// handlers act only for that holder's own transfer.

// HolderCookie names the holder session cookie.
const HolderCookie = "ukyc_holder"

// HolderAuthenticator opens a holder session from its cookie, and says whether
// a change came from the holder's own page.
type HolderAuthenticator interface {
	Authenticate(ctx context.Context, token string) (transfer.Holder, error)
	CheckCSRF(h transfer.Holder, token string) error
}

type holderKey struct{}

func withHolder(ctx context.Context, h transfer.Holder) context.Context {
	return context.WithValue(ctx, holderKey{}, h)
}

func (h *Handlers) holder(ctx context.Context) (transfer.Holder, error) {
	if h.deps.Transfers == nil || h.deps.DB == nil {
		return transfer.Holder{}, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the holder channel is not configured")
	}
	holder, ok := ctx.Value(holderKey{}).(transfer.Holder)
	if !ok {
		return transfer.Holder{}, httpapi.Errorf(httpapi.CodeUnauthenticated, "a holder session is required")
	}
	return holder, nil
}

// holderCommand derives a domain command id from the holder session and the
// Idempotency-Key, so a retried request replays the command.
func holderCommand(h transfer.Holder, key, what string) string {
	return fmt.Sprintf("holder:%s:%s:%s", h.SessionID, key, what)
}

func holderActor(h transfer.Holder) applier.Actor {
	return applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + h.SessionID.String()}
}

func (h *Handlers) holderView(ctx context.Context, holder transfer.Holder) (generated.HolderTransferView, error) {
	v, err := transfer.HolderProjection(ctx, h.deps.DB, holder)
	if err != nil {
		return generated.HolderTransferView{}, err
	}
	token, err := h.deps.Transfers.CSRFToken(holder)
	if err != nil {
		return generated.HolderTransferView{}, err
	}
	out := generated.HolderTransferView{
		PresentationId: v.TransferID, State: string(v.State), Scope: generated.HolderTransferViewScope(v.Scope),
		RecipientName: v.RecipientName, PurposeCode: v.Purpose, RequestedClaims: v.RequestedClaims, LinkOnly: v.LinkOnly,
		ExpiresAt: v.ExpiresAt.UTC(), CsrfToken: token,
	}
	if out.RequestedClaims == nil {
		out.RequestedClaims = []string{}
	}
	if v.ReasonCode != "" {
		out.ReasonCode = &v.ReasonCode
	}
	return out, nil
}

// OpenHolderSession implements the generated interface.
func (h *Handlers) OpenHolderSession(ctx context.Context, req generated.OpenHolderSessionRequestObject) (generated.OpenHolderSessionResponseObject, error) {
	if err := h.holderFrozen(); err != nil {
		return nil, err
	}
	if h.deps.Transfers == nil || h.deps.DB == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the holder channel is not configured")
	}
	if req.Body == nil {
		return nil, transfer.ErrCodeNotFound
	}
	// The code is single-use; its redemption is the idempotency.
	sess, err := h.deps.Transfers.Engage(ctx, transfer.EngageInput{Code: req.Body.RequestCode,
		CommandID: fmt.Sprintf("holder-open:%s:%d", req.Params.IdempotencyKey, time.Now().UnixNano())})
	if err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, sess.Holder)
	if err != nil {
		return nil, err
	}
	cookie := fmt.Sprintf("%s=%s; Path=/api/v1/holder; Max-Age=%d; HttpOnly; Secure; SameSite=Strict",
		HolderCookie, sess.Token, int(time.Until(sess.ExpiresAt).Seconds()))
	return generated.OpenHolderSession201JSONResponse{Body: view,
		Headers: generated.OpenHolderSession201ResponseHeaders{SetCookie: &cookie}}, nil
}

// GetHolderSession implements the generated interface.
func (h *Handlers) GetHolderSession(ctx context.Context, _ generated.GetHolderSessionRequestObject) (generated.GetHolderSessionResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.GetHolderSession200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// SelectCredential implements the generated interface.
func (h *Handlers) SelectCredential(ctx context.Context, req generated.SelectCredentialRequestObject) (generated.SelectCredentialResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, transfer.ErrCodeNotFound
	}
	err = h.deps.Transfers.Select(ctx, transfer.SelectInput{Holder: holder, Code: req.Body.ShareCode,
		CommandID: holderCommand(holder, req.Params.IdempotencyKey, "select")})
	if err != nil {
		return nil, holderError(err)
	}
	holder.Scope = transfer.ScopeSelected
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.SelectCredential200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// CancelHolderSession implements the generated interface.
func (h *Handlers) CancelHolderSession(ctx context.Context, req generated.CancelHolderSessionRequestObject) (generated.CancelHolderSessionResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Transfers.Cancel(ctx, transfer.CancelInput{TransferID: holder.TransferID, Actor: holderActor(holder),
		CommandID: holderCommand(holder, req.Params.IdempotencyKey, "cancel")}); err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.CancelHolderSession200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// holderError maps the transfer's own errors that are not kernel errors.
func holderError(err error) error {
	if err == transfer.ErrThrottled {
		return httpapi.Errorf(httpapi.CodeRateLimited, "this credential has been presented too often; try later").WithCause(err)
	}
	return err
}

// HolderCSRFHeader carries the token a holder's page sends back on a change.
const HolderCSRFHeader = "X-UKYC-Holder-CSRF"

// GetConsent implements the generated interface.
func (h *Handlers) GetConsent(ctx context.Context, _ generated.GetConsentRequestObject) (generated.GetConsentResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.deps.Transfers.Consent(ctx, holder)
	if err != nil {
		return nil, err
	}
	claims := v.Artefact.Scope.Claims
	if claims == nil {
		claims = []string{}
	}
	validUntil, _ := time.Parse(time.RFC3339, v.Artefact.ValidUntil)
	out := generated.HolderConsentJSONResponse{
		ConsentId: v.ConsentID, State: generated.HolderConsentViewState(v.State), Text: v.Text, RenderedTextDigest: v.Digest,
		RecipientName: v.RecipientName, ProviderName: v.ProviderName,
		PurposeCode: v.Artefact.PurposeCode, Claims: claims, ValidUntil: validUntil.UTC(),
	}
	if v.Standing != nil {
		standingUntil, _ := time.Parse(time.RFC3339, v.Standing.ValidUntil)
		out.Standing = &struct {
			RenderedTextDigest string    `json:"rendered_text_digest"`
			Text               string    `json:"text"`
			ValidUntil         time.Time `json:"valid_until"`
		}{RenderedTextDigest: v.Standing.Digest, Text: v.Standing.Text, ValidUntil: standingUntil.UTC()}
	}
	return generated.GetConsent200JSONResponse{HolderConsentJSONResponse: out}, nil
}

// DecideConsent implements the generated interface.
func (h *Handlers) DecideConsent(ctx context.Context, req generated.DecideConsentRequestObject) (generated.DecideConsentResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "a consent decision has a body")
	}
	decision := transfer.ConsentDecision{Holder: holder, CommandID: holderCommand(holder, req.Params.IdempotencyKey, "consent")}
	if req.Body.RenderedTextDigest != nil {
		decision.Digest = *req.Body.RenderedTextDigest
	}
	if req.Body.AllowUpdates != nil && *req.Body.AllowUpdates {
		decision.AllowUpdates = true
		if req.Body.StandingRenderedTextDigest != nil {
			decision.StandingDigest = *req.Body.StandingRenderedTextDigest
		}
	}
	if req.Body.Decision == generated.CAPTURE {
		err = h.deps.Transfers.CaptureConsent(ctx, decision)
	} else {
		err = h.deps.Transfers.DenyConsent(ctx, decision)
	}
	if err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.DecideConsent200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// RevokeConsent implements the generated interface.
func (h *Handlers) RevokeConsent(ctx context.Context, req generated.RevokeConsentRequestObject) (generated.RevokeConsentResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Transfers.RevokeConsent(ctx, holder, holderCommand(holder, req.Params.IdempotencyKey, "revoke-consent")); err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.RevokeConsent200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// IssueChallenge implements the generated interface.
func (h *Handlers) IssueChallenge(ctx context.Context, req generated.IssueChallengeRequestObject) (generated.IssueChallengeResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	c, err := h.deps.Transfers.IssueChallenge(ctx, holder, holderCommand(holder, req.Params.IdempotencyKey, "challenge"))
	if err != nil {
		return nil, holderError(err)
	}
	return generated.IssueChallenge201JSONResponse{
		ChallengeId: c.ChallengeID, ServerNonce: c.ServerNonce, VisualCode: c.VisualCode,
		ActiveSequence: c.ActiveSequence, RespondBy: c.RespondBy, MinCaptureMs: c.MinCaptureMS, MaxCaptureMs: c.MaxCaptureMS,
	}, nil
}

// SubmitHolderCapture implements the generated interface.
func (h *Handlers) SubmitHolderCapture(ctx context.Context, req generated.SubmitHolderCaptureRequestObject) (generated.SubmitHolderCaptureResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "a capture has a body")
	}
	captureDigest, err := base64.RawURLEncoding.DecodeString(req.Body.CaptureDigest)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "capture_digest is base64url").WithCause(err)
	}
	if err := h.deps.Transfers.SubmitCapture(ctx, transfer.CaptureInput{
		Holder: holder, ChallengeID: req.Body.ChallengeId, ServerNonce: req.Body.ServerNonce, VisualCode: req.Body.VisualCode,
		Ref: req.Body.CaptureRef, Digest: captureDigest, DurationMS: req.Body.DurationMs,
		CommandID: holderCommand(holder, req.Params.IdempotencyKey, "capture"),
	}); err != nil {
		return nil, holderError(err)
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.SubmitHolderCapture200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// WithdrawConsent implements the generated interface.
func (h *Handlers) WithdrawConsent(ctx context.Context, req generated.WithdrawConsentRequestObject) (generated.WithdrawConsentResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Deliveries == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "deliveries are not configured")
	}
	if err := h.deps.Deliveries.WithdrawConsent(ctx, holder,
		holderCommand(holder, req.Params.IdempotencyKey, "withdraw-consent")); err != nil {
		return nil, err
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.WithdrawConsent200JSONResponse{HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}
