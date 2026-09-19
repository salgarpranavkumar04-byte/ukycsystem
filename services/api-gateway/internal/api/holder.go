package api

import (
	"context"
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

// HolderAuthenticator opens a holder session from its cookie.
type HolderAuthenticator interface {
	Authenticate(ctx context.Context, token string) (transfer.Holder, error)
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
	out := generated.HolderTransferView{
		PresentationId: v.TransferID, State: string(v.State), Scope: generated.HolderTransferViewScope(v.Scope),
		RecipientName: v.RecipientName, PurposeCode: v.Purpose, RequestedClaims: v.RequestedClaims, LinkOnly: v.LinkOnly,
		ExpiresAt: v.ExpiresAt.UTC(),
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
