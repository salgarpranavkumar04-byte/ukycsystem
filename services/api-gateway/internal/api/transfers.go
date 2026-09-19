package api

import (
	"context"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The relier's transfer routes (docs/phase-1/12-api-contract.md §34.2 D) and
// the issuer's share codes (§34.2 C). A transfer is found by the relier's own
// institution only; another's answers as absent.

func (h *Handlers) transferring(ctx context.Context) (caller, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return caller{}, err
	}
	if h.deps.Transfers == nil {
		return caller{}, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "credential transfers are not configured")
	}
	return c, nil
}

func codeView(c transfer.Code) generated.Code { return generated.Code{Qr: c.QR, Human: c.Human} }

func relierView(v transfer.RelierView) generated.RelierTransferJSONResponse {
	out := generated.RelierTransferJSONResponse{
		PresentationId: v.TransferID, Status: generated.RelierTransferViewStatus(v.Status), PurposeCode: v.Purpose,
		RequestedClaims: v.RequestedClaims, MinAssurance: v.MinAssurance, LinkOnly: v.LinkOnly, ExpiresAt: v.ExpiresAt.UTC(),
		IssuerInstitutionId: v.IssuerInstitutionID,
	}
	if out.RequestedClaims == nil {
		out.RequestedClaims = []string{}
	}
	if v.CoarseReason != "" {
		r := generated.RelierTransferViewCoarseReason(v.CoarseReason)
		out.CoarseReason = &r
	}
	return out
}

// CreateTransfer implements the generated interface.
func (h *Handlers) CreateTransfer(ctx context.Context, req generated.CreateTransferRequestObject) (generated.CreateTransferResponseObject, error) {
	c, err := h.transferring(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "a transfer request has a body")
	}
	claims := []string{}
	if req.Body.RequestedClaims != nil {
		for _, name := range *req.Body.RequestedClaims {
			claims = append(claims, string(name))
		}
	}
	linkOnly := req.Body.LinkOnly != nil && *req.Body.LinkOnly
	r, err := h.deps.Transfers.Request(ctx, transfer.RequestInput{TenantID: c.TenantID, InstitutionID: c.institutionID,
		Purpose: string(req.Body.PurposeCode), Claims: claims, MinAssurance: string(req.Body.MinAssurance), RPNonce: req.Body.RpNonce,
		LinkOnly: linkOnly, Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "transfer")})
	if err != nil {
		return nil, err
	}
	return generated.CreateTransfer201JSONResponse{PresentationId: r.TransferID, RequestCode: codeView(r.RequestCode),
		ExpiresAt: r.ExpiresAt.UTC()}, nil
}

// GetTransfer implements the generated interface.
func (h *Handlers) GetTransfer(ctx context.Context, req generated.GetTransferRequestObject) (generated.GetTransferResponseObject, error) {
	c, err := h.transferring(ctx)
	if err != nil {
		return nil, err
	}
	v, err := transfer.RelierProjection(ctx, h.deps.DB, c.institutionID, req.PresentationId)
	if err != nil {
		return nil, err
	}
	return generated.GetTransfer200JSONResponse{RelierTransferJSONResponse: relierView(v)}, nil
}

// CancelTransfer implements the generated interface.
func (h *Handlers) CancelTransfer(ctx context.Context, req generated.CancelTransferRequestObject) (generated.CancelTransferResponseObject, error) {
	c, err := h.transferring(ctx)
	if err != nil {
		return nil, err
	}
	// Only the relier's own transfer; another's is not found.
	if _, err := transfer.RelierProjection(ctx, h.deps.DB, c.institutionID, req.PresentationId); err != nil {
		return nil, err
	}
	if err := h.deps.Transfers.Cancel(ctx, transfer.CancelInput{TransferID: req.PresentationId,
		Actor: applier.Actor{Kind: fsm.ActorRelier, ID: c.AuditID()}, CommandID: c.command(req.Params.IdempotencyKey, "cancel-transfer")}); err != nil {
		return nil, err
	}
	v, err := transfer.RelierProjection(ctx, h.deps.DB, c.institutionID, req.PresentationId)
	if err != nil {
		return nil, err
	}
	return generated.CancelTransfer200JSONResponse{RelierTransferJSONResponse: relierView(v)}, nil
}

// IssueShareCode implements the generated interface.
func (h *Handlers) IssueShareCode(ctx context.Context, req generated.IssueShareCodeRequestObject) (generated.IssueShareCodeResponseObject, error) {
	c, err := h.transferring(ctx)
	if err != nil {
		return nil, err
	}
	sc, err := h.deps.Transfers.IssueShareCode(ctx, transfer.ShareCodeInput{TenantID: c.TenantID, InstitutionID: c.institutionID,
		CredentialID: req.CredentialId, Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "share-code")})
	if err != nil {
		return nil, err
	}
	return generated.IssueShareCode201JSONResponse{ShareCode: codeView(sc.Code), ExpiresAt: sc.ExpiresAt.UTC()}, nil
}
