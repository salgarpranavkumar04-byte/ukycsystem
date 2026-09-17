package api

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/httpapi"
)

func (h *Handlers) blockView(ctx context.Context, c caller, blockID uuid.UUID) (generated.IdentityBlockView, error) {
	b, err := identityblock.Load(ctx, h.deps.DB, c.TenantID, blockID)
	if err != nil {
		return generated.IdentityBlockView{}, err
	}
	v := generated.IdentityBlockView{
		BlockId: b.BlockID, SubjectReference: b.SubjectReference, State: string(b.State),
		CurrentVersionNo: b.CurrentVersionNo, ClaimNames: nonNil(b.ClaimNames), CddDueAt: optTime(b.CDDDueAt),
		LifecycleReason: b.LifecycleReason,
	}
	return v, nil
}

// GetIdentityBlock implements the generated interface.
func (h *Handlers) GetIdentityBlock(ctx context.Context, req generated.GetIdentityBlockRequestObject) (generated.GetIdentityBlockResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.blockView(ctx, c, req.BlockId)
	if err != nil {
		return nil, err
	}
	return generated.GetIdentityBlock200JSONResponse(v), nil
}

// ReadIdentityBlockClaims implements the generated interface.
func (h *Handlers) ReadIdentityBlockClaims(ctx context.Context, req generated.ReadIdentityBlockClaimsRequestObject) (generated.ReadIdentityBlockClaimsResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	b, err := identityblock.Load(ctx, h.deps.DB, c.TenantID, req.BlockId)
	if err != nil {
		return nil, err
	}
	if b.CurrentVersionNo == 0 {
		return nil, httpapi.Errorf(httpapi.CodePreconditionFailed, "the block has no verified claims yet")
	}
	claims, err := h.deps.Blocks.ReadClaims(ctx, c.TenantID, req.BlockId, b.CurrentVersionNo, c.reviewAuthz(req.BlockId, ctx))
	if err != nil {
		return nil, decryptError(err)
	}
	out := generated.IdentityBlockClaimsView{
		VersionNo: b.CurrentVersionNo, LegalName: optString(claims.LegalName), DateOfBirth: optString(claims.DateOfBirth),
		Address: optString(claims.Address), Nationality: optString(claims.Nationality), SubjectToken: optString(claims.SubjectToken),
		OvdReferences: []generated.OvdReferenceView{},
	}
	for _, r := range claims.OVDReferences {
		out.OvdReferences = append(out.OvdReferences, generated.OvdReferenceView{
			OvdId: r.OVDID, DocumentType: r.DocumentType, NumberMasked: optString(r.NumberMasked),
			IssuingAuthority: optString(r.IssuingAuthority), ExpiresOn: optString(r.ExpiresOn), Primary: r.Primary,
		})
	}
	return generated.ReadIdentityBlockClaims200JSONResponse(out), nil
}

func (h *Handlers) lifecycle(ctx context.Context, blockID uuid.UUID, idempotencyKey, reason, what string,
	apply func(context.Context, identityblock.LifecycleRequest) error) (generated.IdentityBlockView, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return generated.IdentityBlockView{}, err
	}
	if err := apply(ctx, identityblock.LifecycleRequest{
		TenantID: c.TenantID, InstitutionID: c.institutionID, BlockID: blockID, Principal: c.AuditID(),
		ReasonCode: reason, CommandID: c.command(idempotencyKey, what),
	}); err != nil {
		return generated.IdentityBlockView{}, err
	}
	return h.blockView(ctx, c, blockID)
}

// SuspendIdentityBlock implements the generated interface.
func (h *Handlers) SuspendIdentityBlock(ctx context.Context, req generated.SuspendIdentityBlockRequestObject) (generated.SuspendIdentityBlockResponseObject, error) {
	if err := h.ready(); err != nil {
		return nil, err
	}
	v, err := h.lifecycle(ctx, req.BlockId, req.Params.IdempotencyKey, req.Body.ReasonCode, "suspend", h.deps.Blocks.Suspend)
	if err != nil {
		return nil, err
	}
	return generated.SuspendIdentityBlock200JSONResponse{IdentityBlockJSONResponse: generated.IdentityBlockJSONResponse(v)}, nil
}

// ReinstateIdentityBlock implements the generated interface.
func (h *Handlers) ReinstateIdentityBlock(ctx context.Context, req generated.ReinstateIdentityBlockRequestObject) (generated.ReinstateIdentityBlockResponseObject, error) {
	if err := h.ready(); err != nil {
		return nil, err
	}
	v, err := h.lifecycle(ctx, req.BlockId, req.Params.IdempotencyKey, req.Body.ReasonCode, "reinstate", h.deps.Blocks.Reinstate)
	if err != nil {
		return nil, err
	}
	return generated.ReinstateIdentityBlock200JSONResponse{IdentityBlockJSONResponse: generated.IdentityBlockJSONResponse(v)}, nil
}

// CloseIdentityBlock implements the generated interface.
func (h *Handlers) CloseIdentityBlock(ctx context.Context, req generated.CloseIdentityBlockRequestObject) (generated.CloseIdentityBlockResponseObject, error) {
	if err := h.ready(); err != nil {
		return nil, err
	}
	v, err := h.lifecycle(ctx, req.BlockId, req.Params.IdempotencyKey, req.Body.ReasonCode, "close", h.deps.Blocks.Close)
	if err != nil {
		return nil, err
	}
	return generated.CloseIdentityBlock200JSONResponse{IdentityBlockJSONResponse: generated.IdentityBlockJSONResponse(v)}, nil
}

// RevokeIdentityBlock implements the generated interface.
func (h *Handlers) RevokeIdentityBlock(ctx context.Context, req generated.RevokeIdentityBlockRequestObject) (generated.RevokeIdentityBlockResponseObject, error) {
	if err := h.ready(); err != nil {
		return nil, err
	}
	v, err := h.lifecycle(ctx, req.BlockId, req.Params.IdempotencyKey, req.Body.ReasonCode, "revoke", h.deps.Blocks.Revoke)
	if err != nil {
		return nil, err
	}
	return generated.RevokeIdentityBlock200JSONResponse{IdentityBlockJSONResponse: generated.IdentityBlockJSONResponse(v)}, nil
}

// decryptError keeps a refused unwrap a refusal, not an internal error.
func decryptError(err error) error {
	switch {
	case errors.Is(err, keyprovider.ErrUnauthorized):
		return httpapi.Errorf(httpapi.CodeForbidden, "this purpose of use does not permit reading these claims").WithCause(err)
	case errors.Is(err, keyprovider.ErrRateLimited):
		return httpapi.Errorf(httpapi.CodeRateLimited, "claims were read too often; retry later").WithCause(err)
	}
	return err
}

func dateOf(t time.Time) openapi_types.Date { return openapi_types.Date{Time: t} }
