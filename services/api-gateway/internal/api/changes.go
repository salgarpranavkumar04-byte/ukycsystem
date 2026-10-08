package api

import (
	"context"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/httpapi"
)

// An institution's changes to its own customers (18 §D, §J).
//
// Both routes are the issuer's side of the flow and nothing else. There is no
// route here, and none anywhere, that tells an issuer who relied on what
// changed: that is the platform's record, in the platform's tenant, and an
// issuer that could read it would learn its customers' other banks.

func changeView(ch kycchange.Change) generated.KycChangeView {
	v := generated.KycChangeView{
		ChangeId: ch.ChangeID, BlockId: ch.BlockID, ChangeSeq: ch.Seq, Source: ch.Source,
		ChangeType: ch.ChangeType, Claims: nonNil(ch.Claims), State: string(ch.State),
	}
	if ch.Reason != "" {
		reason := ch.Reason
		v.ReasonCode = &reason
	}
	v.SessionId = ch.SessionID
	if ch.VersionNo != nil {
		v.BlockVersionNo = ch.VersionNo
		changed := nonNil(ch.ChangedClaims)
		material := ch.Material
		v.ChangedClaims, v.MaterialChange = &changed, &material
	}
	return v
}

// CreateKycChange implements the generated interface.
func (h *Handlers) CreateKycChange(ctx context.Context, req generated.CreateKycChangeRequestObject) (generated.CreateKycChangeResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Changes == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "KYC changes are not configured")
	}
	ch, err := h.deps.Changes.Detect(ctx, kycchange.DetectRequest{
		TenantID: c.TenantID, InstitutionID: c.institutionID, BlockID: req.BlockId,
		Source: string(req.Body.Source), ChangeType: req.Body.ChangeType, Claims: req.Body.Claims,
		Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "kyc-change"),
	})
	if err != nil {
		return nil, err
	}
	// Validation and the refresh session follow at once: what the institution
	// asked for is either something its policy allows, or a refusal it should
	// be told about in the same answer rather than by polling.
	ch, err = h.deps.Changes.Advance(ctx, c.TenantID, ch.ChangeID)
	if err != nil {
		return nil, err
	}
	return generated.CreateKycChange201JSONResponse(changeView(ch)), nil
}

// GetKycChange implements the generated interface.
func (h *Handlers) GetKycChange(ctx context.Context, req generated.GetKycChangeRequestObject) (generated.GetKycChangeResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Changes == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "KYC changes are not configured")
	}
	ch, err := h.deps.Changes.Read(ctx, c.TenantID, req.ChangeId)
	if err != nil {
		return nil, err
	}
	if ch.BlockID != req.BlockId {
		// The change belongs to another of this institution's blocks: the path
		// names a change of that block, and this is not one.
		return nil, httpapi.Errorf(httpapi.CodeNotFound, "change %s does not exist", req.ChangeId)
	}
	return generated.GetKycChange200JSONResponse(changeView(ch)), nil
}
