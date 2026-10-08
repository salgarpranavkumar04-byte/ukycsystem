package api

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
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
	if err := h.holderFrozen(); err != nil {
		return nil, err
	}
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
	if err := h.holderFrozen(); err != nil {
		return nil, err
	}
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

// RetrieveDelivery implements the generated interface.
func (h *Handlers) RetrieveDelivery(ctx context.Context, req generated.RetrieveDeliveryRequestObject) (generated.RetrieveDeliveryResponseObject, error) {
	c, err := h.transferring(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Deliveries == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "deliveries are not configured")
	}
	d, err := h.deps.Deliveries.Retrieve(ctx, transfer.RetrieveInput{
		TenantID: c.TenantID, InstitutionID: c.institutionID, TransferID: req.PresentationId,
		Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "retrieve-delivery"),
	})
	if err != nil {
		return nil, err
	}
	view, err := deliveryView(d)
	if err != nil {
		return nil, err
	}
	return generated.RetrieveDelivery200JSONResponse(view), nil
}

// deliveryView is what the relier receives over the wire. The signed objects
// are passed through exactly as they were signed, so the relier verifies the
// same bytes the issuer and the platform signed.
func deliveryView(d transfer.Delivery) (generated.DeliveryView, error) {
	out := generated.DeliveryView{
		DeliveryId: d.DeliveryID, PresentationId: d.PresentationID, IssuerInstitutionId: d.IssuerInstitutionID,
		PurposeCode: d.PurposeCode, LinkOnly: d.LinkOnly,
	}
	for _, s := range []struct {
		from portable.Signed
		into *generated.SignedObject
	}{
		{d.Credential, &out.Credential}, {d.Receipt, &out.IssuanceReceipt}, {d.PresentationReceipt, &out.PresentationReceipt},
	} {
		var object map[string]any
		if err := json.Unmarshal(s.from.Signed, &object); err != nil {
			return generated.DeliveryView{}, fmt.Errorf("api: read a signed object: %w", err)
		}
		*s.into = generated.SignedObject{Signed: object, Sig: s.from.Sig}
	}
	out.Claims = make([]struct {
		Name string `json:"name"`
		Salt string `json:"salt"`

		Value string `json:"value"`
	}, 0, len(d.Claims))
	for _, c := range d.Claims {
		out.Claims = append(out.Claims, struct {
			Name string `json:"name"`
			Salt string `json:"salt"`

			Value string `json:"value"`
		}{Name: c.Name, Salt: c.Salt, Value: c.Value})
	}
	out.HolderVerification.Liveness = generated.DeliveryViewHolderVerificationLiveness(d.HolderVerification.Liveness)
	out.HolderVerification.HolderMatch = generated.DeliveryViewHolderVerificationHolderMatch(d.HolderVerification.HolderMatch)
	if d.HolderVerification.ProviderClass != "" {
		class := generated.DeliveryViewHolderVerificationProviderClass(d.HolderVerification.ProviderClass)
		out.HolderVerification.ProviderClass = &class
	}
	if len(d.HolderVerification.ModelVersions) > 0 {
		versions := d.HolderVerification.ModelVersions
		out.HolderVerification.ModelVersions = &versions
	}
	if d.HolderVerification.VerifiedAt != "" {
		at := d.HolderVerification.VerifiedAt
		out.HolderVerification.VerifiedAt = &at
	}
	return out, nil
}

// GetConsentRecord implements the generated interface (§34.2 F).
func (h *Handlers) GetConsentRecord(ctx context.Context, req generated.GetConsentRecordRequestObject) (generated.GetConsentRecordResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	r, err := transfer.ReadConsent(ctx, h.deps.DB, c.institutionID, req.ConsentId)
	if err != nil {
		return nil, err
	}
	out := generated.ConsentRecordView{
		ConsentId: r.ConsentID, ConsentType: r.Type, State: r.State, ValidUntil: r.ValidUntil.UTC(),
		SessionId: r.SessionID, PresentationId: r.TransferID,
		CapturedAt: utc(r.CapturedAt), GrantedAt: utc(r.GrantedAt), ConsumedAt: utc(r.ConsumedAt),
		WithdrawnAt: utc(r.WithdrawnAt), RevokedAt: utc(r.RevokedAt),
	}
	for _, s := range []struct {
		from string
		into **string
	}{
		{r.Purpose, &out.PurposeCode}, {r.TextDigest, &out.RenderedTextDigest},
		{r.TextVersion, &out.ConsentTextVersion}, {r.RevocationReason, &out.RevocationReason},
	} {
		if s.from != "" {
			v := s.from
			*s.into = &v
		}
	}
	if r.Claims != nil {
		claims := r.Claims
		out.Claims = &claims
	}
	return generated.GetConsentRecord200JSONResponse(out), nil
}

// utc is a nullable time as the API carries it.
func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

// ReasonHolderChannelFrozen refuses a new holder-mediated flow where
// institutions hold their own data (Phase 2B, ADR-030).
const ReasonHolderChannelFrozen = "HOLDER_CHANNEL_FROZEN"

// holderFrozen refuses to start a holder-mediated transfer on a deployment
// whose institutions hold their own data: there, reuse is institution-driven
// through /api/v1/reuse-requests. Existing transfers, consents and links stay
// readable, withdrawable and challengeable.
func (h *Handlers) holderFrozen() error {
	if !h.deps.HolderFrozen {
		return nil
	}
	return fsm.PreconditionFailed(ReasonHolderChannelFrozen,
		"the holder channel takes no new transfers here; reuse is institution-driven through /api/v1/reuse-requests")
}
