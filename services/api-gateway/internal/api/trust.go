package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/httpapi"
)

// The trust registry routes (Phase 1B, docs/phase-1/06-signatures-trust-
// registry-keys.md §21). The registry is the platform's: every authenticated
// tenant may read it — a verifier that cannot read the registry cannot verify
// anything — and only governance principals of the platform tenant change it.

func (h *Handlers) trustReady() error {
	if h.deps.Governance == nil || h.deps.Registry == nil {
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the trust registry is not configured")
	}
	return nil
}

// reader is any authenticated principal.
func (h *Handlers) reader(ctx context.Context) (auth.Principal, error) {
	if err := h.trustReady(); err != nil {
		return auth.Principal{}, err
	}
	p, ok := httpapi.PrincipalFrom(ctx)
	if !ok {
		return auth.Principal{}, httpapi.Errorf(httpapi.CodeUnauthenticated, "a tenant API key is required")
	}
	return p, nil
}

// governor is a principal of the platform tenant. The governance role held by
// any other tenant's key grants nothing here.
func (h *Handlers) governor(ctx context.Context) (auth.Principal, error) {
	p, err := h.reader(ctx)
	if err != nil {
		return auth.Principal{}, err
	}
	if p.TenantID != h.deps.Registry.PlatformTenant() {
		return auth.Principal{}, httpapi.Errorf(httpapi.CodeForbidden, "only the platform's governance principals change the trust registry")
	}
	return p, nil
}

func governanceCommand(p auth.Principal, idempotencyKey, what string) string {
	return "api:" + p.ID.String() + ":" + idempotencyKey + ":" + what
}

// trustError keeps the registry's own failures meaningful at the edge.
func trustError(err error) error {
	switch {
	case errors.Is(err, trust.ErrSignerUnavailable):
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the registry signer is unavailable; retry").WithCause(err)
	case errors.Is(err, trust.ErrUncertified):
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the registry's signing key is not root-certified").WithCause(err)
	}
	return err
}

func (h *Handlers) institutionView(ctx context.Context, id uuid.UUID) (generated.InstitutionView, error) {
	v, registry, err := trust.LoadInstitution(ctx, h.deps.Registry.DB(), id)
	if err != nil {
		return generated.InstitutionView{}, err
	}
	if registry != h.deps.Registry.RegistryID() {
		return generated.InstitutionView{}, notFound("institution " + id.String())
	}
	return generated.InstitutionView{
		InstitutionId: v.ID, State: string(v.State), Environment: v.Environment, DisplayName: v.DisplayName,
		CanIssue: v.CanIssue, CanRely: v.CanRely, AdminKeyId: v.AdminKeyID, AdminPublicKey: b64(v.AdminPublicKey),
		RegisteredLogSeq: v.RegisteredLogSeq, LastLogSeq: v.LastLogSeq,
	}, nil
}

// RegisterInstitution implements the generated interface.
func (h *Handlers) RegisterInstitution(ctx context.Context, req generated.RegisterInstitutionRequestObject) (generated.RegisterInstitutionResponseObject, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return nil, err
	}
	pub, err := base64.RawURLEncoding.DecodeString(req.Body.AdminPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "admin_public_key is not a base64url Ed25519 public key")
	}
	reg, err := h.deps.Governance.Register(ctx, trust.RegisterRequest{
		LegalEntityRef: req.Body.LegalEntityRef, DisplayName: req.Body.DisplayName, Environment: string(req.Body.Environment),
		AdminKeyID: req.Body.AdminKeyId, AdminPublicKey: pub,
		CanIssue: req.Body.CanIssue != nil && *req.Body.CanIssue, CanRely: req.Body.CanRely != nil && *req.Body.CanRely,
		Principal: p.AuditID(), CommandID: governanceCommand(p, req.Params.IdempotencyKey, "register-institution"),
	})
	if err != nil {
		return nil, trustError(err)
	}
	return generated.RegisterInstitution201JSONResponse{
		InstitutionId: reg.InstitutionID, TenantId: reg.TenantID, State: "REGISTERED", RegisteredLogSeq: reg.LogSeq,
		Nonce: reg.Nonce, NonceExpiresAt: reg.NonceExpiresAt.UTC(),
	}, nil
}

// SubmitInstitutionAdminProof implements the generated interface.
func (h *Handlers) SubmitInstitutionAdminProof(ctx context.Context, req generated.SubmitInstitutionAdminProofRequestObject) (generated.SubmitInstitutionAdminProofResponseObject, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(req.Body.Signature)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "signature is not base64url")
	}
	if err := h.deps.Governance.SubmitAdminProof(ctx, trust.AdminProofRequest{
		InstitutionID: req.InstitutionId, Nonce: req.Body.Nonce, Signature: sig,
		Principal: p.AuditID(), CommandID: governanceCommand(p, req.Params.IdempotencyKey, "admin-key-proof"),
	}); err != nil {
		return nil, trustError(err)
	}
	v, err := h.institutionView(ctx, req.InstitutionId)
	if err != nil {
		return nil, err
	}
	return generated.SubmitInstitutionAdminProof200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// ApproveInstitution implements the generated interface.
func (h *Handlers) ApproveInstitution(ctx context.Context, req generated.ApproveInstitutionRequestObject) (generated.ApproveInstitutionResponseObject, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Governance.Approve(ctx, trust.DecisionRequest{
		InstitutionID: req.InstitutionId, Principal: p.AuditID(), CanIssue: req.Body.CanIssue, CanRely: req.Body.CanRely,
		CommandID: governanceCommand(p, req.Params.IdempotencyKey, "approve-institution"),
	}); err != nil {
		return nil, trustError(err)
	}
	v, err := h.institutionView(ctx, req.InstitutionId)
	if err != nil {
		return nil, err
	}
	return generated.ApproveInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// decideInstitution runs one reasoned governance decision and reads the result.
func (h *Handlers) decideInstitution(ctx context.Context, id uuid.UUID, reason, key, what string,
	act func(context.Context, trust.DecisionRequest) error) (generated.InstitutionView, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return generated.InstitutionView{}, err
	}
	if err := act(ctx, trust.DecisionRequest{InstitutionID: id, ReasonCode: reason, Principal: p.AuditID(),
		CommandID: governanceCommand(p, key, what)}); err != nil {
		return generated.InstitutionView{}, trustError(err)
	}
	return h.institutionView(ctx, id)
}

// RejectInstitution implements the generated interface.
func (h *Handlers) RejectInstitution(ctx context.Context, req generated.RejectInstitutionRequestObject) (generated.RejectInstitutionResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	v, err := h.decideInstitution(ctx, req.InstitutionId, req.Body.ReasonCode, req.Params.IdempotencyKey, "reject-institution", h.deps.Governance.Reject)
	if err != nil {
		return nil, err
	}
	return generated.RejectInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// SuspendInstitution implements the generated interface.
func (h *Handlers) SuspendInstitution(ctx context.Context, req generated.SuspendInstitutionRequestObject) (generated.SuspendInstitutionResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	v, err := h.decideInstitution(ctx, req.InstitutionId, req.Body.ReasonCode, req.Params.IdempotencyKey, "suspend-institution", h.deps.Governance.Suspend)
	if err != nil {
		return nil, err
	}
	return generated.SuspendInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// ReinstateInstitution implements the generated interface.
func (h *Handlers) ReinstateInstitution(ctx context.Context, req generated.ReinstateInstitutionRequestObject) (generated.ReinstateInstitutionResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	v, err := h.decideInstitution(ctx, req.InstitutionId, req.Body.ReasonCode, req.Params.IdempotencyKey, "reinstate-institution", h.deps.Governance.Reinstate)
	if err != nil {
		return nil, err
	}
	return generated.ReinstateInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// RevokeInstitution implements the generated interface.
func (h *Handlers) RevokeInstitution(ctx context.Context, req generated.RevokeInstitutionRequestObject) (generated.RevokeInstitutionResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	v, err := h.decideInstitution(ctx, req.InstitutionId, req.Body.ReasonCode, req.Params.IdempotencyKey, "revoke-institution", h.deps.Governance.Revoke)
	if err != nil {
		return nil, err
	}
	return generated.RevokeInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}

// ListRegistryEntries implements the generated interface: everything a
// tenant needs to verify the registry itself, against the roots it pins.
func (h *Handlers) ListRegistryEntries(ctx context.Context, req generated.ListRegistryEntriesRequestObject) (generated.ListRegistryEntriesResponseObject, error) {
	if _, err := h.reader(ctx); err != nil {
		return nil, err
	}
	after, limit := int64(0), 100
	if req.Params.AfterSeq != nil {
		after = *req.Params.AfterSeq
	}
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if after < 0 || limit < 1 || limit > 100 {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "after_seq must be at least 0 and limit between 1 and 100")
	}
	entries, err := trust.Entries(ctx, h.deps.Registry.DB(), h.deps.Registry.RegistryID(), after+1, after+int64(limit))
	if err != nil {
		return nil, err
	}
	page := generated.ListRegistryEntries200JSONResponse{RegistryId: h.deps.Registry.RegistryID(), Entries: []generated.RegistryEntryView{}}
	for _, e := range entries {
		// Numbers pass through exactly, so a verifier re-canonicalising the body
		// gets the bytes that were hashed.
		var body map[string]interface{}
		dec := json.NewDecoder(strings.NewReader(string(e.Body)))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			return nil, err
		}
		page.Entries = append(page.Entries, generated.RegistryEntryView{
			LogSeq: e.LogSeq, EntryType: string(e.Type), Body: body, BodyDigest: b64(e.BodyDigest),
			PrevEntryHash: b64(e.PrevHash), EntryHash: b64(e.EntryHash), SignedBytes: b64(e.SignedBytes),
			Signature: b64(e.Signature), SignerKeyId: e.SignerKeyID,
		})
	}
	return page, nil
}

// GetLatestRegistryCheckpoint implements the generated interface.
func (h *Handlers) GetLatestRegistryCheckpoint(ctx context.Context, _ generated.GetLatestRegistryCheckpointRequestObject) (generated.GetLatestRegistryCheckpointResponseObject, error) {
	if _, err := h.reader(ctx); err != nil {
		return nil, err
	}
	cp, err := trust.LatestCheckpoint(ctx, h.deps.Registry.DB(), h.deps.Registry.RegistryID())
	if err != nil {
		return nil, err
	}
	return generated.GetLatestRegistryCheckpoint200JSONResponse{
		RegistryId: cp.RegistryID, CheckpointSeq: cp.Seq, TreeSize: cp.TreeSize, HeadHash: b64(cp.HeadHash),
		IssuedAt: cp.IssuedAt.UTC(), SignedBytes: b64(cp.SignedBytes), Signature: b64(cp.Signature), SignerKeyId: cp.SignerKeyID,
	}, nil
}
