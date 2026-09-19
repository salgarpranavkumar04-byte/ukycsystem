package api

import (
	"context"
	"encoding/base64"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/httpapi"
)

// Institution signing keys in the registry (§21.4, §30.2). An institution
// registers and revokes only its own keys, with its admin key's co-signature;
// governance activates, rejects, and declares a compromise. Every tenant may
// read a key.

// registrant is a principal acting for its own institution in the registry.
func (h *Handlers) registrant(ctx context.Context) (auth.Principal, uuid.UUID, error) {
	p, err := h.reader(ctx)
	if err != nil {
		return auth.Principal{}, uuid.Nil, err
	}
	if p.InstitutionID == nil {
		return auth.Principal{}, uuid.Nil, httpapi.Errorf(httpapi.CodeForbidden, "this principal does not act for an institution")
	}
	return p, *p.InstitutionID, nil
}

func signatureField(name, v string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "%s is not base64url", name)
	}
	return b, nil
}

func seqOrNil(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

func strOrNil(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func keyView(k trust.KeyRow) generated.SigningKeyJSONResponse {
	return generated.SigningKeyJSONResponse{
		KeyId: k.KeyID, InstitutionId: k.InstitutionID, Purpose: string(k.Purpose), Alg: "Ed25519",
		PublicKey: b64(k.PublicKey), Environment: k.Environment, State: string(k.State),
		PreviousKeyId: strOrNil(k.PreviousKeyID), SuccessorKeyId: strOrNil(k.SuccessorKeyID), ValidUntil: k.ValidUntil.UTC(),
		RevocationReason: strOrNil(k.RevocationReason), CompromisedSinceLogSeq: seqOrNil(k.CompromisedSinceLogSeq),
		RegisteredLogSeq: k.RegisteredLogSeq, ActivatedLogSeq: seqOrNil(k.ActivatedLogSeq),
		RetiringLogSeq: seqOrNil(k.RetiringLogSeq), RetiredLogSeq: seqOrNil(k.RetiredLogSeq),
		RejectedLogSeq: seqOrNil(k.RejectedLogSeq), RevokedLogSeq: seqOrNil(k.RevokedLogSeq), LastLogSeq: k.LastLogSeq,
		EmergencyPath: k.EmergencyPath, LastEntryHash: b64(k.LastEntryHash),
	}
}

func (h *Handlers) readKey(ctx context.Context, keyID string) (generated.SigningKeyJSONResponse, error) {
	k, err := trust.LoadKey(ctx, h.deps.Registry.DB(), h.deps.Registry.RegistryID(), keyID)
	if err != nil {
		return generated.SigningKeyJSONResponse{}, err
	}
	return keyView(k), nil
}

// IssueRegistryNonce implements the generated interface.
func (h *Handlers) IssueRegistryNonce(ctx context.Context, req generated.IssueRegistryNonceRequestObject) (generated.IssueRegistryNonceResponseObject, error) {
	p, inst, err := h.registrant(ctx)
	if err != nil {
		return nil, err
	}
	nonce, expires, err := h.deps.Governance.IssueKeyNonce(ctx, inst, governanceCommand(p, req.Params.IdempotencyKey, "registry-nonce"))
	if err != nil {
		return nil, trustError(err)
	}
	return generated.IssueRegistryNonce201JSONResponse{Nonce: nonce, ExpiresAt: expires.UTC()}, nil
}

// RegisterSigningKey implements the generated interface.
func (h *Handlers) RegisterSigningKey(ctx context.Context, req generated.RegisterSigningKeyRequestObject) (generated.RegisterSigningKeyResponseObject, error) {
	p, inst, err := h.registrant(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	pop, err := signatureField("pop_signature", b.PopSignature)
	if err != nil {
		return nil, err
	}
	admin, err := signatureField("admin_signature", b.AdminSignature)
	if err != nil {
		return nil, err
	}
	var continuity []byte
	if b.ContinuitySignature != nil {
		if continuity, err = signatureField("continuity_signature", *b.ContinuitySignature); err != nil {
			return nil, err
		}
	}
	r := b.Record
	k, _, err := h.deps.Governance.RegisterKey(ctx, trust.KeyRegistrationRequest{
		Record: trust.KeyRecord{
			RegistryID: r.RegistryId, InstitutionID: r.InstitutionId, KeyID: r.KeyId, Purpose: string(r.Purpose),
			Alg: string(r.Alg), PublicKey: r.PublicKey, Environment: string(r.Environment), PreviousKeyID: r.PreviousKeyId,
			ValidUntil: r.ValidUntil, RegistryNonce: r.RegistryNonce,
		},
		PoPSignature: pop, AdminSignature: admin, ContinuitySignature: continuity,
		InstitutionID: inst, Principal: p.AuditID(), CommandID: governanceCommand(p, req.Params.IdempotencyKey, "register-key"),
	})
	if err != nil {
		return nil, trustError(err)
	}
	return generated.RegisterSigningKey201JSONResponse{SigningKeyJSONResponse: keyView(k)}, nil
}

// GetSigningKey implements the generated interface.
func (h *Handlers) GetSigningKey(ctx context.Context, req generated.GetSigningKeyRequestObject) (generated.GetSigningKeyResponseObject, error) {
	if _, err := h.reader(ctx); err != nil {
		return nil, err
	}
	v, err := h.readKey(ctx, req.KeyId)
	if err != nil {
		return nil, err
	}
	return generated.GetSigningKey200JSONResponse{SigningKeyJSONResponse: v}, nil
}

// RevokeSigningKey implements the generated interface. Another institution's
// key answers exactly as a key that does not exist, and before any signature
// is checked, so the route is no oracle for which keys exist.
func (h *Handlers) RevokeSigningKey(ctx context.Context, req generated.RevokeSigningKeyRequestObject) (generated.RevokeSigningKeyResponseObject, error) {
	p, inst, err := h.registrant(ctx)
	if err != nil {
		return nil, err
	}
	sig, err := signatureField("admin_signature", req.Body.AdminSignature)
	if err != nil {
		return nil, err
	}
	rec := trust.RevocationRecord{
		RegistryID: h.deps.Registry.RegistryID(), InstitutionID: inst.String(), KeyID: req.KeyId,
		RevocationReason: string(req.Body.RevocationReason),
	}
	if req.Body.CompromisedSinceLogSeq != nil {
		rec.CompromisedSinceLogSeq = *req.Body.CompromisedSinceLogSeq
	}
	if err := h.deps.Governance.RevokeKey(ctx, trust.KeyRevocationRequest{Record: rec, AdminSignature: sig, InstitutionID: inst,
		Principal: p.AuditID(), CommandID: governanceCommand(p, req.Params.IdempotencyKey, "revoke-key")}); err != nil {
		return nil, trustError(err)
	}
	v, err := h.readKey(ctx, req.KeyId)
	if err != nil {
		return nil, err
	}
	return generated.RevokeSigningKey200JSONResponse{SigningKeyJSONResponse: v}, nil
}

// decideKey runs one governance decision on a key and reads the result.
func (h *Handlers) decideKey(ctx context.Context, keyID, reason, idempotencyKey, what string,
	act func(context.Context, trust.KeyDecisionRequest) error) (generated.SigningKeyJSONResponse, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return generated.SigningKeyJSONResponse{}, err
	}
	if err := act(ctx, trust.KeyDecisionRequest{KeyID: keyID, ReasonCode: reason, Principal: p.AuditID(),
		CommandID: governanceCommand(p, idempotencyKey, what)}); err != nil {
		return generated.SigningKeyJSONResponse{}, trustError(err)
	}
	return h.readKey(ctx, keyID)
}

// ActivateSigningKey implements the generated interface.
func (h *Handlers) ActivateSigningKey(ctx context.Context, req generated.ActivateSigningKeyRequestObject) (generated.ActivateSigningKeyResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	var reason string
	if req.Body != nil && req.Body.ReasonCode != nil {
		reason = *req.Body.ReasonCode
	}
	v, err := h.decideKey(ctx, req.KeyId, reason, req.Params.IdempotencyKey, "activate-key", h.deps.Governance.ActivateKey)
	if err != nil {
		return nil, err
	}
	return generated.ActivateSigningKey200JSONResponse{SigningKeyJSONResponse: v}, nil
}

// RejectSigningKey implements the generated interface.
func (h *Handlers) RejectSigningKey(ctx context.Context, req generated.RejectSigningKeyRequestObject) (generated.RejectSigningKeyResponseObject, error) {
	if err := h.trustReady(); err != nil {
		return nil, err
	}
	v, err := h.decideKey(ctx, req.KeyId, req.Body.ReasonCode, req.Params.IdempotencyKey, "reject-key", h.deps.Governance.RejectKey)
	if err != nil {
		return nil, err
	}
	return generated.RejectSigningKey200JSONResponse{SigningKeyJSONResponse: v}, nil
}

// DeclareSigningKeyCompromise implements the generated interface.
func (h *Handlers) DeclareSigningKeyCompromise(ctx context.Context, req generated.DeclareSigningKeyCompromiseRequestObject) (generated.DeclareSigningKeyCompromiseResponseObject, error) {
	p, err := h.governor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Governance.DeclareKeyCompromise(ctx, trust.KeyCompromiseRequest{
		KeyID: req.KeyId, CompromisedSinceLogSeq: req.Body.CompromisedSinceLogSeq, Principal: p.AuditID(),
		CommandID: governanceCommand(p, req.Params.IdempotencyKey, "declare-key-compromise"),
	}); err != nil {
		return nil, trustError(err)
	}
	v, err := h.readKey(ctx, req.KeyId)
	if err != nil {
		return nil, err
	}
	return generated.DeclareSigningKeyCompromise200JSONResponse{SigningKeyJSONResponse: v}, nil
}

// SuspendOwnInstitution implements the generated interface: an institution
// suspends itself on its admin key's co-signature (§30.1).
func (h *Handlers) SuspendOwnInstitution(ctx context.Context, req generated.SuspendOwnInstitutionRequestObject) (generated.SuspendOwnInstitutionResponseObject, error) {
	p, inst, err := h.registrant(ctx)
	if err != nil {
		return nil, err
	}
	sig, err := signatureField("admin_signature", req.Body.AdminSignature)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Governance.SuspendSelf(ctx, trust.SelfSuspensionRequest{
		Record: trust.SuspensionRecord{RegistryID: h.deps.Registry.RegistryID(), InstitutionID: inst.String(),
			ReasonCode: req.Body.ReasonCode, AfterLogSeq: req.Body.AfterLogSeq},
		AdminSignature: sig, InstitutionID: inst, Principal: p.AuditID(),
		CommandID: governanceCommand(p, req.Params.IdempotencyKey, "suspend-own-institution"),
	}); err != nil {
		return nil, trustError(err)
	}
	v, err := h.institutionView(ctx, inst)
	if err != nil {
		return nil, err
	}
	return generated.SuspendOwnInstitution200JSONResponse{InstitutionJSONResponse: generated.InstitutionJSONResponse(v)}, nil
}
