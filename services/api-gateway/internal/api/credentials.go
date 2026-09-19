package api

import (
	"context"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Credentials and issuance (docs/phase-1/12-api-contract.md §34.2 C), for the
// issuer's own credentials, and the status lists every tenant reads (§34.2 H).

// issuing is the caller, when this gateway issues credentials.
func (h *Handlers) issuing(ctx context.Context) (caller, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return caller{}, err
	}
	if h.deps.Statuses == nil {
		return caller{}, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "credentials are not configured")
	}
	return c, nil
}

func (c caller) issuer() applier.Actor { return applier.Actor{Kind: fsm.ActorIssuer, ID: c.AuditID()} }

func jobView(j credential.JobView) generated.IssuanceJobView {
	return generated.IssuanceJobView{
		IssuanceJobId: j.ID, SessionId: j.SessionID, BlockId: j.BlockID, BlockVersion: j.BlockVersion,
		PolicyVersion: j.PolicyVersion, State: generated.IssuanceJobViewState(j.State), CredentialId: j.CredentialID,
		FailureReason: j.FailureReason, Attempts: j.Attempts, CreatedAt: j.CreatedAt.UTC(), UpdatedAt: j.UpdatedAt.UTC(),
	}
}

// RequestIssuance implements the generated interface.
func (h *Handlers) RequestIssuance(ctx context.Context, req generated.RequestIssuanceRequestObject) (generated.RequestIssuanceResponseObject, error) {
	c, err := h.issuing(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Issuer == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "this gateway does not issue credentials")
	}
	id, err := h.deps.Issuer.Request(ctx, credential.IssueRequest{TenantID: c.TenantID, SessionID: req.SessionId,
		CommandID: c.command(req.Params.IdempotencyKey, "issue"), Actor: c.issuer()})
	if err != nil {
		return nil, err
	}
	j, err := credential.LoadJob(ctx, h.deps.DB, c.TenantID, id)
	if err != nil {
		return nil, err
	}
	return generated.RequestIssuance201JSONResponse{IssuanceJobJSONResponse: generated.IssuanceJobJSONResponse(jobView(j))}, nil
}

// GetIssuanceJob implements the generated interface.
func (h *Handlers) GetIssuanceJob(ctx context.Context, req generated.GetIssuanceJobRequestObject) (generated.GetIssuanceJobResponseObject, error) {
	c, err := h.issuing(ctx)
	if err != nil {
		return nil, err
	}
	j, err := credential.LoadJob(ctx, h.deps.DB, c.TenantID, req.JobId)
	if err != nil {
		return nil, err
	}
	return generated.GetIssuanceJob200JSONResponse{IssuanceJobJSONResponse: generated.IssuanceJobJSONResponse(jobView(j))}, nil
}

func (h *Handlers) credentialView(ctx context.Context, c caller, id uuid.UUID) (generated.CredentialJSONResponse, error) {
	v, err := credential.Load(ctx, h.deps.DB, c.TenantID, id)
	if err != nil {
		return generated.CredentialJSONResponse{}, err
	}
	return generated.CredentialJSONResponse{
		CredentialId: v.ID, LineageId: v.LineageID, Supersedes: v.Supersedes, State: generated.CredentialViewState(v.State),
		Envelope: generated.SignedBytes{SignedBytes: b64(v.SignedBytes), Sig: b64(v.Signature)},
		Receipt: generated.CredentialReceipt{SignedBytes: v.Receipt.SignedBytes, Sig: v.Receipt.Sig, KeyId: v.Receipt.KeyID,
			LogSeq: v.Receipt.LogSeq},
		CredentialDigest: b64(v.Digest), KeyId: v.KeyID, StatusListId: v.StatusListID, StatusIndex: v.StatusIndex,
		ValidUntil: v.ValidUntil.UTC(), IssuedAt: v.IssuedAt.UTC(), IssuanceJobId: v.IssuanceJobID, BlockId: v.BlockID,
		BlockVersion: v.BlockVersion, SessionId: v.SessionID, DecisionId: v.DecisionID, PolicyVersion: v.PolicyVersion,
	}, nil
}

// GetCredential implements the generated interface.
func (h *Handlers) GetCredential(ctx context.Context, req generated.GetCredentialRequestObject) (generated.GetCredentialResponseObject, error) {
	c, err := h.issuing(ctx)
	if err != nil {
		return nil, err
	}
	v, err := h.credentialView(ctx, c, req.CredentialId)
	if err != nil {
		return nil, err
	}
	return generated.GetCredential200JSONResponse{CredentialJSONResponse: v}, nil
}

func (h *Handlers) changeStatus(ctx context.Context, id uuid.UUID, idempotencyKey, reason, what string,
	apply func(*credential.Statuses, context.Context, credential.StatusRequest) error) (generated.CredentialJSONResponse, error) {
	c, err := h.issuing(ctx)
	if err != nil {
		return generated.CredentialJSONResponse{}, err
	}
	if err := apply(h.deps.Statuses, ctx, credential.StatusRequest{TenantID: c.TenantID, CredentialID: id, ReasonCode: reason,
		Actor: c.issuer(), CommandID: c.command(idempotencyKey, what)}); err != nil {
		return generated.CredentialJSONResponse{}, err
	}
	return h.credentialView(ctx, c, id)
}

// SuspendCredential implements the generated interface.
func (h *Handlers) SuspendCredential(ctx context.Context, req generated.SuspendCredentialRequestObject) (generated.SuspendCredentialResponseObject, error) {
	v, err := h.changeStatus(ctx, req.CredentialId, req.Params.IdempotencyKey, req.Body.ReasonCode, "suspend", (*credential.Statuses).Suspend)
	if err != nil {
		return nil, err
	}
	return generated.SuspendCredential200JSONResponse{CredentialJSONResponse: v}, nil
}

// ReinstateCredential implements the generated interface.
func (h *Handlers) ReinstateCredential(ctx context.Context, req generated.ReinstateCredentialRequestObject) (generated.ReinstateCredentialResponseObject, error) {
	reinstate := func(st *credential.Statuses, ctx context.Context, r credential.StatusRequest) error {
		_, err := st.Reinstate(ctx, r)
		return err
	}
	v, err := h.changeStatus(ctx, req.CredentialId, req.Params.IdempotencyKey, req.Body.ReasonCode, "reinstate", reinstate)
	if err != nil {
		return nil, err
	}
	return generated.ReinstateCredential200JSONResponse{CredentialJSONResponse: v}, nil
}

// RevokeCredential implements the generated interface.
func (h *Handlers) RevokeCredential(ctx context.Context, req generated.RevokeCredentialRequestObject) (generated.RevokeCredentialResponseObject, error) {
	v, err := h.changeStatus(ctx, req.CredentialId, req.Params.IdempotencyKey, req.Body.ReasonCode, "revoke", (*credential.Statuses).Revoke)
	if err != nil {
		return nil, err
	}
	return generated.RevokeCredential200JSONResponse{CredentialJSONResponse: v}, nil
}

// GetStatusList implements the generated interface: the whole list, as its
// issuer signed it and the registry anchored it. There is no per-index read
// (§34.3): which credential a relier checks is never revealed.
func (h *Handlers) GetStatusList(ctx context.Context, req generated.GetStatusListRequestObject) (generated.GetStatusListResponseObject, error) {
	if _, err := h.reader(ctx); err != nil {
		return nil, err
	}
	l, err := credential.LatestList(ctx, h.deps.DB, req.IssuerInstitutionId, req.ListId)
	if err != nil {
		return nil, err
	}
	return generated.GetStatusList200JSONResponse{
		IssuerInstitutionId: l.InstitutionID, ListId: l.ListID, ListVersion: l.ListVersion,
		SignedBytes: b64(l.SignedBytes), Sig: b64(l.Signature), KeyId: l.KeyID, RegistryLogSeq: l.RegistryLogSeq,
	}, nil
}
