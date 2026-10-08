package api

import (
	"context"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// A relier's own reliance graph (§34.2 G, queries G1 and G2), and what it may
// do to it.
//
// Every read is by this institution's own block or its own link. There is no
// listing of links by issuer, by lineage or by anything else, because each of
// those would answer a question about another institution's customers.

func linkView(l reliance.Link) generated.RelianceLinkView {
	v := generated.RelianceLinkView{
		LinkId: l.ID, BlockId: l.BlockID, IssuerInstitutionId: l.IssuerInstitutionID,
		LinkType: generated.RelianceLinkViewLinkType(l.Type), PurposeCode: l.PurposeCode, State: string(l.State),
		ValidFrom: l.ValidFrom.UTC(), RelianceValidUntil: l.RelianceValidUntil.UTC(),
	}
	if l.UpstreamAssurance != "" {
		up := l.UpstreamAssurance
		v.UpstreamAssurance = &up
	}
	if l.HolderAssurance != "" {
		holder := l.HolderAssurance
		v.HolderVerificationAssurance = &holder
	}
	v.RetentionUntil = optTime(l.RetentionUntil)
	return v
}

// ListRelianceLinks implements the generated interface.
func (h *Handlers) ListRelianceLinks(ctx context.Context, req generated.ListRelianceLinksRequestObject) (generated.ListRelianceLinksResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Links == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the reliance graph is not configured")
	}
	links, err := h.deps.Links.ForBlock(ctx, c.TenantID, req.Params.BlockId)
	if err != nil {
		return nil, err
	}
	out := generated.ListRelianceLinks200JSONResponse{Links: make([]generated.RelianceLinkView, 0, len(links))}
	for _, l := range links {
		out.Links = append(out.Links, linkView(l))
	}
	return out, nil
}

// GetRelianceLink implements the generated interface.
func (h *Handlers) GetRelianceLink(ctx context.Context, req generated.GetRelianceLinkRequestObject) (generated.GetRelianceLinkResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Links == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the reliance graph is not configured")
	}
	detail, err := h.deps.Links.Detail(ctx, c.TenantID, req.LinkId)
	if err != nil {
		return nil, err
	}
	out := generated.RelianceLinkDetailView{
		Link:   linkView(detail.Link),
		Basis:  make([]generated.RelianceBasisView, 0, len(detail.Basis)),
		Events: make([]generated.RelianceLinkEventView, 0, len(detail.Events)),
	}
	for _, b := range detail.Basis {
		row := generated.RelianceBasisView{
			TransferSessionId: b.TransferSessionID, ReuseSessionId: b.ReuseSessionID, DecisionId: b.DecisionID,
			ConsentId: b.ConsentID, AuthorizationId: b.AuthorizationID, CreatedAt: b.CreatedAt.UTC(),
		}
		claims, version := b.DisclosedClaims, b.RelierPolicyVersion
		row.DisclosedClaims, row.RelierPolicyVersion = &claims, &version
		out.Basis = append(out.Basis, row)
	}
	for _, e := range detail.Events {
		out.Events = append(out.Events, generated.RelianceLinkEventView{
			Seq: e.Seq, FromState: string(e.FromState), ToState: string(e.ToState), ReasonCode: e.Reason,
			ActorKind: e.ActorKind, At: e.At.UTC(),
		})
	}
	return generated.GetRelianceLink200JSONResponse(out), nil
}

// linkChange is one of the three lifecycle routes: they differ only in the
// trigger, and in nothing a caller can see.
func (h *Handlers) linkChange(ctx context.Context, linkID uuid.UUID, trigger fsm.Trigger, reason, key string) (generated.RelianceLinkView, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return generated.RelianceLinkView{}, err
	}
	if h.deps.Links == nil || h.deps.App == nil {
		return generated.RelianceLinkView{}, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the reliance graph is not configured")
	}
	if !reliance.ReasonCode.MatchString(reason) {
		return generated.RelianceLinkView{}, httpapi.Errorf(httpapi.CodeValidationFailed,
			"reason_code is required, as an upper-case reason code")
	}
	// A link of another institution's is not found rather than refused: the
	// unit's own lock is taken by tenant and link together, so it never sees
	// one that is not this institution's.
	err = h.deps.Links.Apply(ctx, h.deps.App, reliance.Move{
		TenantID: c.TenantID, InstitutionID: c.institutionID, LinkID: linkID, Trigger: trigger,
		Actor: applier.Actor{Kind: fsm.ActorRelier, ID: c.AuditID()}, Reason: reason,
		CommandID: c.command(key, "link:"+string(trigger)),
	})
	if err != nil {
		return generated.RelianceLinkView{}, err
	}
	link, err := h.deps.Links.Get(ctx, c.TenantID, linkID)
	if err != nil {
		return generated.RelianceLinkView{}, err
	}
	return linkView(link), nil
}

// SuspendRelianceLink implements the generated interface.
func (h *Handlers) SuspendRelianceLink(ctx context.Context, req generated.SuspendRelianceLinkRequestObject) (generated.SuspendRelianceLinkResponseObject, error) {
	v, err := h.linkChange(ctx, req.LinkId, reliance.TriggerSuspend, req.Body.ReasonCode, req.Params.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return generated.SuspendRelianceLink200JSONResponse(v), nil
}

// ReinstateRelianceLink implements the generated interface.
func (h *Handlers) ReinstateRelianceLink(ctx context.Context, req generated.ReinstateRelianceLinkRequestObject) (generated.ReinstateRelianceLinkResponseObject, error) {
	v, err := h.linkChange(ctx, req.LinkId, reliance.TriggerReinstate, req.Body.ReasonCode, req.Params.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return generated.ReinstateRelianceLink200JSONResponse(v), nil
}

// RevokeRelianceLink implements the generated interface.
func (h *Handlers) RevokeRelianceLink(ctx context.Context, req generated.RevokeRelianceLinkRequestObject) (generated.RevokeRelianceLinkResponseObject, error) {
	v, err := h.linkChange(ctx, req.LinkId, reliance.TriggerRevoke, req.Body.ReasonCode, req.Params.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return generated.RevokeRelianceLink200JSONResponse(v), nil
}
