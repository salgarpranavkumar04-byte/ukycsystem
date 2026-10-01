package api

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/httpapi"
)

// What the holder can see and do about their own reliance (§8.3, query G5).
//
// The holder is the one party who may see every institution that received this
// credential: they are the person it is about, and they consented to each one.
// So this list is theirs, for the credential they are verified for, and it is
// the only place in the system where that question is answered at all.

// lineageOf is the credential lineage the holder's session is verified for.
func (h *Handlers) lineageOf(ctx context.Context, transferID uuid.UUID) (uuid.UUID, error) {
	var lineage *uuid.UUID
	if err := h.deps.DB.QueryRow(ctx, `
		SELECT credential_lineage_id FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
		transferID).Scan(&lineage); err != nil {
		return uuid.Nil, fmt.Errorf("api: read the holder's credential: %w", err)
	}
	if lineage == nil {
		return uuid.Nil, httpapi.Errorf(httpapi.CodePreconditionFailed, "this session has chosen no credential")
	}
	return *lineage, nil
}

// ListHolderConsents implements the generated interface.
func (h *Handlers) ListHolderConsents(ctx context.Context, _ generated.ListHolderConsentsRequestObject) (generated.ListHolderConsentsResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Links == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the reliance graph is not configured")
	}
	lineage, err := h.lineageOf(ctx, holder.TransferID)
	if err != nil {
		return nil, err
	}
	given, err := h.deps.Links.Consents(ctx, lineage)
	if err != nil {
		return nil, err
	}
	out := generated.ListHolderConsents200JSONResponse{
		Consents: make([]generated.HolderConsentHistoryView, 0, len(given)),
	}
	for _, g := range given {
		v := generated.HolderConsentHistoryView{
			ConsentId: g.ConsentID, Type: generated.HolderConsentHistoryViewType(g.Type),
			PurposeCode: g.PurposeCode, State: g.State, Recipient: g.Recipient,
			GrantedAt: optTime(g.GrantedAt), WithdrawnAt: optTime(g.WithdrawnAt), LinkId: g.LinkID,
		}
		if g.LinkState != nil {
			state := string(*g.LinkState)
			v.LinkState = &state
		}
		out.Consents = append(out.Consents, v)
	}
	return out, nil
}

// ChallengeRelianceLink implements the generated interface.
func (h *Handlers) ChallengeRelianceLink(ctx context.Context, req generated.ChallengeRelianceLinkRequestObject) (generated.ChallengeRelianceLinkResponseObject, error) {
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Links == nil || h.deps.App == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "the reliance graph is not configured")
	}
	lineage, err := h.lineageOf(ctx, holder.TransferID)
	if err != nil {
		return nil, err
	}
	if err := h.deps.Links.Challenge(ctx, h.deps.App, lineage, req.Body.LinkId,
		holderActor(holder).ID, holderCommand(holder, req.Params.IdempotencyKey, "challenge-link")); err != nil {
		return nil, err
	}
	return generated.ChallengeRelianceLink202Response{}, nil
}
