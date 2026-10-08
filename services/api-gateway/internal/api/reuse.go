package api

import (
	"errors"

	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/httpapi"
)

// Institution-driven reuse (Phase 2B, ADR-030): a relier, with its customer in
// its own app, reuses another institution's verification. uKYC hands back a
// package it cannot open and a receipt the relier checks for itself.

// CreateReuseRequest implements the generated interface.
func (h *Handlers) CreateReuseRequest(ctx context.Context, req generated.CreateReuseRequestRequestObject) (generated.CreateReuseRequestResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Reuse == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "institution-driven reuse is not configured")
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "a reuse request needs a body")
	}
	b := req.Body
	dec := base64.RawURLEncoding.DecodeString
	signed, err1 := dec(b.ControlDocument.SignedBytes)
	sig, err2 := dec(b.ControlDocument.Signature)
	consent, err3 := dec(b.ConsentArtefact)
	capture, err4 := dec(b.CaptureDigest)
	nonce, err5 := dec(b.Nonce)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed,
			"control_document, consent_artefact, capture_digest and nonce are base64url")
	}
	res, err := h.deps.Reuse.Reuse(ctx, institutionreuse.Request{
		TenantID: c.TenantID, InstitutionID: c.institutionID, Purpose: b.PurposeCode, Claims: b.RequestedClaims,
		ControlDocument: ovd.SourceDocument{SignedBytes: signed, Signature: sig, KeyID: b.ControlDocument.KeyId},
		CaptureRef:      b.CaptureRef, CaptureDigest: capture, Nonce: nonce,
		RecipientKey: b.RecipientKey, ConsentArtefact: consent,
	})
	if err != nil {
		return nil, err
	}
	out := generated.CreateReuseRequest201JSONResponse{RequestId: res.RequestID,
		Outcome: generated.ReuseResultViewOutcome(res.Outcome)}
	if res.Reason != "" {
		r := res.Reason
		out.ReasonCode = &r
	}
	if res.Outcome == institutionreuse.OutcomeReleased {
		pkg, binding, signedObj := map[string]any{}, map[string]any{}, map[string]any{}
		if err := roundTrip(res.Package, &pkg); err != nil {
			return nil, err
		}
		if err := roundTrip(res.Binding, &binding); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(res.Receipt.SignedBytes, &signedObj); err != nil {
			return nil, err
		}
		out.Package, out.Binding = &pkg, &binding
		out.ReuseReceipt = &generated.SignedObject{Signed: signedObj, Sig: base64.RawURLEncoding.EncodeToString(res.Receipt.Bytes)}
	}
	return out, nil
}

func roundTrip(v any, into *map[string]any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// AcceptReuseRequest implements the generated interface.
func (h *Handlers) AcceptReuseRequest(ctx context.Context, req generated.AcceptReuseRequestRequestObject) (generated.AcceptReuseRequestResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Reuse == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "institution-driven reuse is not configured")
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "accepted is required")
	}
	var reasons []string
	if req.Body.ReasonCodes != nil {
		reasons = *req.Body.ReasonCodes
	}
	ref, err := h.deps.Reuse.Accept(ctx, c.TenantID, req.RequestId,
		institutionreuse.Verdict{Accepted: req.Body.Accepted, Reasons: reasons})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpapi.Errorf(httpapi.CodeNotFound, "reuse request %s does not exist", req.RequestId)
	}
	if err != nil {
		return nil, err
	}
	out := generated.AcceptReuseRequest200JSONResponse{RequestId: req.RequestId,
		Outcome: generated.AcceptReuseRequest200JSONResponseBodyOutcome(institutionreuse.OutcomeRejected)}
	if req.Body.Accepted {
		out.Outcome = generated.AcceptReuseRequest200JSONResponseBodyOutcome(institutionreuse.OutcomeAccepted)
		out.RelationshipRef = &ref
	}
	return out, nil
}

// Changes to what a relier relied on (Phase 2B step 10).

// ListReuseNotices implements the generated interface.
func (h *Handlers) ListReuseNotices(ctx context.Context, req generated.ListReuseNoticesRequestObject) (generated.ListReuseNoticesResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Reuse == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "institution-driven reuse is not configured")
	}
	limit := 50
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	notices, err := h.deps.Reuse.Notices(ctx, c.TenantID, req.Params.Pending != nil && *req.Params.Pending, limit)
	if err != nil {
		return nil, err
	}
	out := generated.ListReuseNotices200JSONResponse{Notices: make([]generated.ReuseNoticeView, 0, len(notices))}
	for _, n := range notices {
		out.Notices = append(out.Notices, generated.ReuseNoticeView{ChangeNoticeId: n.NoticeID,
			ChangeKind: generated.ReuseNoticeViewChangeKind(n.Kind), State: generated.ReuseNoticeViewState(n.State),
			RelationshipRef: n.RelationshipRef, IssuerInstitutionId: n.IssuerInstitutionID, PurposeCode: n.PurposeCode,
			CreatedAt: n.CreatedAt})
	}
	return out, nil
}

// ReleaseReuseNotice implements the generated interface.
func (h *Handlers) ReleaseReuseNotice(ctx context.Context, req generated.ReleaseReuseNoticeRequestObject) (generated.ReleaseReuseNoticeResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Reuse == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "institution-driven reuse is not configured")
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "nonce and recipient_key are required")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(req.Body.Nonce)
	if err != nil || len(nonce) < 16 || req.Body.RecipientKey == "" {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "nonce is base64url of at least 16 bytes, and recipient_key is required")
	}
	res, err := h.deps.Reuse.ReleaseChange(ctx, institutionreuse.ChangeRequest{TenantID: c.TenantID,
		NoticeID: req.ChangeNoticeId, Nonce: nonce, RecipientKey: req.Body.RecipientKey})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpapi.Errorf(httpapi.CodeNotFound, "reuse notice %s does not exist", req.ChangeNoticeId)
	}
	if err != nil {
		return nil, err
	}
	out := generated.ReleaseReuseNotice201JSONResponse{ChangeNoticeId: req.ChangeNoticeId,
		Outcome: generated.ChangeReleaseViewOutcome(res.Outcome)}
	if res.Reason != "" {
		r := res.Reason
		out.ReasonCode = &r
	}
	if res.Outcome == institutionreuse.OutcomeReleased {
		pkg, binding, signedObj := map[string]any{}, map[string]any{}, map[string]any{}
		if err := roundTrip(res.Package, &pkg); err != nil {
			return nil, err
		}
		if err := roundTrip(res.Binding, &binding); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(res.Receipt.SignedBytes, &signedObj); err != nil {
			return nil, err
		}
		out.Package, out.Binding = &pkg, &binding
		out.ChangeReceipt = &generated.SignedObject{Signed: signedObj, Sig: base64.RawURLEncoding.EncodeToString(res.Receipt.Bytes)}
	}
	return out, nil
}

// AcknowledgeReuseNotice implements the generated interface.
func (h *Handlers) AcknowledgeReuseNotice(ctx context.Context, req generated.AcknowledgeReuseNoticeRequestObject) (generated.AcknowledgeReuseNoticeResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Reuse == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "institution-driven reuse is not configured")
	}
	err = h.deps.Reuse.Acknowledge(ctx, c.TenantID, req.ChangeNoticeId)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpapi.Errorf(httpapi.CodeNotFound, "reuse notice %s does not exist", req.ChangeNoticeId)
	}
	if err != nil {
		return nil, err
	}
	return generated.AcknowledgeReuseNotice204Response{}, nil
}
