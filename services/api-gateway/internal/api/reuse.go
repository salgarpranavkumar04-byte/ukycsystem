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
