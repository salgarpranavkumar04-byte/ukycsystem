package api

import (
	"context"
	"encoding/base64"
	"encoding/json"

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
	signed, err1 := dec(b.SourceDocument.SignedBytes)
	sig, err2 := dec(b.SourceDocument.Signature)
	consent, err3 := dec(b.ConsentArtefact)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "source_document and consent_artefact are base64url")
	}
	res, err := h.deps.Reuse.Reuse(ctx, institutionreuse.Request{
		TenantID: c.TenantID, InstitutionID: c.institutionID, Purpose: b.PurposeCode, Claims: b.RequestedClaims,
		Document:     ovd.SourceDocument{SignedBytes: signed, Signature: sig, KeyID: b.SourceDocument.KeyId},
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
