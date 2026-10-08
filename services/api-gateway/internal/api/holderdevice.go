package api

import (
	"context"
	"encoding/json"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/httpapi"
)

// The holder's device keys (P2.4, docs/phase-1/12-api-contract.md §34.2 E).
//
// Four routes: offer an enrolment, finish it, ask what to sign, and answer.
// The platform keeps the server-side half of every challenge and never sends
// it, because a challenge the browser could choose is no challenge.

// configured refuses the four device routes on a deployment that offers no
// device keys, rather than pretending they are available.
func (h *Handlers) devicesConfigured() error {
	if h.deps.Devices == nil || h.deps.Transfers == nil {
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "device keys are not configured")
	}
	return nil
}

// BeginDeviceRegistration implements the generated interface.
func (h *Handlers) BeginDeviceRegistration(ctx context.Context, req generated.BeginDeviceRegistrationRequestObject) (generated.BeginDeviceRegistrationResponseObject, error) {
	if err := h.devicesConfigured(); err != nil {
		return nil, err
	}
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	lineage, err := h.deps.Transfers.LineageOf(ctx, holder)
	if err != nil {
		return nil, holderError(err)
	}
	options, err := h.deps.Devices.Offer(ctx, holder.TransferID, lineage, "uKYC credential holder")
	if err != nil {
		return nil, holderError(err)
	}
	return generated.BeginDeviceRegistration201JSONResponse{Options: rawOptions(options)}, nil
}

// FinishDeviceRegistration implements the generated interface.
func (h *Handlers) FinishDeviceRegistration(ctx context.Context, req generated.FinishDeviceRegistrationRequestObject) (generated.FinishDeviceRegistrationResponseObject, error) {
	if err := h.devicesConfigured(); err != nil {
		return nil, err
	}
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "an enrolment has a body")
	}
	lineage, err := h.deps.Transfers.LineageOf(ctx, holder)
	if err != nil {
		return nil, holderError(err)
	}
	response, err := json.Marshal(req.Body.Response)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "the authenticator's response is not readable")
	}
	id, err := h.deps.Devices.Enrol(ctx, holder.TransferID, lineage, response)
	if err != nil {
		return nil, holderError(err)
	}
	view, err := h.deps.Devices.View(ctx, id)
	if err != nil {
		return nil, holderError(err)
	}
	return generated.FinishDeviceRegistration201JSONResponse{
		DeviceKeyId: id, UserVerified: view.UserVerified, RegisteredAt: view.RegisteredAt,
	}, nil
}

// BeginDeviceAssertion implements the generated interface.
func (h *Handlers) BeginDeviceAssertion(ctx context.Context, req generated.BeginDeviceAssertionRequestObject) (generated.BeginDeviceAssertionResponseObject, error) {
	if err := h.devicesConfigured(); err != nil {
		return nil, err
	}
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	lineage, err := h.deps.Transfers.LineageOf(ctx, holder)
	if err != nil {
		return nil, holderError(err)
	}
	// The binding is what the holder is approving: the digest of the receipt
	// this presentation would produce. Signing it is approving *this*
	// presentation and no other.
	binding, err := h.deps.Transfers.PresentationBinding(ctx, holder)
	if err != nil {
		return nil, holderError(err)
	}
	options, err := h.deps.Devices.ChallengeFor(ctx, holder.TransferID, lineage, binding)
	if err != nil {
		return nil, holderError(err)
	}
	return generated.BeginDeviceAssertion201JSONResponse{Options: rawOptions(options)}, nil
}

// FinishDeviceAssertion implements the generated interface.
func (h *Handlers) FinishDeviceAssertion(ctx context.Context, req generated.FinishDeviceAssertionRequestObject) (generated.FinishDeviceAssertionResponseObject, error) {
	if err := h.devicesConfigured(); err != nil {
		return nil, err
	}
	holder, err := h.holder(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "an assertion has a body")
	}
	lineage, err := h.deps.Transfers.LineageOf(ctx, holder)
	if err != nil {
		return nil, holderError(err)
	}
	response, err := json.Marshal(req.Body.Response)
	if err != nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "the authenticator's response is not readable")
	}
	proof, err := h.deps.Devices.Prove(ctx, holder.TransferID, lineage, response)
	if err != nil {
		return nil, holderError(err)
	}
	// The platform records what the holder approved against the transfer, so
	// the authorization can put it in the receipt — and can check that what it
	// is about to sign is what was approved.
	if err := h.deps.Transfers.RecordDeviceProof(ctx, holder, proof.DeviceKeyID, proof.UserVerified,
		proof.Binding, proof.At); err != nil {
		return nil, holderError(err)
	}
	view, err := h.holderView(ctx, holder)
	if err != nil {
		return nil, err
	}
	return generated.FinishDeviceAssertion200JSONResponse{
		HolderTransferJSONResponse: generated.HolderTransferJSONResponse(view)}, nil
}

// rawOptions carries the WebAuthn options through unchanged: they are the
// browser's structure, not ours to reshape.
func rawOptions(encoded []byte) map[string]any {
	var out map[string]any
	if err := json.Unmarshal(encoded, &out); err != nil {
		return map[string]any{}
	}
	return out
}
