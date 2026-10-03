package api

import (
	"context"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/webhook"
)

// An institution's own webhook endpoints (P2.3).
//
// A webhook says there is something of a kind to collect and nothing about
// what it is; these routes are how an institution says where to send that.

func (h *Handlers) webhooks() error {
	if h.deps.Webhooks == nil {
		return httpapi.Errorf(httpapi.CodeDependencyUnavailable, "webhooks are not configured")
	}
	return nil
}

// RegisterWebhookEndpoint implements the generated interface.
func (h *Handlers) RegisterWebhookEndpoint(ctx context.Context, req generated.RegisterWebhookEndpointRequestObject) (generated.RegisterWebhookEndpointResponseObject, error) {
	if err := h.webhooks(); err != nil {
		return nil, err
	}
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "a registration has a body")
	}
	events := make([]string, 0, len(req.Body.EventTypes))
	for _, e := range req.Body.EventTypes {
		name, ok := e.(string)
		if !ok {
			return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "an event type is a string")
		}
		events = append(events, name)
	}
	id, err := h.deps.Webhooks.Register(ctx, c.TenantID, c.institutionID, req.Body.Url, events,
		applier.Actor{Kind: fsm.ActorInstitution, ID: c.AuditID()},
		c.command(req.Params.IdempotencyKey, "webhook:register"))
	if err != nil {
		return nil, err
	}
	view, err := h.webhookView(ctx, c.TenantID, id)
	if err != nil {
		return nil, err
	}
	return generated.RegisterWebhookEndpoint201JSONResponse(view), nil
}

// ListWebhookEndpoints implements the generated interface.
func (h *Handlers) ListWebhookEndpoints(ctx context.Context, _ generated.ListWebhookEndpointsRequestObject) (generated.ListWebhookEndpointsResponseObject, error) {
	if err := h.webhooks(); err != nil {
		return nil, err
	}
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	all, err := h.deps.Webhooks.All(ctx, c.TenantID)
	if err != nil {
		return nil, err
	}
	out := generated.ListWebhookEndpoints200JSONResponse{
		Endpoints: make([]generated.WebhookEndpointView, 0, len(all)),
	}
	for _, e := range all {
		out.Endpoints = append(out.Endpoints, endpointView(e))
	}
	return out, nil
}

// DisableWebhookEndpoint implements the generated interface.
func (h *Handlers) DisableWebhookEndpoint(ctx context.Context, req generated.DisableWebhookEndpointRequestObject) (generated.DisableWebhookEndpointResponseObject, error) {
	if err := h.webhooks(); err != nil {
		return nil, err
	}
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "disabling an endpoint records why")
	}
	err = h.deps.Webhooks.Disable(ctx, c.TenantID, req.EndpointId, req.Body.ReasonCode,
		applier.Actor{Kind: fsm.ActorInstitution, ID: c.AuditID()},
		c.command(req.Params.IdempotencyKey, "webhook:disable"))
	if err != nil {
		return nil, err
	}
	view, err := h.webhookView(ctx, c.TenantID, req.EndpointId)
	if err != nil {
		return nil, err
	}
	return generated.DisableWebhookEndpoint200JSONResponse(view), nil
}

func (h *Handlers) webhookView(ctx context.Context, tenantID, endpointID uuid.UUID) (generated.WebhookEndpointView, error) {
	e, err := h.deps.Webhooks.Get(ctx, tenantID, endpointID)
	if err != nil {
		return generated.WebhookEndpointView{}, err
	}
	return endpointView(e), nil
}

func endpointView(e webhook.Endpoint) generated.WebhookEndpointView {
	v := generated.WebhookEndpointView{
		EndpointId: e.EndpointID, Url: e.URL, EventTypes: e.EventTypes,
		State: e.State,
	}
	if e.DisabledReason != "" {
		v.DisabledReason = &e.DisabledReason
	}
	return v
}
