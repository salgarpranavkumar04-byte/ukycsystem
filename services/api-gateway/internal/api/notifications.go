package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/portable"
)

// A relier's inbox of upstream changes (18 §J).
//
// Every read is of this institution's own notices, by its own links. There is
// no listing by issuer, by lineage or by customer, and the lineage a notice is
// about is named by the relier-scoped handle the link already holds — so two
// reliers reading their own inboxes cannot discover that they are reading about
// the same person.

func changeNoticeView(n kycchange.Notice) generated.ChangeNotificationView {
	v := generated.ChangeNotificationView{
		NotificationId: n.NotificationID, LinkId: n.LinkID,
		Class:          generated.ChangeNotificationViewClass(n.Class),
		PropagationSeq: n.PropagationSeq,
		// The handle is bytes; a relier reads it as an opaque string and
		// compares it with its own link's, never with another relier's.
		LineageRef:           base64.RawURLEncoding.EncodeToString(n.LineageRef),
		PredecessorStatus:    n.PredecessorStatus,
		ChangedClaimsInScope: nonNil(n.ChangedClaimsInScope),
		SuccessorRetrievable: n.SuccessorRetrievable,
		State:                string(n.State),
		CreatedAt:            n.CreatedAt.UTC(),
	}
	v.FromLineageSeq, v.ToLineageSeq = n.FromLineageSeq, n.ToLineageSeq
	if n.Outcome != "" {
		outcome := n.Outcome
		v.Outcome = &outcome
	}
	v.AckDueAt, v.AcknowledgedAt = optTime(n.AckDueAt), optTime(n.AcknowledgedAt)
	return v
}

// ListChangeNotifications implements the generated interface.
func (h *Handlers) ListChangeNotifications(ctx context.Context, req generated.ListChangeNotificationsRequestObject) (generated.ListChangeNotificationsResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Propagations == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "change propagation is not configured")
	}
	unanswered := req.Params.Unanswered != nil && *req.Params.Unanswered
	notices, err := h.deps.Propagations.List(ctx, c.TenantID, unanswered)
	if err != nil {
		return nil, err
	}
	out := generated.ListChangeNotifications200JSONResponse{
		Notifications: make([]generated.ChangeNotificationView, 0, len(notices)),
	}
	for _, n := range notices {
		out.Notifications = append(out.Notifications, changeNoticeView(n))
	}
	return out, nil
}

// GetChangeNotification implements the generated interface.
func (h *Handlers) GetChangeNotification(ctx context.Context, req generated.GetChangeNotificationRequestObject) (generated.GetChangeNotificationResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Propagations == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "change propagation is not configured")
	}
	// Reading it is what makes it delivered, so the read carries a command of
	// its own: two reads record one delivery.
	n, err := h.deps.Propagations.Fetch(ctx, c.TenantID, req.NotificationId, c.AuditID(),
		"fetch:"+req.NotificationId.String())
	if err != nil {
		return nil, err
	}
	return generated.GetChangeNotification200JSONResponse(changeNoticeView(n)), nil
}

// AcknowledgeChangeNotification implements the generated interface.
func (h *Handlers) AcknowledgeChangeNotification(ctx context.Context, req generated.AcknowledgeChangeNotificationRequestObject) (generated.AcknowledgeChangeNotificationResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Propagations == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "change propagation is not configured")
	}
	n, err := h.deps.Propagations.Acknowledge(ctx, kycchange.AckRequest{
		TenantID: c.TenantID, NotificationID: req.NotificationId, Outcome: string(req.Body.Outcome),
		LineageSeq: req.Body.LineageSeq, Principal: c.AuditID(),
		CommandID: c.command(req.Params.IdempotencyKey, "acknowledge-change"),
	})
	if err != nil {
		return nil, err
	}
	return generated.AcknowledgeChangeNotification200JSONResponse(changeNoticeView(n)), nil
}

// RetrieveChangeNotification implements the generated interface.
func (h *Handlers) RetrieveChangeNotification(ctx context.Context, req generated.RetrieveChangeNotificationRequestObject) (generated.RetrieveChangeNotificationResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Propagations == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "change propagation is not configured")
	}
	d, err := h.deps.Propagations.Retrieve(ctx, kycchange.RetrieveRequest{
		TenantID: c.TenantID, InstitutionID: c.institutionID, NotificationID: req.NotificationId,
		Principal: c.AuditID(), CommandID: c.command(req.Params.IdempotencyKey, "retrieve-change"),
	})
	if err != nil {
		return nil, decryptError(err)
	}
	out := generated.ChangeDeliveryView{
		DeliveryId: d.DeliveryID, NotificationId: req.NotificationId,
		IssuerInstitutionId: d.IssuerInstitutionID, PurposeCode: d.PurposeCode,
	}
	for _, signed := range []struct {
		from portable.Signed
		into *generated.SignedObject
	}{{d.Credential, &out.Credential}, {d.Receipt, &out.IssuanceReceipt}} {
		var object map[string]any
		if err := json.Unmarshal(signed.from.Signed, &object); err != nil {
			return nil, fmt.Errorf("api: read a signed object: %w", err)
		}
		*signed.into = generated.SignedObject{Signed: object, Sig: signed.from.Sig}
	}
	out.LineageSeq = lineageSeq(d.Credential)
	out.Claims = make([]struct {
		Name string `json:"name"`
		Salt string `json:"salt"`

		Value string `json:"value"`
	}, 0, len(d.Claims))
	for _, claim := range d.Claims {
		out.Claims = append(out.Claims, struct {
			Name string `json:"name"`
			Salt string `json:"salt"`

			Value string `json:"value"`
		}{Name: claim.Name, Salt: claim.Salt, Value: claim.Value})
	}
	return generated.RetrieveChangeNotification200JSONResponse(out), nil
}

// lineageSeq is the successor's place in its lineage, read from the credential
// the relier was just handed rather than from the platform's own tables: what
// the relier checks is what it was given.
func lineageSeq(signed portable.Signed) int {
	var object struct {
		Payload struct {
			LineageSeq int `json:"lineage_seq"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(signed.Signed, &object); err != nil {
		return 0
	}
	return object.Payload.LineageSeq
}
