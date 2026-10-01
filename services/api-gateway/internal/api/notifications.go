package api

import (
	"context"
	"encoding/base64"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/httpapi"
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
