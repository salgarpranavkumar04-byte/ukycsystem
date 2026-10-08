package api

import (
	"context"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/httpapi"
)

// Notices are pulled, never pushed (§8.4): an institution asks what it has been
// told about its own records. Webhooks are Phase 2.
//
// Everything here is scoped to the caller's tenant, so a notice about another
// institution's link is not something these endpoints can be persuaded to
// return.

func noticeView(n reliance.Notice) generated.NoticeView {
	v := generated.NoticeView{
		NoticeId: n.ID, NoticeType: n.Type, SubjectType: n.SubjectType, SubjectId: n.SubjectID,
		CreatedAt: n.CreatedAt.UTC(), AcknowledgedAt: optTime(n.AcknowledgedAt),
	}
	if n.ReasonClass != "" {
		class := n.ReasonClass
		v.ReasonClass = &class
	}
	return v
}

// ListNotices implements the generated interface.
func (h *Handlers) ListNotices(ctx context.Context, req generated.ListNoticesRequestObject) (generated.ListNoticesResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	limit := 50
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	unacknowledged := req.Params.Unacknowledged != nil && *req.Params.Unacknowledged
	notices, err := h.deps.Notices.List(ctx, c.TenantID, unacknowledged, limit)
	if err != nil {
		return nil, err
	}
	out := generated.ListNotices200JSONResponse{Notices: make([]generated.NoticeView, 0, len(notices))}
	for _, n := range notices {
		out.Notices = append(out.Notices, noticeView(n))
	}
	return out, nil
}

// AcknowledgeNotice implements the generated interface.
func (h *Handlers) AcknowledgeNotice(ctx context.Context, req generated.AcknowledgeNoticeRequestObject) (generated.AcknowledgeNoticeResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	n, err := h.deps.Notices.Acknowledge(ctx, c.TenantID, req.NoticeId, c.AuditID(), httpapi.RequestIDFrom(ctx))
	if err != nil {
		return nil, err
	}
	return generated.AcknowledgeNotice200JSONResponse(noticeView(n)), nil
}
