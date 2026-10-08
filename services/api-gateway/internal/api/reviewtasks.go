package api

import (
	"context"

	"ukyc/services/api-gateway/generated"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/httpapi"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Evidence invalidation and the review tasks it opens (P2.9, R-24).
//
// An institution withdraws its own finding; the institutions with something
// resting on it are each asked, in their own tenant and about their own
// subject, whether it still stands.

// InvalidateEvidence implements the generated interface.
func (h *Handlers) InvalidateEvidence(ctx context.Context, req generated.InvalidateEvidenceRequestObject) (generated.InvalidateEvidenceResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.Evidence == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "evidence invalidation is not configured")
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "reason_code is required")
	}
	err = h.deps.Evidence.InvalidateEvidence(ctx, verification.InvalidateRequest{
		TenantID: c.TenantID, EvidenceID: req.EvidenceId,
		Actor:  applier.Actor{Kind: fsm.ActorInstitution, ID: c.AuditID()},
		Reason: string(req.Body.ReasonCode), CommandID: c.command(req.Params.IdempotencyKey, "evidence:invalidate"),
		RequestID: httpapi.RequestIDFrom(ctx),
	})
	if err != nil {
		return nil, err
	}
	return generated.InvalidateEvidence204Response{}, nil
}

func reviewTaskView(t reliance.ReviewTask) generated.ReviewTaskView {
	v := generated.ReviewTaskView{
		TaskId: t.ID, TaskType: t.Type, SubjectType: t.SubjectType, SubjectId: t.SubjectID,
		CreatedAt: t.CreatedAt.UTC(), ResolvedAt: optTime(t.ResolvedAt),
	}
	if t.ReasonClass != "" {
		class := t.ReasonClass
		v.ReasonClass = &class
	}
	if t.Resolution != "" {
		res := t.Resolution
		v.Resolution = &res
	}
	return v
}

// ListReviewTasks implements the generated interface.
func (h *Handlers) ListReviewTasks(ctx context.Context, req generated.ListReviewTasksRequestObject) (generated.ListReviewTasksResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.ReviewTasks == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "review tasks are not configured")
	}
	limit := 50
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	open := req.Params.Open != nil && *req.Params.Open
	tasks, err := h.deps.ReviewTasks.List(ctx, c.TenantID, open, limit)
	if err != nil {
		return nil, err
	}
	out := generated.ListReviewTasks200JSONResponse{Tasks: make([]generated.ReviewTaskView, 0, len(tasks))}
	for _, t := range tasks {
		out.Tasks = append(out.Tasks, reviewTaskView(t))
	}
	return out, nil
}

// ResolveReviewTask implements the generated interface.
func (h *Handlers) ResolveReviewTask(ctx context.Context, req generated.ResolveReviewTaskRequestObject) (generated.ResolveReviewTaskResponseObject, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.deps.ReviewTasks == nil {
		return nil, httpapi.Errorf(httpapi.CodeDependencyUnavailable, "review tasks are not configured")
	}
	if req.Body == nil {
		return nil, httpapi.Errorf(httpapi.CodeValidationFailed, "resolution is required")
	}
	t, err := h.deps.ReviewTasks.Resolve(ctx, c.TenantID, req.TaskId, string(req.Body.Resolution), c.AuditID(),
		httpapi.RequestIDFrom(ctx))
	if err != nil {
		return nil, err
	}
	return generated.ResolveReviewTask200JSONResponse(reviewTaskView(t)), nil
}
