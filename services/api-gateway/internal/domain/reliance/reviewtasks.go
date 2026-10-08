package reliance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Review tasks (P2.9, R-24).
//
// A notice says something happened; a task says somebody has to answer for
// it. A withdrawn finding opens one in each tenant that has a decision or a
// reliance resting on it, about that tenant's own subject, and its recipient
// closes it with an answer. Withdrawing the reliance itself is still the link's
// own lifecycle route: the task records the judgement, the link records its
// consequence.

// Resolutions a task can be closed with.
const (
	ResolutionUpheld    = "RELIANCE_UPHELD"
	ResolutionWithdrawn = "RELIANCE_WITHDRAWN"
)

// ReasonResolutionUnknown refuses an answer that is not one of the two.
const ReasonResolutionUnknown = "RESOLUTION_UNKNOWN"

// task is one task to open.
type task struct {
	tenantID, institutionID uuid.UUID
	taskType                string
	subjectType             string
	subjectID               uuid.UUID
	reasonClass             string
	sourceEventID           uuid.UUID
}

// openTask opens a task inside a caller's unit. A redelivered event opens
// nothing new.
func openTask(ctx context.Context, u *applier.Unit, t task) error {
	_, err := u.Tx().Exec(ctx, `
		INSERT INTO review_tasks (task_id, tenant_id, institution_id, task_type, subject_type, subject_id,
			reason_class, source_event_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT ON CONSTRAINT review_tasks_once DO NOTHING`,
		uuid.Must(uuid.NewV7()), t.tenantID, t.institutionID, t.taskType, t.subjectType, t.subjectID,
		nullableClass(t.reasonClass), t.sourceEventID)
	if err != nil {
		return fmt.Errorf("reliance: open the review task: %w", err)
	}
	return nil
}

func nullableClass(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ReviewTask is one task as its recipient reads it.
type ReviewTask struct {
	ID          uuid.UUID
	Type        string
	SubjectType string
	SubjectID   uuid.UUID
	ReasonClass string
	CreatedAt   time.Time
	Resolution  string
	ResolvedAt  *time.Time
}

// ReviewTasks reads and resolves an institution's tasks.
type ReviewTasks struct {
	app *applier.Applier
	db  DB
}

// NewReviewTasks builds the service.
func NewReviewTasks(app *applier.Applier, db DB) (*ReviewTasks, error) {
	if app == nil || db == nil {
		return nil, errors.New("reliance: review tasks need an applier and a database")
	}
	return &ReviewTasks{app: app, db: db}, nil
}

const reviewTaskColumns = `task_id, task_type, subject_type, subject_id, coalesce(reason_class, ''), created_at,
	coalesce(resolution, ''), resolved_at`

func scanTask(row pgx.Row) (ReviewTask, error) {
	var t ReviewTask
	err := row.Scan(&t.ID, &t.Type, &t.SubjectType, &t.SubjectID, &t.ReasonClass, &t.CreatedAt,
		&t.Resolution, &t.ResolvedAt)
	return t, err
}

// List is an institution's own tasks, newest first.
func (s *ReviewTasks) List(ctx context.Context, tenantID uuid.UUID, openOnly bool, limit int) ([]ReviewTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, `
		SELECT `+reviewTaskColumns+` FROM review_tasks
		 WHERE tenant_id = $1 AND (NOT $2::boolean OR resolved_at IS NULL)
		 ORDER BY created_at DESC, task_id DESC LIMIT $3`, tenantID, openOnly, limit)
	if err != nil {
		return nil, fmt.Errorf("reliance: list review tasks: %w", err)
	}
	defer rows.Close()
	out := []ReviewTask{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Get is one of this institution's tasks. Another institution's does not exist.
func (s *ReviewTasks) Get(ctx context.Context, tenantID, taskID uuid.UUID) (ReviewTask, error) {
	t, err := scanTask(s.db.QueryRow(ctx, `
		SELECT `+reviewTaskColumns+` FROM review_tasks WHERE task_id = $1 AND tenant_id = $2`, taskID, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ReviewTask{}, fsm.NotFound("review task %s does not exist", taskID)
	}
	if err != nil {
		return ReviewTask{}, fmt.Errorf("reliance: read review task: %w", err)
	}
	return t, nil
}

// Resolve closes a task with its recipient's answer, recorded in that
// institution's own audit chain. The first answer is the one that happened: a
// second one to the same task is a conflict, not a correction.
func (s *ReviewTasks) Resolve(ctx context.Context, tenantID, taskID uuid.UUID, resolution, principal,
	requestID string) (ReviewTask, error) {
	if tenantID == uuid.Nil || taskID == uuid.Nil || principal == "" {
		return ReviewTask{}, errors.New("reliance: resolving a task names its tenant, task and principal")
	}
	if resolution != ResolutionUpheld && resolution != ResolutionWithdrawn {
		return ReviewTask{}, fsm.PreconditionFailed(ReasonResolutionUnknown, "%q is not an answer to a review task", resolution)
	}
	current, err := s.Get(ctx, tenantID, taskID)
	if err != nil {
		return ReviewTask{}, err
	}
	if current.ResolvedAt != nil {
		if current.Resolution == resolution {
			return current, nil
		}
		return ReviewTask{}, fsm.Conflict("review task %s was already answered %s", taskID, current.Resolution)
	}
	err = s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		tag, err := u.Tx().Exec(ctx, `
			UPDATE review_tasks SET resolution = $1, resolved_at = now(), resolved_by = $2
			 WHERE task_id = $3 AND tenant_id = $4 AND resolved_at IS NULL`, resolution, principal, taskID, tenantID)
		if err != nil {
			return fmt.Errorf("reliance: resolve review task: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fsm.Conflict("review task %s was answered meanwhile", taskID)
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: tenantID, AuditType: "REVIEW_TASK_RESOLVED",
			Actor:      applier.Actor{Kind: fsm.ActorInstitution, ID: principal},
			TargetType: "review_task", TargetID: taskID.String(), Outcome: audit.OutcomeSuccess,
			RequestID: requestID,
			Payload: map[string]any{"task_type": current.Type, "subject_type": current.SubjectType,
				"resolution": resolution},
		})
	})
	if err != nil {
		return ReviewTask{}, err
	}
	return s.Get(ctx, tenantID, taskID)
}
