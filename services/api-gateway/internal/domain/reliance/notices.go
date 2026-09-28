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

// What an institution has been told, and what it says it has read (§8.4).
//
// Notices are pulled: a relier asks what has happened to its own links, and
// acknowledging one is an accountable act — it is how an institution says it
// knew. So an acknowledgement is recorded in that institution's own audit
// chain, and the notice itself is never rewritten afterwards.

// Notice is one notice as its recipient reads it.
type Notice struct {
	ID             uuid.UUID
	Type           string
	SubjectType    string
	SubjectID      uuid.UUID
	ReasonClass    string
	CreatedAt      time.Time
	AcknowledgedAt *time.Time
}

// Notices reads and acknowledges an institution's notices.
type Notices struct {
	app *applier.Applier
	db  DB
}

// NewNotices builds the service.
func NewNotices(app *applier.Applier, db DB) (*Notices, error) {
	if app == nil || db == nil {
		return nil, errors.New("reliance: notices need an applier and a database")
	}
	return &Notices{app: app, db: db}, nil
}

// List is an institution's own notices, newest first.
func (n *Notices) List(ctx context.Context, tenantID uuid.UUID, unacknowledgedOnly bool, limit int) ([]Notice, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := n.db.Query(ctx, `
		SELECT notice_id, notice_type, subject_type, subject_id, coalesce(reason_class, ''), created_at, acknowledged_at
		  FROM institution_notices
		 WHERE tenant_id = $1 AND (NOT $2::boolean OR acknowledged_at IS NULL)
		 ORDER BY created_at DESC, notice_id DESC LIMIT $3`, tenantID, unacknowledgedOnly, limit)
	if err != nil {
		return nil, fmt.Errorf("reliance: list notices: %w", err)
	}
	defer rows.Close()
	out := []Notice{}
	for rows.Next() {
		var v Notice
		if err := rows.Scan(&v.ID, &v.Type, &v.SubjectType, &v.SubjectID, &v.ReasonClass, &v.CreatedAt,
			&v.AcknowledgedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Get is one of this institution's notices. Another institution's notice does
// not exist.
func (n *Notices) Get(ctx context.Context, tenantID, noticeID uuid.UUID) (Notice, error) {
	var v Notice
	err := n.db.QueryRow(ctx, `
		SELECT notice_id, notice_type, subject_type, subject_id, coalesce(reason_class, ''), created_at, acknowledged_at
		  FROM institution_notices WHERE notice_id = $1 AND tenant_id = $2`, noticeID, tenantID).
		Scan(&v.ID, &v.Type, &v.SubjectType, &v.SubjectID, &v.ReasonClass, &v.CreatedAt, &v.AcknowledgedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Notice{}, fsm.NotFound("notice %s does not exist", noticeID)
	}
	if err != nil {
		return Notice{}, fmt.Errorf("reliance: read notice: %w", err)
	}
	return v, nil
}

// Acknowledge records that the recipient has read a notice. Acknowledging one
// twice is the same answer, not a second record: the first acknowledgement is
// the one that happened.
func (n *Notices) Acknowledge(ctx context.Context, tenantID, noticeID uuid.UUID, principal, requestID string) (Notice, error) {
	if tenantID == uuid.Nil || noticeID == uuid.Nil || principal == "" {
		return Notice{}, errors.New("reliance: acknowledging a notice names its tenant, notice and principal")
	}
	current, err := n.Get(ctx, tenantID, noticeID)
	if err != nil {
		return Notice{}, err
	}
	// Whether this is the first acknowledgement is the database's to decide, in
	// the write itself: two requests at once are two writes, and only one of
	// them can be the one that happened.
	err = n.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		tag, err := u.Tx().Exec(ctx, `
			UPDATE institution_notices SET acknowledged_at = now(), acknowledged_by = $1
			 WHERE notice_id = $2 AND tenant_id = $3 AND acknowledged_at IS NULL`, principal, noticeID, tenantID)
		if err != nil {
			return fmt.Errorf("reliance: acknowledge notice: %w", err)
		}
		if tag.RowsAffected() == 0 {
			// It was already acknowledged — before this call, or by someone else
			// between the read and the write. Either way this is not the
			// acknowledgement, and nothing is recorded for it.
			return nil
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: tenantID, AuditType: "NOTICE_ACKNOWLEDGED",
			Actor:      applier.Actor{Kind: fsm.ActorInstitution, ID: principal},
			TargetType: "institution_notice", TargetID: noticeID.String(), Outcome: audit.OutcomeSuccess,
			RequestID: requestID,
			Payload:   map[string]any{"notice_type": current.Type, "subject_type": current.SubjectType},
		})
	})
	if err != nil {
		return Notice{}, err
	}
	return n.Get(ctx, tenantID, noticeID)
}
