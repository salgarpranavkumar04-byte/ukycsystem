package reliance

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// What happens to a link after it is made (§30.11's remaining rows).
//
// Every move is recorded twice: as the aggregate's own transition, and as a row
// in the link's history with the reason and the actor behind it. The history is
// append-only, so what a relier was told about its own link, and by whom, is not
// something anyone can tidy up later.

// Move is one transition of an existing link.
type Move struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	LinkID        uuid.UUID
	Trigger       fsm.Trigger
	Actor         applier.Actor
	// Reason is the reason code the history records. It is required: a link
	// that changed for no stated reason cannot be reviewed.
	Reason string
	// Columns are extra columns the transition sets.
	Columns   map[string]any
	CommandID string
}

// Apply moves a link in its own unit.
func (l *Links) Apply(ctx context.Context, app *applier.Applier, m Move) error {
	if app == nil {
		return errors.New("reliance: moving a link needs an applier")
	}
	return app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, LockRef(m.TenantID, m.LinkID)); err != nil {
			return err
		}
		return l.ApplyIn(ctx, u, m)
	})
}

// ApplyIn moves a link inside a caller's unit, which must have locked it.
func (l *Links) ApplyIn(ctx context.Context, u *applier.Unit, m Move) error {
	switch {
	case m.TenantID == uuid.Nil || m.LinkID == uuid.Nil || m.CommandID == "":
		return errors.New("reliance: a link move names its tenant, link and command")
	case m.Reason == "":
		return errors.New("reliance: a link move records why")
	}
	res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "reliance_links", IDColumn: "link_id",
		ID: m.LinkID, TenantID: m.TenantID, InstitutionID: &m.InstitutionID,
		Columns: m.Columns,
		Command: applier.Command{
			Trigger: m.Trigger, Actor: m.Actor, CommandID: m.CommandID, ReasonCodes: []string{m.Reason},
			Payload: map[string]any{"reason_code": m.Reason},
		},
		Effects: func(ctx context.Context, tx pgx.Tx, applied applier.Applied[State]) error {
			return recordEvent(ctx, tx, m, applied.From, applied.To)
		},
	})
	if err != nil {
		return err
	}
	_ = res
	return nil
}

// recordEvent appends the link's own history row, in order, in the same
// transaction as the transition it describes.
func recordEvent(ctx context.Context, tx pgx.Tx, m Move, from, to State) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO reliance_link_events (link_id, seq, from_state, to_state, reason_code, actor_kind, actor_id)
		VALUES ($1, (SELECT coalesce(max(seq), 0) + 1 FROM reliance_link_events WHERE link_id = $1), $2, $3, $4, $5, $6)`,
		m.LinkID, string(from), string(to), m.Reason, string(m.Actor.Kind), m.Actor.ID)
	if err != nil {
		return fmt.Errorf("reliance: record the link's history: %w", err)
	}
	return nil
}

// LatestSuspension is why a link was last suspended, or "" if it was not. The
// router reads it to know whether a reinstatement upstream is its to act on: a
// link a relier suspended for its own reasons is not un-suspended by the issuer
// changing its mind (§8.4).
func (l *Links) LatestSuspension(ctx context.Context, linkID uuid.UUID) (string, error) {
	var reason string
	err := l.db.QueryRow(ctx, `
		SELECT reason_code FROM reliance_link_events
		 WHERE link_id = $1 AND to_state = 'SUSPENDED' ORDER BY seq DESC LIMIT 1`, linkID).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reliance: read the link's suspensions: %w", err)
	}
	return reason, nil
}
