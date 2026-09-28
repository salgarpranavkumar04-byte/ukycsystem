package reliance

import (
	"context"
	"errors"
	"fmt"
	"regexp"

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

// ReasonCode is the shape every reason in a link's history has, and the shape
// the database's own CHECK requires.
var ReasonCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// ReasonNotStated refuses a move that says nothing about why.
const ReasonNotStated = "LINK_REASON_REQUIRED"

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
	case !ReasonCode.MatchString(m.Reason):
		// A link that changed for no stated reason cannot be reviewed, and one
		// that changed for an unsayable reason cannot be read.
		return fsm.PreconditionFailed(ReasonNotStated, "a link move records why, as a reason code")
	}
	columns := m.Columns
	if kept(m.Trigger) {
		// A link that is no longer relied on but still held has a retention date
		// from the moment it stops being relied on: the database refuses one
		// without it, because a record kept for no stated period is a record
		// kept forever.
		if columns == nil {
			columns = map[string]any{}
		}
		if _, set := columns["retention_until"]; !set {
			columns["retention_until"] = applier.Now
		}
	}
	res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "reliance_links", IDColumn: "link_id",
		ID: m.LinkID, TenantID: m.TenantID, InstitutionID: &m.InstitutionID,
		Columns: columns,
		Command: applier.Command{
			Trigger: m.Trigger, Actor: m.Actor, CommandID: m.CommandID, ReasonCodes: []string{m.Reason},
			Payload: map[string]any{"reason_code": m.Reason},
		},
		Effects: func(ctx context.Context, tx pgx.Tx, applied applier.Applied[State]) error {
			if kept(m.Trigger) {
				if _, err := tx.Exec(ctx, `
					UPDATE reliance_links SET retention_until = now() + make_interval(secs => $1)
					 WHERE link_id = $2`, l.retention.Seconds(), m.LinkID); err != nil {
					return fmt.Errorf("reliance: set the link's retention: %w", err)
				}
			}
			if unrouted(m.Trigger) {
				// Nothing is routed to a link nobody relies on any more (§30.11).
				// A *suspended* link keeps its mapping: a suspension is how it
				// waits for news, and the news it is waiting for is usually the
				// issuer reinstating what it rests on.
				if _, err := tx.Exec(ctx, `
					UPDATE reliance_routes SET active = false, updated_at = now() WHERE link_id = $1`,
					m.LinkID); err != nil {
					return fmt.Errorf("reliance: deactivate the router mapping: %w", err)
				}
			}
			return recordEvent(ctx, tx, m, applied.From, applied.To)
		},
	})
	if err != nil {
		return err
	}
	_ = res
	return nil
}

// kept reports whether a trigger leaves the link held rather than relied on,
// which is what starts its retention.
func kept(trigger fsm.Trigger) bool {
	return trigger == TriggerRevoke || trigger == TriggerRetentionOnly
}

// unrouted reports whether a move ends the link's interest in the issuer's news
// (§30.11's "router mapping inactive" rows).
func unrouted(trigger fsm.Trigger) bool {
	switch trigger {
	case TriggerRevoke, TriggerExpire, TriggerRetentionOnly, TriggerClose:
		return true
	}
	return false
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
