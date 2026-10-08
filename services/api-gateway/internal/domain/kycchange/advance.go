package kycchange

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Driving a change as far as it can go on its own (§D.2).
//
// Every step here is the service's, not the institution's: once an institution
// has said what changed, what happens next follows from its own policy and from
// what the re-verification finds. The two steps that wait on something else —
// the refresh session's outcome and the block's new version — arrive as events,
// and are handled by the consumers below rather than by polling.

// Advance moves a change through the steps it can take without waiting: the
// validation, and either the refresh session or the refusal. It is safe to call
// again on a change that is already waiting; it returns where the change now
// stands.
func (c *Changes) Advance(ctx context.Context, tenantID, changeID uuid.UUID) (Change, error) {
	for {
		ch, err := c.Read(ctx, tenantID, changeID)
		if err != nil {
			return Change{}, err
		}
		switch ch.State {
		case StateDetected:
			if err := c.move(ctx, ch, TriggerValidate, c.service(), "", nil); err != nil {
				return Change{}, err
			}
		case StateValidationPending:
			if err := c.validate(ctx, ch); err != nil {
				return Change{}, err
			}
		default:
			return ch, nil
		}
	}
}

// validate decides whether the institution will make this change at all: its
// own policy says which types it records and which claims each may touch, and
// how often one customer's block may change. A refusal is an end, not an error
// — nothing about the customer changed, and the record says why.
func (c *Changes) validate(ctx context.Context, ch Change) error {
	pol, err := c.policies.Current(ch.InstitutionID)
	if err != nil {
		return err
	}
	rules, ok := pol.KYCChange()
	// A change re-verifies through an ordinary CDD refresh, so an institution
	// that has configured none cannot make one: better refused here, with the
	// reason on the record, than opened and never finished.
	_, refreshable := pol.Context(gates.SessionFull, "CDD_REFRESH")
	switch {
	case !ok:
		return c.reject(ctx, ch, ReasonChangeNotAllowed, "this institution records no KYC changes")
	case refreshable != nil:
		return c.reject(ctx, ch, ReasonChangeNotAllowed,
			"policy %s configures no CDD refresh to re-verify a change with", pol.Version())
	case !rules.Allows(ch.ChangeType, ch.Claims):
		return c.reject(ctx, ch, ReasonChangeNotAllowed,
			"policy %s does not allow %s to change these claims", pol.Version(), ch.ChangeType)
	}
	if rules.RateLimit > 0 {
		var recent int
		if err := c.db.QueryRow(ctx, `
			SELECT count(*) FROM kyc_changes
			 WHERE block_id = $1 AND change_id <> $2 AND created_at > now() - make_interval(secs => $3)`,
			ch.BlockID, ch.ChangeID, rules.Window.Seconds()).Scan(&recent); err != nil {
			return fmt.Errorf("kycchange: count the block's recent changes: %w", err)
		}
		if recent >= rules.RateLimit {
			// A customer whose verified details change every other day is a
			// signal about the customer, not a workflow to keep running.
			return c.reject(ctx, ch, ReasonChangeRateLimited,
				"this block has had %d changes in the institution's window", recent)
		}
	}

	// The re-verification is an ordinary CDD refresh in the institution's own
	// tenant, under its own policy. The change holds the session; the session
	// knows nothing of the change, because a refresh is a refresh however it
	// came to be asked for.
	created, err := c.sessions.CreateSession(ctx, onboarding.CreateRequest{
		TenantID: ch.TenantID, InstitutionID: ch.InstitutionID, Subtype: "CDD_REFRESH",
		BlockID: &ch.BlockID, Principal: "SYS:" + c.actorID, CommandID: ch.ChangeID.String() + ":refresh",
	})
	if err != nil {
		return err
	}
	return c.move(ctx, ch, TriggerAccept, c.service(), "",
		map[string]any{"session_id": created.SessionID})
}

// Reject ends a change the institution will not make, on the institution's own
// say-so: a customer who withdraws the request, or a reviewer who decides it is
// not a change at all.
func (c *Changes) Reject(ctx context.Context, tenantID, changeID uuid.UUID, reason, principal, commandID string) (Change, error) {
	if !changeReason.MatchString(reason) {
		return Change{}, fsm.PreconditionFailed(ReasonNotStated, "a refusal records why, as a reason code")
	}
	ch, err := c.Read(ctx, tenantID, changeID)
	if err != nil {
		return Change{}, err
	}
	actor := applier.Actor{Kind: fsm.ActorInstitution, ID: principal}
	if err := c.moveWith(ctx, ch, TriggerReject, actor, reason, nil, commandID); err != nil {
		return Change{}, err
	}
	return c.Read(ctx, tenantID, changeID)
}

func (c *Changes) reject(ctx context.Context, ch Change, reason, format string, args ...any) error {
	return c.move(ctx, ch, TriggerReject, c.service(), reason,
		map[string]any{"detail": fmt.Sprintf(format, args...)})
}

// move applies one transition of a change, with the command derived from the
// change as the caller read it: the same step attempted twice from the same
// state — a worker that retried, two events that raced — is one command and
// lands once, while a step that legitimately recurs later (a re-issuance asked
// for again after a failure) is reading a change that has moved on since, and
// is a command of its own.
func (c *Changes) move(ctx context.Context, ch Change, trigger fsm.Trigger, actor applier.Actor,
	reason string, payload map[string]any) error {
	return c.moveWith(ctx, ch, trigger, actor, reason, payload,
		fmt.Sprintf("%s:%s:%d", ch.ChangeID, trigger, ch.Version))
}

func (c *Changes) moveWith(ctx context.Context, ch Change, trigger fsm.Trigger, actor applier.Actor,
	reason string, payload map[string]any, commandID string) error {
	columns := map[string]any{}
	if reason != "" {
		columns["reason_code"] = reason
	}
	if payload == nil {
		payload = map[string]any{}
	}
	if session, ok := payload["session_id"].(uuid.UUID); ok {
		columns["session_id"] = session
		payload["session_id"] = session.String()
	}
	if version, ok := payload["block_version_no"].(int); ok {
		columns["block_version_no"] = version
		columns["changed_claims"] = payload["changed_claims"]
		columns["material_change"] = payload["material_change"]
	}
	var codes []string
	if reason != "" {
		codes = []string{reason}
		payload["reason_code"] = reason
	}
	return c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, LockRef(ch.TenantID, ch.ChangeID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "kyc_changes", IDColumn: "change_id",
			ID: ch.ChangeID, TenantID: ch.TenantID, InstitutionID: &ch.InstitutionID,
			Columns: columns,
			Command: applier.Command{
				Trigger: trigger, Actor: actor, CommandID: commandID, ReasonCodes: codes, Payload: payload,
			},
		})
		return err
	})
}

// byRefreshSession is the change a session belongs to, if it belongs to one.
func (c *Changes) byRefreshSession(ctx context.Context, sessionID uuid.UUID) (Change, bool, error) {
	var tenantID, changeID uuid.UUID
	err := c.db.QueryRow(ctx, `SELECT tenant_id, change_id FROM kyc_changes WHERE session_id = $1`,
		sessionID).Scan(&tenantID, &changeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Change{}, false, nil
	}
	if err != nil {
		return Change{}, false, fmt.Errorf("kycchange: find the session's change: %w", err)
	}
	ch, err := c.Read(ctx, tenantID, changeID)
	return ch, err == nil, err
}
