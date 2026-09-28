package reliance

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// How a link ends (§30.11's last rows, §8.4's cascade).
//
// Three ways, and none of them is a deletion. The holder takes their consent
// back, or the relier closes the block the reliance was about: either way the
// link is kept and nothing is relied on — RETENTION_ONLY — because the relier
// still has to be able to say what it once relied on and why. Or the reliance
// simply runs out: a sweeper expires it, and later closes it when its retention
// has passed.

// BlockDependent makes a relier's links follow its own block (§7.4). A block
// that is closed or revoked is a customer the relier no longer holds, so the
// reliance it recorded about that customer is no longer relied on.
func (l *Links) BlockDependent() identityblock.Dependent {
	return blockDependent{links: l}
}

type blockDependent struct{ links *Links }

func (blockDependent) Name() string { return "reliance links" }

// endsReliance reports whether a block trigger ends what its links were for. A
// suspension does not: a block suspended while something is investigated is
// still the relier's customer, and the reliance is still what it was.
func endsReliance(trigger fsm.Trigger) bool {
	return trigger == identityblock.TriggerClose || trigger == identityblock.TriggerRevoke
}

func (d blockDependent) Locks(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID,
	trigger fsm.Trigger) ([]applier.LockRef, error) {
	if !endsReliance(trigger) {
		return nil, nil
	}
	links, err := heldFor(ctx, tx, tenantID, blockID)
	if err != nil {
		return nil, err
	}
	refs := make([]applier.LockRef, 0, len(links))
	for _, id := range links {
		refs = append(refs, LockRef(tenantID, id))
	}
	return refs, nil
}

func (d blockDependent) Apply(ctx context.Context, u *applier.Unit, c identityblock.Cascade) error {
	if !endsReliance(c.Trigger) {
		return nil
	}
	links, err := heldFor(ctx, u.Tx(), c.TenantID, c.BlockID)
	if err != nil {
		return err
	}
	for _, id := range links {
		// The institution closed its block; the platform, following that, keeps
		// the links and stops relying on them (§30.11's SYS row).
		err := d.links.ApplyIn(ctx, u, Move{
			TenantID: c.TenantID, InstitutionID: c.InstitutionID, LinkID: id, Trigger: TriggerRetentionOnly,
			Actor: d.links.service(), Reason: ReasonBlockClosed, CommandID: c.CommandID + ":link:" + id.String(),
		})
		if err != nil && !fsm.IsCode(err, fsm.CodeIllegalTransition) {
			return err
		}
	}
	return nil
}

// heldFor lists the links of a block that are still relied on in some way.
func heldFor(ctx context.Context, tx pgx.Tx, tenantID, blockID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		SELECT link_id FROM reliance_links
		 WHERE tenant_id = $1 AND relier_block_id = $2 AND state IN ('ACTIVE', 'SUSPENDED', 'EXPIRED')
		 ORDER BY link_id`, tenantID, blockID)
	if err != nil {
		return nil, fmt.Errorf("reliance: find the block's links: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// WithdrawnConsent is §24's cascade for a consent the holder took back: every
// link that rests on it is kept and no longer relied on, and its relier is told.
//
// It runs as the router does — outside the holder's own transaction — because
// which institutions relied on a consent is not something the holder's request
// needs to know, and the consent is withdrawn whether or not the links follow
// in the same instant.
func (r *Router) WithdrawnConsent(ctx context.Context, consentID, eventID uuid.UUID) error {
	if consentID == uuid.Nil {
		return errors.New("reliance: a withdrawal names its consent")
	}
	rows, err := r.db.Query(ctx, `
		SELECT l.link_id, l.tenant_id, l.relier_institution_id, l.state
		  FROM reliance_link_basis b JOIN reliance_links l ON l.link_id = b.link_id
		 WHERE b.consent_id = $1 ORDER BY l.link_id`, consentID)
	if err != nil {
		return fmt.Errorf("reliance: find what the consent supports: %w", err)
	}
	var affected []reached
	for rows.Next() {
		var l reached
		var state string
		if err := rows.Scan(&l.linkID, &l.tenantID, &l.institutionID, &state); err != nil {
			rows.Close()
			return err
		}
		l.state = State(state)
		affected = append(affected, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, l := range affected {
		move := &Move{
			TenantID: l.tenantID, InstitutionID: l.institutionID, LinkID: l.linkID, Trigger: TriggerRetentionOnly,
			Actor: r.service(), Reason: ReasonConsentWithdrawn,
			CommandID: fmt.Sprintf("reliance-withdrawal:%s:%s", consentID, l.linkID),
		}
		err := r.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
			if err := u.Lock(ctx, LockRef(l.tenantID, l.linkID)); err != nil {
				return err
			}
			if err := r.write(ctx, u, event{id: eventID}, l, NoticeConsentWithdrawn, ClassHolderDecision); err != nil {
				return err
			}
			err := r.links.ApplyIn(ctx, u, *move)
			if fsm.IsCode(err, fsm.CodeIllegalTransition) {
				// Already kept, revoked or closed: the notice still stands.
				return nil
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Consent notices (§8.4's withdrawal row, carried from Sprint 1.6).
const (
	// NoticeConsentWithdrawn tells a relier that the holder has taken back the
	// consent its reliance rests on.
	NoticeConsentWithdrawn = "CONSENT_WITHDRAWN"
	// ClassHolderDecision is the class of a change the holder made.
	ClassHolderDecision = "HOLDER_DECISION"
)

// ExpireDue moves links past their reliance validity to EXPIRED: the relier may
// no longer rely on them, and may renew them with a new presentation.
func (l *Links) ExpireDue(ctx context.Context, app *applier.Applier, tenants []uuid.UUID, limit int) (int, error) {
	return l.sweep(ctx, app, sweep{
		where: `state = 'ACTIVE' AND reliance_valid_until <= now()`, order: "reliance_valid_until",
		trigger: TriggerExpire, reason: ReasonValidityElapsed, tenants: tenants, limit: limit,
	})
}

// CloseDue closes links whose retention has passed. Closing is the end of the
// record's life, and the record is kept until then precisely so that it can be.
func (l *Links) CloseDue(ctx context.Context, app *applier.Applier, tenants []uuid.UUID, limit int) (int, error) {
	return l.sweep(ctx, app, sweep{
		where: `state IN ('RETENTION_ONLY', 'REVOKED') AND retention_until IS NOT NULL AND retention_until <= now()`,
		order: "retention_until", trigger: TriggerClose, reason: ReasonRetentionElapsed, tenants: tenants,
		limit: limit,
	})
}

type sweep struct {
	where string
	order string
	// tenants bounds the sweep to the tenants this deployment serves; empty is
	// every tenant.
	tenants []uuid.UUID
	trigger fsm.Trigger
	reason  string
	limit   int
}

func (l *Links) sweep(ctx context.Context, app *applier.Applier, s sweep) (int, error) {
	if app == nil {
		return 0, errors.New("reliance: a sweep needs an applier")
	}
	if s.limit <= 0 {
		s.limit = 100
	}
	var tenantFilter any
	if len(s.tenants) > 0 {
		tenantFilter = s.tenants
	}
	rows, err := l.db.Query(ctx, `
		SELECT link_id, tenant_id, relier_institution_id FROM reliance_links
		 WHERE `+s.where+` AND ($1::uuid[] IS NULL OR tenant_id = ANY($1::uuid[]))
		 ORDER BY `+s.order+` LIMIT $2`, tenantFilter, s.limit)
	if err != nil {
		return 0, fmt.Errorf("reliance: find links to %s: %w", s.trigger, err)
	}
	type due struct{ link, tenant, institution uuid.UUID }
	var found []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.link, &d.tenant, &d.institution); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	done := 0
	for _, d := range found {
		err := l.Apply(ctx, app, Move{
			TenantID: d.tenant, InstitutionID: d.institution, LinkID: d.link, Trigger: s.trigger,
			Actor: applier.Actor{Kind: fsm.ActorService, ID: l.actorID}, Reason: s.reason,
			CommandID: fmt.Sprintf("reliance-sweep:%s:%s", s.trigger, d.link),
		})
		switch {
		case err == nil:
			done++
		case fsm.IsCode(err, fsm.CodeIllegalTransition), fsm.IsCode(err, fsm.CodeConflict):
			// Something else moved it first; the next sweep sees where it is now.
		default:
			return done, err
		}
	}
	return done, nil
}
