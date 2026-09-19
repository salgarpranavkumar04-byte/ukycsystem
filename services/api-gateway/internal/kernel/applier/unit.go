package applier

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Units: several transitions, one transaction.
//
// Completing a check and recording the evidence it produced are transitions on
// two aggregates, and they must commit together — a completed check with no
// evidence, or evidence whose check still reads IN_PROGRESS, is exactly the
// inconsistency the kernel exists to prevent. A hard-gate failure is worse: the
// session, every outstanding check, a score result and a decision all move at
// once (docs/phase-1/10-state-machines.md §30.0 rule 4).
//
// # Lock order inside a unit
//
// Apply takes an aggregate row and then the audit chain head. A unit that did
// the same for each transition in turn would hold the head while waiting for its
// next aggregate row, and two units touching the same rows in opposite orders
// would deadlock. So a unit defers every audit record to the end: all aggregate
// rows are locked first, the chain head last, and the order that makes single
// transitions deadlock-free holds for units too.

// auditSink decides when an audit record is written.
type auditSink interface {
	write(ctx context.Context, a *Applier, tx pgx.Tx, in auditInput) (uuid.UUID, int64, error)
}

// immediateAudit writes as the transition happens: the single-transition path.
type immediateAudit struct{}

func (immediateAudit) write(ctx context.Context, a *Applier, tx pgx.Tx, in auditInput) (uuid.UUID, int64, error) {
	return writeAudit(ctx, a, tx, in)
}

// deferredAudit collects records to be written when the unit commits.
type deferredAudit struct {
	pending []auditInput
}

func (d *deferredAudit) write(_ context.Context, _ *Applier, _ pgx.Tx, in auditInput) (uuid.UUID, int64, error) {
	d.pending = append(d.pending, in)
	// The sequence number is not known until the unit commits. Callers of a
	// unit get it from the audit trail, not from the result.
	return uuid.Nil, 0, nil
}

// Unit is one transaction spanning several transitions.
type Unit struct {
	a      *Applier
	tx     pgx.Tx
	audit  *deferredAudit
	locked map[Ref]bool
	// lockTaken is set once Lock has run. A second call could take a row that
	// sorts before one already held, which is exactly the inversion the
	// canonical order exists to prevent.
	lockTaken bool
}

// LockRef names a row a unit will transition, and where it lives.
type LockRef struct {
	Ref
	Table    string
	IDColumn string
}

// ErrUnlocked means a unit applied a transition to a row it had not locked.
var ErrUnlocked = errors.New("applier: a unit must lock every existing aggregate it transitions, up front")

// Lock takes row locks on every existing aggregate the unit will transition, in
// the canonical order (§30.0 rule 4), and must be called once, before the
// first ApplyIn.
//
// This is enforced rather than advised. The deferred audit write keeps chain
// heads last, but it cannot stop two units taking aggregate rows in opposite
// orders — the test that exercises exactly that deadlocked 56 times in 120 runs
// before this existed. Sorting every row a unit needs and locking them before
// any transition runs is what makes the order total. ApplyIn refuses a row that
// was not locked here, so the rule cannot be forgotten by the next caller.
//
// Creations need no lock: a row that does not exist yet cannot be contended.
func (u *Unit) Lock(ctx context.Context, refs ...LockRef) error {
	if u.lockTaken {
		return errors.New("applier: Lock was already called for this unit; take every lock in one call")
	}
	u.lockTaken = true

	ordered := append([]LockRef(nil), refs...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Compare(ordered[j].Ref) < 0 })

	for _, r := range ordered {
		if err := validateIdentifiers(r.Table, r.IDColumn); err != nil {
			return err
		}
		if r.Table == "" || r.IDColumn == "" {
			return fmt.Errorf("applier: lock on %s %s needs a table and id column", r.AggregateType, r.ID)
		}
		q := fmt.Sprintf(`SELECT 1 FROM %s WHERE %s = $1 AND tenant_id = $2 FOR UPDATE`, r.Table, r.IDColumn)
		var one int
		switch err := u.tx.QueryRow(ctx, q, r.ID, r.TenantID).Scan(&one); {
		case errors.Is(err, pgx.ErrNoRows):
			return fsm.NotFound("%s %s does not exist", r.AggregateType, r.ID)
		case err != nil:
			return fmt.Errorf("applier: lock %s %s: %w", r.AggregateType, r.ID, err)
		}
		u.locked[r.Ref] = true
	}
	return nil
}

// Locked reports whether the unit has taken its row locks. A resource locked
// later in the unit — the trust registry's head — must come after them, so the
// global order stays rows, then the registry, then audit chain heads.
func (u *Unit) Locked() bool { return u.lockTaken }

// Tx exposes the transaction for writes that are not transitions, such as the
// evidence status history. Anything written through it commits or rolls back
// with the unit.
func (u *Unit) Tx() pgx.Tx { return u.tx }

// maxUnitAttempts bounds re-evaluation after a concurrent writer.
const maxUnitAttempts = 2

// RunUnit runs fn in one transaction.
//
// If the unit loses a race — a version conflict, a transition that no longer
// applies, or a command another run already committed — it is re-evaluated once
// against fresh state. A unit whose commands were already applied by that other
// run then finds them as replays and returns their original outcomes, which is
// the same guarantee Apply gives a single transition. A unit that genuinely
// cannot proceed fails the same way twice and returns that error.
//
// fn must confine itself to the transaction: it may run twice.
func (a *Applier) RunUnit(ctx context.Context, fn func(ctx context.Context, u *Unit) error) error {
	var err error
	for attempt := 1; attempt <= maxUnitAttempts; attempt++ {
		err = a.runUnitOnce(ctx, fn)
		if err == nil || !reevaluable(err) {
			return err
		}
	}
	return err
}

func (a *Applier) runUnitOnce(ctx context.Context, fn func(ctx context.Context, u *Unit) error) error {
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("applier: begin unit: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	u := &Unit{a: a, tx: tx, audit: &deferredAudit{}, locked: map[Ref]bool{}}
	if err := fn(ctx, u); err != nil {
		return err
	}

	// Every aggregate row the unit touched is locked by now. Chain heads come
	// last, in ascending tenant order (§30.0 rule 4): a unit spanning two
	// tenants must not lock their heads in whatever order its transitions
	// happened to run, or two units spanning them in opposite orders deadlock.
	// The sort is stable, so each tenant's records keep their sequence.
	sort.SliceStable(u.audit.pending, func(i, j int) bool {
		return u.audit.pending[i].tenantID.String() < u.audit.pending[j].tenantID.String()
	})
	for _, in := range u.audit.pending {
		if _, _, err := writeAudit(ctx, a, tx, in); err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("applier: commit unit: %w", err)
	}
	return nil
}

// reevaluable reports the failures a concurrent writer can cause.
func reevaluable(err error) bool {
	if fsm.IsCode(err, fsm.CodeConflict) || fsm.IsCode(err, fsm.CodeIllegalTransition) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		(pgErr.ConstraintName == "domain_events_command_unique" ||
			pgErr.ConstraintName == "domain_events_creation_unique")
}

// ApplyIn applies a transition inside a unit.
//
// A command already applied returns its original outcome with Replayed set. A
// unit whose first transition comes back replayed has, by construction, already
// committed in full, and the caller should return rather than repeat its other
// writes.
func ApplyIn[S ~string](ctx context.Context, u *Unit, c Change[S]) (Result[S], error) {
	var zero Result[S]
	if err := c.validate(); err != nil {
		return zero, err
	}
	if c.StateColumn == "" {
		c.StateColumn = "state"
	}

	if res, ok, err := replayed[S](ctx, u.tx, c.ID, c.Command.CommandID); err != nil {
		return zero, err
	} else if ok {
		return res, nil
	}

	ref := Ref{TenantID: c.TenantID, AggregateType: c.Machine.Name(), ID: c.ID}
	if !u.locked[ref] {
		return zero, fmt.Errorf("%w: %s %s", ErrUnlocked, ref.AggregateType, ref.ID)
	}
	return applyTx(ctx, u.a, u.tx, c, u.audit)
}

// CreateIn brings an aggregate into existence inside a unit.
func CreateIn[S ~string](ctx context.Context, u *Unit, c Creation[S]) (Result[S], error) {
	var zero Result[S]
	if err := c.validate(); err != nil {
		return zero, err
	}

	if res, ok, err := replayedCreation[S](ctx, u.tx, c.TenantID, c.Machine.Name(), c.Command.CommandID); err != nil {
		return zero, err
	} else if ok {
		return res, nil
	}
	return createTx(ctx, u.a, u.tx, c, u.audit)
}
