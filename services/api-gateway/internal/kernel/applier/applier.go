// Package applier applies one state transition to one aggregate.
//
// It is the transactional core of the kernel. A state change, the domain event
// that records it and the tamper-evident audit entry that accounts for it are
// written in a single database transaction, so no combination of crash, error
// or concurrent writer can leave a state change without its event, or an audit
// chain that disagrees with the rows it covers
// (docs/phase-1/10-state-machines.md §30.0, ADR-025).
//
// Four properties it exists to provide:
//
//   - Legality. Which transitions exist is decided by the static table in the
//     fsm package, never by the caller.
//   - Optimistic concurrency. The state write is conditional on the version the
//     caller read. Concurrent writers produce exactly one winner and one
//     retryable CONFLICT, never a lost update.
//   - Command idempotency. Every command carries a CommandID, unique per
//     aggregate in domain_events. A replayed command returns the original
//     outcome instead of applying a second transition.
//   - Accountability. Each applied transition appends to the tenant's audit
//     hash chain, so a later rewrite of any row is detectable.
//
// # Lock ordering
//
// Within a transaction locks are taken in one order only: aggregate rows first
// (implicitly, by the conditional UPDATE), then the tenant's audit chain head,
// last. Nothing that holds the chain head goes on to wait for an aggregate row,
// so the two can never form a cycle. Cross-aggregate transitions must keep that
// order and lock aggregates in (tenant_id, aggregate type, id) order
// (§30.0 rule 4).
//
// # I/O
//
// No provider call, signing call or other network I/O belongs inside Apply.
// Effects run in the transaction and must stay database-only; outward calls are
// the outbox worker's job (§30.0 rule 7).
package applier

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// querier is anything that can read one row: a pool or a transaction.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// DB is the part of a pgx pool the applier needs.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Outbox queues asynchronous work in the applier's transaction.
//
// Declared here rather than imported so the kernel's applier does not depend on
// the outbox package; internal/kernel/outbox provides the implementation.
type Outbox interface {
	Enqueue(ctx context.Context, tx pgx.Tx, tenantID, eventID uuid.UUID, topic string) error
}

// Applier binds the infrastructure a transition needs. It is safe for
// concurrent use.
type Applier struct {
	db     DB
	keys   Keys
	outbox Outbox
	hooks  Hooks
}

// Option configures an Applier.
type Option func(*Applier)

// WithOutbox makes every applied transition queue a message on its aggregate's
// topic, in the same transaction as the state change. Without it no messages are
// produced, which is the right configuration for a process that only reads.
func WithOutbox(o Outbox) Option {
	return func(a *Applier) { a.outbox = o }
}

// Hooks are test seams. Production leaves them nil.
type Hooks struct {
	// AfterEvent runs inside the transaction, after the domain event is
	// inserted and before the audit record. Returning an error aborts the
	// transaction, which is how the atomicity test proves the state write and
	// the audit write cannot be separated.
	AfterEvent func(ctx context.Context) error
}

// New builds an Applier.
func New(db DB, keys Keys, opts ...Option) (*Applier, error) {
	if db == nil {
		return nil, errors.New("applier: database is required")
	}
	if keys == nil {
		return nil, errors.New("applier: keys are required")
	}
	a := &Applier{db: db, keys: keys}
	for _, opt := range opts {
		opt(a)
	}
	return a, nil
}

// WithHooks returns a copy carrying test seams.
func (a *Applier) WithHooks(h Hooks) *Applier {
	c := *a
	c.hooks = h
	return &c
}

// Actor is the principal driving a command.
type Actor struct {
	// Kind is the coarse class the transition table gates on.
	Kind fsm.ActorKind
	// ID is a pseudonymous principal identifier. Never a name, an email or a
	// raw holder identifier; holder sessions appear as "holder_session:<hash
	// prefix>" (docs/phase-1/11-events-audit-data-model-cache.md §31.1).
	ID string
}

// Command is one attempt to drive an aggregate.
type Command struct {
	Trigger fsm.Trigger
	Actor   Actor

	// CommandID makes the command replay-safe. It comes from the request's
	// Idempotency-Key, the outbox message id, or a timer run id — never
	// generated per attempt, or a retry would apply the transition twice.
	CommandID string

	// CorrelationID spans a business flow; RequestID identifies one API call.
	CorrelationID string
	RequestID     string

	// Payload is PII-free: identifiers, enum values, reason codes, version
	// strings, counts and digests of high-entropy artefacts only (§31.2). The
	// applier adds "trigger", "from" and "to"; supplying those keys is an error.
	Payload map[string]any

	// Audit annotations. ReasonCodes and ModelVersions are treated as sets and
	// stored sorted, so the stored order and the hashed order cannot disagree.
	ReasonCodes       []string
	PolicyVersion     string
	ModelVersions     []string
	ThresholdsVersion string
}

// Snapshot is the aggregate as it stood when the transition was resolved.
type Snapshot[S ~string] struct {
	State   S
	Version int
}

// Applied is the outcome handed to Effects, inside the transaction.
type Applied[S ~string] struct {
	From       S
	To         S
	Version    int
	EventID    uuid.UUID
	OccurredAt time.Time
}

// Guard is a precondition that cannot be expressed as a state. It runs inside
// the transaction, before the state write, and must reject with
// fsm.PreconditionFailed so the caller learns which rule refused.
type Guard[S ~string] func(ctx context.Context, tx pgx.Tx, cur Snapshot[S]) error

// Effects are additional writes that must commit with the transition — another
// row updated, a projection maintained, an outbox message queued. They run
// after the domain event, so they can reference its id, and before the audit
// record, so the tenant's chain head is held for as short a time as possible.
type Effects[S ~string] func(ctx context.Context, tx pgx.Tx, ap Applied[S]) error

// Change describes one transition of one existing aggregate.
type Change[S ~string] struct {
	Machine *fsm.Machine[S]

	// Table and IDColumn locate the row; StateColumn defaults to "state".
	// These are compiled-in identifiers, never caller input.
	Table       string
	IDColumn    string
	StateColumn string

	ID            uuid.UUID
	TenantID      uuid.UUID
	InstitutionID *uuid.UUID

	Command Command

	// Columns are extra columns set in the same conditional UPDATE, such as
	// activated_at. Keys are column names; values are bound as parameters.
	Columns map[string]any

	// ExtraTopics are queued in addition to the aggregate's own topic, for a
	// transition other consumers also care about.
	ExtraTopics []string

	Guard   Guard[S]
	Effects Effects[S]
}

// Creation describes bringing an aggregate into existence.
type Creation[S ~string] struct {
	Machine *fsm.Machine[S]

	Table    string
	IDColumn string

	ID            uuid.UUID
	TenantID      uuid.UUID
	InstitutionID *uuid.UUID

	Command Command

	// Insert writes the aggregate row with the given initial state and
	// version 1. It owns every column the applier does not know about.
	Insert func(ctx context.Context, tx pgx.Tx, state S) error

	// ExtraTopics are queued in addition to the aggregate's own topic.
	ExtraTopics []string

	Effects Effects[S]
}

// Result is what the caller gets back.
type Result[S ~string] struct {
	// AggregateID is the aggregate transitioned. For a replayed creation it is
	// the id the original run created, which may differ from the id the replay
	// proposed.
	AggregateID uuid.UUID

	From    S
	To      S
	Version int

	EventID  uuid.UUID
	AuditID  uuid.UUID
	AuditSeq int64

	// Replayed reports that this command had already been applied and nothing
	// changed. The other fields describe the original outcome.
	Replayed bool
}

// Reserved payload keys the applier owns.
const (
	payloadTrigger = "trigger"
	payloadFrom    = "from"
	payloadTo      = "to"
)

var identifier = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// Expr is a SQL expression written into a transition's UPDATE instead of a
// bound value. It exists for one reason: time comes from PostgreSQL, not from
// the application (§30.0 rule 6), and a column such as purged_at must be set in
// the same statement as the state it accompanies, because a CHECK constraint
// ties the two together.
//
// Only a no-argument function call is accepted — now(), clock_timestamp() —
// so an Expr can never carry data, and never an injection.
type Expr string

// Now is the database's transaction time.
const Now Expr = "now()"

var exprPattern = regexp.MustCompile(`^[a-z_]+\(\)$`)

// Apply drives an existing aggregate through one transition.
//
// It manages its own transaction: the command-idempotency race is resolved by
// a unique-violation, which aborts the transaction, and recovering the original
// outcome needs a fresh one.
func Apply[S ~string](ctx context.Context, a *Applier, c Change[S]) (Result[S], error) {
	var zero Result[S]

	if err := c.validate(); err != nil {
		return zero, err
	}
	if c.StateColumn == "" {
		c.StateColumn = "state"
	}

	// Cheap path first: a command already applied never re-enters the machine.
	if res, ok, err := replayed[S](ctx, a.db, c.ID, c.Command.CommandID); err != nil {
		return zero, err
	} else if ok {
		return res, nil
	}

	res, err := inTx(ctx, a, func(tx pgx.Tx) (Result[S], error) {
		return applyTx(ctx, a, tx, c, immediateAudit{})
	})
	if err == nil {
		return res, nil
	}

	return recoverReplay[S](ctx, a, c.ID, c.Command.CommandID, err)
}

// Create brings an aggregate into existence through a creation transition.
func Create[S ~string](ctx context.Context, a *Applier, c Creation[S]) (Result[S], error) {
	var zero Result[S]

	if err := c.validate(); err != nil {
		return zero, err
	}

	if res, ok, err := replayedCreation[S](ctx, a.db, c.TenantID, c.Machine.Name(), c.Command.CommandID); err != nil {
		return zero, err
	} else if ok {
		return res, nil
	}

	res, err := inTx(ctx, a, func(tx pgx.Tx) (Result[S], error) {
		return createTx(ctx, a, tx, c, immediateAudit{})
	})
	if err == nil {
		return res, nil
	}
	if replay, ok, lookupErr := replayedCreation[S](ctx, a.db, c.TenantID, c.Machine.Name(), c.Command.CommandID); lookupErr == nil && ok {
		return replay, nil
	}
	return zero, err
}

// recoverReplay turns a failed attempt into the original outcome when the
// command turns out to have been applied by someone else meanwhile.
//
// The check runs for *any* failure, not just the unique violation, because a
// concurrent winner can make a loser fail in several ways depending on when it
// read: CONFLICT if it read the old version, ILLEGAL_TRANSITION if it read the
// new state and the trigger no longer applies, a unique violation if it got as
// far as the event insert. All three mean the same thing — this command was
// applied — and the contract says a replayed command returns the original
// outcome rather than an error.
//
// A command id is unique per aggregate, so finding an event for it is proof the
// command ran. The extra query costs one round trip on a path that already
// failed.
func recoverReplay[S ~string](ctx context.Context, a *Applier, aggregateID uuid.UUID, commandID string, cause error) (Result[S], error) {
	var zero Result[S]

	res, ok, lookupErr := replayed[S](ctx, a.db, aggregateID, commandID)
	if lookupErr != nil || !ok {
		return zero, cause
	}
	return res, nil
}

// inTx runs fn in a transaction, rolling back on any error. A free function
// rather than a method because Go has no generic methods.
func inTx[S ~string](ctx context.Context, a *Applier, fn func(pgx.Tx) (Result[S], error)) (Result[S], error) {
	var zero Result[S]

	tx, err := a.db.Begin(ctx)
	if err != nil {
		return zero, fmt.Errorf("applier: begin transaction: %w", err)
	}
	// Rollback after a successful commit is a no-op, so this covers every exit.
	defer func() { _ = tx.Rollback(ctx) }()

	res, err := fn(tx)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, fmt.Errorf("applier: commit transaction: %w", err)
	}
	return res, nil
}

func applyTx[S ~string](ctx context.Context, a *Applier, tx pgx.Tx, c Change[S], sink auditSink) (Result[S], error) {
	var zero Result[S]

	// 1. Load the row. A row belonging to another tenant is reported as absent:
	// telling a caller "exists, but not yours" is itself a disclosure.
	var (
		current S
		version int
	)
	load := fmt.Sprintf(
		`SELECT %s, version FROM %s WHERE %s = $1 AND tenant_id = $2`,
		c.StateColumn, c.Table, c.IDColumn)
	switch err := tx.QueryRow(ctx, load, c.ID, c.TenantID).Scan(&current, &version); {
	case errors.Is(err, pgx.ErrNoRows):
		return zero, fsm.NotFound("%s %s does not exist", c.Machine.Name(), c.ID)
	case err != nil:
		return zero, fmt.Errorf("applier: load %s: %w", c.Machine.Name(), err)
	}

	// 2-3. Legality, then who may trigger it.
	tr, err := c.Machine.Find(current, c.Command.Trigger)
	if err != nil {
		return zero, err
	}
	if err := fsm.CheckActor(tr, c.Command.Actor.Kind); err != nil {
		return zero, err
	}

	// 4. Guards: preconditions the state alone cannot express.
	if c.Guard != nil {
		if err := c.Guard(ctx, tx, Snapshot[S]{State: current, Version: version}); err != nil {
			return zero, err
		}
	}

	// 5. The conditional state write. Zero rows means another writer moved the
	// aggregate between the load and here.
	set := []string{
		fmt.Sprintf("%s = $1", c.StateColumn),
		"version = version + 1",
	}
	args := []any{string(tr.To)}
	for _, col := range sortedKeys(c.Columns) {
		if expr, ok := c.Columns[col].(Expr); ok {
			// Validated in Change.validate: a no-argument function call only.
			set = append(set, fmt.Sprintf("%s = %s", col, string(expr)))
			continue
		}
		args = append(args, c.Columns[col])
		set = append(set, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	args = append(args, c.ID, c.TenantID, version)
	update := fmt.Sprintf(
		`UPDATE %s SET %s WHERE %s = $%d AND tenant_id = $%d AND version = $%d RETURNING version`,
		c.Table, strings.Join(set, ", "), c.IDColumn, len(args)-2, len(args)-1, len(args))

	var newVersion int
	switch err := tx.QueryRow(ctx, update, args...).Scan(&newVersion); {
	case errors.Is(err, pgx.ErrNoRows):
		return zero, fsm.Conflict(
			"%s %s changed since it was read at version %d; re-read and decide again",
			c.Machine.Name(), c.ID, version)
	case err != nil:
		return zero, fmt.Errorf("applier: update %s: %w", c.Machine.Name(), err)
	}

	// 6-7. Event, effects, audit — all in this transaction.
	ap, err := writeEvent(ctx, a, tx, eventInput[S]{
		machine:       c.Machine,
		tenantID:      c.TenantID,
		institutionID: c.InstitutionID,
		aggregateID:   c.ID,
		version:       newVersion,
		from:          current,
		to:            tr.To,
		transition:    tr,
		command:       c.Command,
	})
	if err != nil {
		return zero, err
	}

	if err := publish(ctx, a, tx, c.TenantID, ap.EventID, c.Machine.Name(), c.ExtraTopics); err != nil {
		return zero, err
	}

	if a.hooks.AfterEvent != nil {
		if err := a.hooks.AfterEvent(ctx); err != nil {
			return zero, err
		}
	}

	if c.Effects != nil {
		if err := c.Effects(ctx, tx, ap); err != nil {
			return zero, err
		}
	}

	auditID, seq, err := sink.write(ctx, a, tx, auditInput{
		tenantID:   c.TenantID,
		eventID:    &ap.EventID,
		auditType:  tr.Audit,
		targetType: c.Machine.Name(),
		targetID:   c.ID.String(),
		command:    c.Command,
		payload:    auditPayload(c.Machine.Name(), c.ID, tr.Trigger, string(current), string(tr.To), newVersion, ap.EventID, c.Command.Payload),
		occurredAt: ap.OccurredAt,
	})
	if err != nil {
		return zero, err
	}

	return Result[S]{
		AggregateID: c.ID,
		From:        current, To: tr.To, Version: newVersion,
		EventID: ap.EventID, AuditID: auditID, AuditSeq: seq,
	}, nil
}

func createTx[S ~string](ctx context.Context, a *Applier, tx pgx.Tx, c Creation[S], sink auditSink) (Result[S], error) {
	var zero Result[S]

	tr, err := c.Machine.Creation(c.Command.Trigger)
	if err != nil {
		return zero, err
	}
	if err := fsm.CheckActor(tr, c.Command.Actor.Kind); err != nil {
		return zero, err
	}

	if err := c.Insert(ctx, tx, tr.To); err != nil {
		return zero, fmt.Errorf("applier: insert %s: %w", c.Machine.Name(), err)
	}

	ap, err := writeEvent(ctx, a, tx, eventInput[S]{
		machine:       c.Machine,
		tenantID:      c.TenantID,
		institutionID: c.InstitutionID,
		aggregateID:   c.ID,
		version:       1,
		to:            tr.To,
		transition:    tr,
		command:       c.Command,
		creation:      true,
	})
	if err != nil {
		return zero, err
	}

	if err := publish(ctx, a, tx, c.TenantID, ap.EventID, c.Machine.Name(), c.ExtraTopics); err != nil {
		return zero, err
	}

	if a.hooks.AfterEvent != nil {
		if err := a.hooks.AfterEvent(ctx); err != nil {
			return zero, err
		}
	}

	if c.Effects != nil {
		if err := c.Effects(ctx, tx, ap); err != nil {
			return zero, err
		}
	}

	auditID, seq, err := sink.write(ctx, a, tx, auditInput{
		tenantID:   c.TenantID,
		eventID:    &ap.EventID,
		auditType:  tr.Audit,
		targetType: c.Machine.Name(),
		targetID:   c.ID.String(),
		command:    c.Command,
		payload:    auditPayload(c.Machine.Name(), c.ID, tr.Trigger, "", string(tr.To), 1, ap.EventID, c.Command.Payload),
		occurredAt: ap.OccurredAt,
	})
	if err != nil {
		return zero, err
	}

	return Result[S]{
		AggregateID: c.ID,
		To:          tr.To, Version: 1,
		EventID: ap.EventID, AuditID: auditID, AuditSeq: seq,
	}, nil
}

type eventInput[S ~string] struct {
	machine       *fsm.Machine[S]
	tenantID      uuid.UUID
	institutionID *uuid.UUID
	aggregateID   uuid.UUID
	version       int
	from          S
	to            S
	transition    fsm.Transition[S]
	command       Command
	creation      bool
}

func writeEvent[S ~string](ctx context.Context, a *Applier, tx pgx.Tx, in eventInput[S]) (Applied[S], error) {
	var zero Applied[S]

	payload := map[string]any{
		payloadTrigger: string(in.transition.Trigger),
		payloadTo:      string(in.to),
	}
	if !in.creation {
		payload[payloadFrom] = string(in.from)
	}
	for k, v := range in.command.Payload {
		payload[k] = v
	}

	encoded, err := canonjson.Marshal(payload)
	if err != nil {
		return zero, fmt.Errorf("applier: encode event payload: %w", err)
	}
	digest, keyVersion, err := a.keys.HMAC(PurposeEvent, encoded)
	if err != nil {
		return zero, fmt.Errorf("applier: digest event payload: %w", err)
	}

	eventID, err := uuid.NewV7()
	if err != nil {
		return zero, fmt.Errorf("applier: generate event id: %w", err)
	}

	const insert = `
		INSERT INTO domain_events (
			event_id, tenant_id, institution_id, aggregate_type, aggregate_id,
			aggregate_version, event_type, causation_id, correlation_id, request_id,
			actor_type, actor_id, payload, payload_hmac, hmac_key_version
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		RETURNING occurred_at`

	var occurredAt time.Time
	err = tx.QueryRow(ctx, insert,
		eventID, in.tenantID, in.institutionID, in.machine.Name(), in.aggregateID,
		in.version, in.transition.Event, in.command.CommandID,
		nullable(in.command.CorrelationID), nullable(in.command.RequestID),
		string(in.command.Actor.Kind), in.command.Actor.ID,
		encoded, digest, keyVersion,
	).Scan(&occurredAt)
	if err != nil {
		return zero, fmt.Errorf("applier: insert domain event: %w", err)
	}

	return Applied[S]{
		From: in.from, To: in.to, Version: in.version,
		EventID: eventID, OccurredAt: occurredAt,
	}, nil
}

// publish queues the transition's messages. Every transition publishes on its
// aggregate's own topic: a state change that reaches the database but not its
// consumers is exactly what the outbox exists to prevent, so it is not something
// a caller has to remember to ask for.
func publish(ctx context.Context, a *Applier, tx pgx.Tx, tenantID, eventID uuid.UUID, aggregateType string, extra []string) error {
	if a.outbox == nil {
		return nil
	}
	for _, topic := range append([]string{aggregateType}, extra...) {
		if err := a.outbox.Enqueue(ctx, tx, tenantID, eventID, topic); err != nil {
			return err
		}
	}
	return nil
}

type auditInput struct {
	tenantID uuid.UUID
	// outcome defaults to SUCCESS: a transition that committed succeeded.
	outcome    audit.Outcome
	eventID    *uuid.UUID
	auditType  string
	targetType string
	targetID   string
	command    Command
	payload    map[string]any
	occurredAt time.Time
}

// writeAudit appends one record to the tenant's chain.
//
// The head row is claimed with an upsert that locks it, which both creates the
// chain on first use and serialises appends within the tenant. That lock is
// taken last and released at commit, so it is held for the shortest possible
// part of the transaction.
func writeAudit(ctx context.Context, a *Applier, tx pgx.Tx, in auditInput) (uuid.UUID, int64, error) {
	// A transition's record takes the time of its domain event. A record with
	// no event behind it takes the database's, in the same transaction; without
	// this it was written with Go's zero time.
	if in.occurredAt.IsZero() {
		if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&in.occurredAt); err != nil {
			return uuid.Nil, 0, fmt.Errorf("applier: read the database clock: %w", err)
		}
	}
	const claimHead = `
		INSERT INTO audit_chain_heads (tenant_id, seq, head_hash)
		VALUES ($1, 0, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET tenant_id = audit_chain_heads.tenant_id
		RETURNING seq, head_hash`

	var (
		lastSeq  int64
		headHash []byte
	)
	if err := tx.QueryRow(ctx, claimHead, in.tenantID, audit.Genesis()).Scan(&lastSeq, &headHash); err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: claim audit chain head: %w", err)
	}

	encoded, err := canonjson.Marshal(in.payload)
	if err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: encode audit payload: %w", err)
	}
	digest, keyVersion, err := a.keys.HMAC(PurposeAudit, encoded)
	if err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: digest audit payload: %w", err)
	}

	auditID, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: generate audit id: %w", err)
	}

	seq := lastSeq + 1
	reasonCodes := sortedSet(in.command.ReasonCodes)
	modelVersions := sortedSet(in.command.ModelVersions)

	rec := audit.Record{
		TenantID:          in.tenantID.String(),
		AuditID:           auditID.String(),
		AuditType:         in.auditType,
		ActorType:         string(in.command.Actor.Kind),
		ActorID:           in.command.Actor.ID,
		TargetType:        in.targetType,
		TargetID:          in.targetID,
		Outcome:           outcomeOrSuccess(in.outcome),
		ReasonCodes:       reasonCodes,
		PolicyVersion:     in.command.PolicyVersion,
		ModelVersions:     modelVersions,
		ThresholdsVersion: in.command.ThresholdsVersion,
		RequestID:         in.command.RequestID,
		CorrelationID:     in.command.CorrelationID,
		PayloadHMAC:       digest,
		AuditKeyVersion:   keyVersion,
		OccurredAt:        in.occurredAt,
	}
	if in.eventID != nil {
		rec.EventID = in.eventID.String()
	}

	recordHash, err := audit.ComputeHash(headHash, seq, rec)
	if err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: hash audit record: %w", err)
	}

	const insert = `
		INSERT INTO audit_records (
			tenant_id, seq, audit_id, event_id, audit_type, actor_type, actor_id,
			target_type, target_id, outcome, reason_codes, policy_version,
			model_versions, thresholds_version, request_id, correlation_id,
			payload_hmac, audit_key_version, prev_hash, record_hash, occurred_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`

	if _, err := tx.Exec(ctx, insert,
		in.tenantID, seq, auditID, in.eventID, in.auditType,
		rec.ActorType, rec.ActorID, nullable(in.targetType), nullable(in.targetID),
		string(rec.Outcome), reasonCodes, nullable(rec.PolicyVersion),
		modelVersions, nullable(rec.ThresholdsVersion),
		nullable(rec.RequestID), nullable(rec.CorrelationID),
		digest, keyVersion, headHash, recordHash, in.occurredAt,
	); err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: insert audit record: %w", err)
	}

	const advance = `UPDATE audit_chain_heads SET seq = $2, head_hash = $3 WHERE tenant_id = $1`
	if _, err := tx.Exec(ctx, advance, in.tenantID, seq, recordHash); err != nil {
		return uuid.Nil, 0, fmt.Errorf("applier: advance audit chain head: %w", err)
	}

	return auditID, seq, nil
}

func outcomeOrSuccess(o audit.Outcome) audit.Outcome {
	if o == "" {
		return audit.OutcomeSuccess
	}
	return o
}

// auditPayload is what the audit HMAC covers: enough to reconstruct what the
// transition did, from data already in the event row. No claim values.
func auditPayload(
	aggregateType string, aggregateID uuid.UUID, trigger fsm.Trigger,
	from, to string, version int, eventID uuid.UUID, commandPayload map[string]any,
) map[string]any {
	p := map[string]any{
		"aggregate_type":    aggregateType,
		"aggregate_id":      aggregateID.String(),
		"aggregate_version": version,
		"trigger":           string(trigger),
		"to":                to,
		"event_id":          eventID.String(),
	}
	if from != "" {
		p["from"] = from
	}
	if len(commandPayload) > 0 {
		p["payload"] = commandPayload
	}
	return p
}

// replayed reports the outcome of a command already applied to this aggregate.
func replayed[S ~string](ctx context.Context, q querier, aggregateID uuid.UUID, commandID string) (Result[S], bool, error) {
	var zero Result[S]

	const lookup = `
		SELECT e.event_id, e.aggregate_version, e.payload, a.audit_id, a.seq
		  FROM domain_events e
		  LEFT JOIN audit_records a ON a.event_id = e.event_id
		 WHERE e.aggregate_id = $1 AND e.causation_id = $2`

	var (
		eventID  uuid.UUID
		version  int
		payload  map[string]any
		auditID  *uuid.UUID
		auditSeq *int64
	)
	switch err := q.QueryRow(ctx, lookup, aggregateID, commandID).
		Scan(&eventID, &version, &payload, &auditID, &auditSeq); {
	case errors.Is(err, pgx.ErrNoRows):
		return zero, false, nil
	case err != nil:
		return zero, false, fmt.Errorf("applier: look up replayed command: %w", err)
	}

	res := Result[S]{AggregateID: aggregateID, Version: version, EventID: eventID, Replayed: true}
	if s, ok := payload[payloadFrom].(string); ok {
		res.From = S(s)
	}
	if s, ok := payload[payloadTo].(string); ok {
		res.To = S(s)
	}
	if auditID != nil {
		res.AuditID = *auditID
	}
	if auditSeq != nil {
		res.AuditSeq = *auditSeq
	}
	return res, true, nil
}

// replayedCreation reports the outcome of a creation command already applied.
//
// A creation is looked up by tenant, aggregate type and command rather than by
// aggregate id, because a replayed creation usually proposes a fresh id and
// would otherwise never match (migration 000009).
func replayedCreation[S ~string](ctx context.Context, q querier, tenantID uuid.UUID, aggregateType, commandID string) (Result[S], bool, error) {
	var zero Result[S]

	const lookup = `
		SELECT e.aggregate_id
		  FROM domain_events e
		 WHERE e.tenant_id = $1 AND e.aggregate_type = $2 AND e.causation_id = $3
		   AND e.aggregate_version = 1`

	var aggregateID uuid.UUID
	switch err := q.QueryRow(ctx, lookup, tenantID, aggregateType, commandID).Scan(&aggregateID); {
	case errors.Is(err, pgx.ErrNoRows):
		return zero, false, nil
	case err != nil:
		return zero, false, fmt.Errorf("applier: look up replayed creation: %w", err)
	}
	return replayed[S](ctx, q, aggregateID, commandID)
}

func (c Change[S]) validate() error {
	if c.Machine == nil {
		return errors.New("applier: change needs a machine")
	}
	if err := validateIdentifiers(c.Table, c.IDColumn, c.StateColumn); err != nil {
		return err
	}
	for col, v := range c.Columns {
		if !identifier.MatchString(col) {
			return fmt.Errorf("applier: %q is not a valid column name", col)
		}
		if expr, ok := v.(Expr); ok && !exprPattern.MatchString(string(expr)) {
			return fmt.Errorf("applier: %q is not an allowed column expression", expr)
		}
	}
	return c.Command.validate(c.ID, c.TenantID)
}

func (c Creation[S]) validate() error {
	if c.Machine == nil {
		return errors.New("applier: creation needs a machine")
	}
	if c.Insert == nil {
		return errors.New("applier: creation needs an insert function")
	}
	if err := validateIdentifiers(c.Table, c.IDColumn); err != nil {
		return err
	}
	return c.Command.validate(c.ID, c.TenantID)
}

func validateIdentifiers(names ...string) error {
	for _, n := range names {
		if n == "" {
			continue
		}
		if !identifier.MatchString(n) {
			return fmt.Errorf("applier: %q is not a valid identifier", n)
		}
	}
	return nil
}

func (cmd Command) validate(aggregateID, tenantID uuid.UUID) error {
	if aggregateID == uuid.Nil {
		return errors.New("applier: aggregate id is required")
	}
	if tenantID == uuid.Nil {
		return errors.New("applier: tenant id is required")
	}
	if strings.TrimSpace(string(cmd.Trigger)) == "" {
		return errors.New("applier: command needs a trigger")
	}
	if strings.TrimSpace(cmd.CommandID) == "" {
		// Without one, a retried request would apply the transition twice.
		return errors.New("applier: command needs a command id for idempotency")
	}
	if strings.TrimSpace(cmd.Actor.ID) == "" || strings.TrimSpace(string(cmd.Actor.Kind)) == "" {
		return errors.New("applier: command needs an actor kind and id")
	}
	for _, reserved := range []string{payloadTrigger, payloadFrom, payloadTo} {
		if _, taken := cmd.Payload[reserved]; taken {
			return fmt.Errorf("applier: payload key %q is reserved by the kernel", reserved)
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sortedSet normalises a set-valued column: sorted, de-duplicated, never nil.
func sortedSet(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// nullable maps the empty string to SQL NULL, so "absent" and "present but
// empty" stay distinguishable in the audit trail.
func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
