package trust

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Audit types written to the platform tenant's chain.
const (
	AuditEntryAppended    = "REGISTRY_ENTRY_APPENDED"
	AuditCheckpointIssued = "REGISTRY_CHECKPOINT_ISSUED"
)

// DB is what the registry reads with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Signer signs registry entries and checkpoints. It must be a registry_ops key.
// Batch 3 of Sprint 1.4 replaces the in-process key with the trust-mode signing
// agent behind the same interface.
type Signer interface {
	signing.Signer
	PublicKey() ed25519.PublicKey
}

// Log appends to one trust domain's registry.
type Log struct {
	app        *applier.Applier
	db         DB
	signer     Signer
	roots      []Root
	registryID string
	// tenantID is the platform tenant, whose audit chain records the registry's
	// own actions.
	tenantID uuid.UUID
	actorID  string
}

// NewLog builds a log writer. roots are the pinned trust_root keys: the log
// signs only while its key is certified by one of them.
func NewLog(app *applier.Applier, db DB, signer Signer, roots []Root, registryID string, platformTenant uuid.UUID, actorID string) (*Log, error) {
	switch {
	case app == nil || db == nil || signer == nil:
		return nil, errors.New("trust: a log needs an applier, a database and a signer")
	case len(roots) == 0:
		return nil, errors.New("trust: a log needs at least one pinned root")
	case !ValidRegistryID(registryID):
		return nil, fmt.Errorf("trust: %q is not a registry id", registryID)
	case !signer.Purpose().Allows(signing.CtxRegistryEntry) || !signer.Purpose().Allows(signing.CtxRegistryCheckpoint):
		return nil, fmt.Errorf("trust: a %s key may not sign registry entries", signer.Purpose())
	case platformTenant == uuid.Nil || strings.TrimSpace(actorID) == "":
		return nil, errors.New("trust: a log needs the platform tenant and a service identity")
	}
	return &Log{app: app, db: db, signer: signer, roots: roots, registryID: registryID, tenantID: platformTenant, actorID: actorID}, nil
}

// RegistryID names the trust domain this log writes.
func (l *Log) RegistryID() string { return l.registryID }

// PlatformTenant is the tenant that owns the registry.
func (l *Log) PlatformTenant() uuid.UUID { return l.tenantID }

// DB is what the registry reads with.
func (l *Log) DB() DB { return l.db }

// Append appends one entry in its own transaction.
func (l *Log) Append(ctx context.Context, t EntryType, body any) (Entry, error) {
	var e Entry
	err := l.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx); err != nil {
			return err
		}
		var err error
		e, err = l.AppendIn(ctx, u, t, body)
		return err
	})
	return e, err
}

// AppendIn appends one entry inside a unit, so a registry entry commits with
// the domain transition it records.
//
// The registry head is locked for the rest of the unit, after the unit's row
// locks and before the audit chain heads that are written at commit: one global
// order, so appenders cannot deadlock with each other or with other units.
//
// The entry is signed inside the transaction. That is a deliberate exception to
// §30.0 rule 7: an entry's position is final only once it is signed, and an
// unsigned entry must never be visible, so the signing call is bounded instead
// (signTimeout) and a failure rolls the whole unit back.
func (l *Log) AppendIn(ctx context.Context, u *applier.Unit, t EntryType, body any) (Entry, error) {
	if !u.Locked() {
		return Entry{}, errors.New("trust: take the unit's row locks before appending to the registry")
	}
	if !t.Valid() {
		return Entry{}, fmt.Errorf("trust: %q is not an entry type", t)
	}
	raw, digest, err := canonicalBody(body)
	if err != nil {
		return Entry{}, err
	}
	tx := u.Tx()
	if err := l.lockHead(ctx, u); err != nil {
		return Entry{}, err
	}

	e := Entry{RegistryID: l.registryID, Type: t, Body: raw, BodyDigest: digest, PrevHash: Genesis()}
	switch err := tx.QueryRow(ctx, `
		SELECT log_seq, entry_hash FROM registry_entries WHERE registry_id = $1 ORDER BY log_seq DESC LIMIT 1`,
		l.registryID).Scan(&e.LogSeq, &e.PrevHash); {
	case errors.Is(err, pgx.ErrNoRows):
		e.LogSeq, e.PrevHash = 0, Genesis()
	case err != nil:
		return Entry{}, fmt.Errorf("trust: read the registry head: %w", err)
	}
	e.LogSeq++
	e.EntryHash = EntryHash(e.PrevHash, e.LogSeq, t, digest)
	if err := l.requireCertified(ctx, tx, e.LogSeq, &e); err != nil {
		return Entry{}, err
	}

	sig, err := l.sign(ctx, signing.CtxRegistryEntry, headerEntry, payloadOfEntry(e))
	if err != nil {
		return Entry{}, err
	}
	e.SignedBytes, e.Signature, e.SignerKeyID = sig.SignedBytes, sig.Bytes, sig.KeyID

	if err := tx.QueryRow(ctx, `
		INSERT INTO registry_entries (registry_id, log_seq, entry_type, body, body_digest, prev_entry_hash, entry_hash,
			signed_bytes, signature, signer_key_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING appended_at`,
		e.RegistryID, e.LogSeq, string(e.Type), string(e.Body), e.BodyDigest, e.PrevHash, e.EntryHash,
		e.SignedBytes, e.Signature, e.SignerKeyID).Scan(&e.AppendedAt); err != nil {
		return Entry{}, fmt.Errorf("trust: append entry %d: %w", e.LogSeq, err)
	}
	if err := applier.AuditIn(ctx, u, applier.AuditEntry{
		TenantID: l.tenantID, AuditType: AuditEntryAppended,
		Actor:      applier.Actor{Kind: fsm.ActorService, ID: l.actorID},
		TargetType: "registry_entry", TargetID: fmt.Sprintf("%s:%d", l.registryID, e.LogSeq), Outcome: audit.OutcomeSuccess,
		Payload: map[string]any{"registry_id": l.registryID, "log_seq": e.LogSeq, "entry_type": string(t)},
	}); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// lockHead takes the registry's head lock for the rest of the unit. A unit
// takes it after its row locks and before its audit chain heads; taking it
// again later in the unit is harmless, as the lock is re-entrant. A unit that
// must check the registry's contents before appending — that a key is not
// already registered — takes it first, so no concurrent unit can change them.
func (l *Log) lockHead(ctx context.Context, u *applier.Unit) error {
	if !u.Locked() {
		return errors.New("trust: take the unit's row locks before the registry head")
	}
	if _, err := u.Tx().Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "ukyc.registry:"+l.registryID); err != nil {
		return fmt.Errorf("trust: lock the registry head: %w", err)
	}
	return nil
}

// requireCertified refuses to sign at a log position unless the log's key is
// certified there by a pinned root, and within its not_after. A pending
// ROOT_CERTIFICATION takes part, so the first entry of a registry can certify
// the key that signs it — and a certification the roots did not sign is
// refused before it is written.
func (l *Log) requireCertified(ctx context.Context, db DB, atSeq int64, pending *Entry) error {
	return l.requireCertifiedKey(ctx, db, l.signer, signing.PurposeRegistryOps, atSeq, pending)
}

// requireCertifiedKey refuses to sign with a platform key at a log position
// unless a pinned root certified it for that purpose there, within its
// not_after.
func (l *Log) requireCertifiedKey(ctx context.Context, db DB, signer Signer, purpose signing.Purpose, atSeq int64, pending *Entry) error {
	entries, err := entriesOfType(ctx, db, l.registryID, EntryRootCertification)
	if err != nil {
		return err
	}
	if pending != nil && pending.Type == EntryRootCertification {
		entries = append(entries, *pending)
	}
	keys, err := KeysFromLog(l.registryID, entries, l.roots)
	if err != nil {
		return err
	}
	var now time.Time
	if err := db.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return fmt.Errorf("trust: read the database clock: %w", err)
	}
	return keys.SigningAllowed(signer.KeyID(), signer.PublicKey(), purpose, atSeq, now)
}

// ErrSignerUnavailable means the registry_ops signer did not answer. The
// append rolls back and can be retried; the API answers DEPENDENCY_UNAVAILABLE.
var ErrSignerUnavailable = errors.New("trust: the registry signer is unavailable")

// signTimeout bounds a signature made while the registry head is locked.
var signTimeout = 5 * time.Second

func (l *Log) sign(ctx context.Context, sctx signing.Context, typ string, payload any) (signing.Signature, error) {
	return signBounded(ctx, l.signer, sctx, typ, payload)
}

// signBounded signs within signTimeout: a platform signer is called while the
// registry head is locked.
func signBounded(ctx context.Context, signer Signer, sctx signing.Context, typ string, payload any) (signing.Signature, error) {
	ctx, cancel := context.WithTimeout(ctx, signTimeout)
	defer cancel()
	done := make(chan struct{})
	var (
		sig signing.Signature
		err error
	)
	go func() {
		defer close(done)
		sig, err = signing.Sign(signer, sctx, signing.Header{Typ: typ}, payload)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return signing.Signature{}, fmt.Errorf("%w: no answer within %s", ErrSignerUnavailable, signTimeout)
	}
	if err != nil {
		return signing.Signature{}, fmt.Errorf("trust: sign %s: %w", typ, err)
	}
	return sig, nil
}

// Entries reads a registry's entries in [from, to], in order. to <= 0 reads to
// the head.
func Entries(ctx context.Context, db DB, registryID string, from, to int64) ([]Entry, error) {
	if from < 1 {
		from = 1
	}
	q := `SELECT registry_id, log_seq, entry_type, body::text, body_digest, prev_entry_hash, entry_hash,
		       signed_bytes, signature, signer_key_id, appended_at
		  FROM registry_entries WHERE registry_id = $1 AND log_seq >= $2`
	args := []any{registryID, from}
	if to > 0 {
		q += ` AND log_seq <= $3`
		args = append(args, to)
	}
	rows, err := db.Query(ctx, q+` ORDER BY log_seq`, args...)
	if err != nil {
		return nil, fmt.Errorf("trust: read entries: %w", err)
	}
	return scanEntries(rows)
}

// entriesOfType reads a registry's entries of one type, in order.
func entriesOfType(ctx context.Context, db DB, registryID string, t EntryType) ([]Entry, error) {
	rows, err := db.Query(ctx, `
		SELECT registry_id, log_seq, entry_type, body::text, body_digest, prev_entry_hash, entry_hash,
		       signed_bytes, signature, signer_key_id, appended_at
		  FROM registry_entries WHERE registry_id = $1 AND entry_type = $2 ORDER BY log_seq`, registryID, string(t))
	if err != nil {
		return nil, fmt.Errorf("trust: read %s entries: %w", t, err)
	}
	return scanEntries(rows)
}

func scanEntries(rows pgx.Rows) ([]Entry, error) {
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var (
			e    Entry
			t    string
			body string
		)
		if err := rows.Scan(&e.RegistryID, &e.LogSeq, &t, &body, &e.BodyDigest, &e.PrevHash, &e.EntryHash,
			&e.SignedBytes, &e.Signature, &e.SignerKeyID, &e.AppendedAt); err != nil {
			return nil, fmt.Errorf("trust: read entry: %w", err)
		}
		e.Type, e.Body = EntryType(t), []byte(body)
		out = append(out, e)
	}
	return out, rows.Err()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func isUniqueViolation(err error) bool { return uniqueViolation(err) != "" }

// uniqueViolation names the unique constraint an error violated, or "".
func uniqueViolation(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		if pgErr.ConstraintName == "" {
			return "unknown"
		}
		return pgErr.ConstraintName
	}
	return ""
}
