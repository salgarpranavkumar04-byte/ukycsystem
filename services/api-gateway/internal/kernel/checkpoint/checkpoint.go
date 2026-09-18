// Package checkpoint signs a tenant's audit chain at intervals and lets the
// institution hold the result (docs/phase-1/10-state-machines.md §30.20,
// docs/phase-1/11-events-audit-data-model-cache.md §32.4).
//
// The hash chain makes a rewrite of history detectable only to someone who
// holds an earlier head. A checkpoint is that head, signed by the platform, and
// acknowledging it means the institution has stored it outside the platform. A
// later rewrite of anything at or before an acknowledged checkpoint no longer
// matches what the institution holds — even if the rewrite was done by someone
// able to recompute every hash in the database.
package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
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

// Audit types.
const (
	AuditIssued       = "AUDIT_CHECKPOINT_ISSUED"
	AuditAcknowledged = "AUDIT_CHECKPOINT_ACKNOWLEDGED"
	// AuditIntegrityAlert records an acknowledgment that did not match: either
	// the institution holds a different head, or the chain no longer matches
	// the checkpoint. Both are integrity incidents, not client errors.
	AuditIntegrityAlert = "AUDIT_CHECKPOINT_INTEGRITY_ALERT"
)

// Reason codes.
const (
	ReasonHeadMismatch   = "CHECKPOINT_HEAD_MISMATCH"
	ReasonChainRewritten = "AUDIT_CHAIN_REWRITTEN"
)

// DB is what checkpoints are read with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Signer signs checkpoints. It must be a registry_ops key.
type Signer interface {
	signing.Signer
	PublicKey() ed25519.PublicKey
}

// Checkpoint is a signed statement of a tenant's chain head.
type Checkpoint struct {
	ID              uuid.UUID
	TenantID        uuid.UUID
	Seq             int64
	LastSeq         int64
	HeadHash        []byte
	IssuedAt        time.Time
	SignedBytes     []byte
	Signature       []byte
	SignerKeyID     string
	SignerPublicKey ed25519.PublicKey
	AcknowledgedBy  string
}

// Acknowledged reports whether the institution has acknowledged the checkpoint.
func (c Checkpoint) Acknowledged() bool { return c.AcknowledgedBy != "" }

// payload is what is signed.
type payload struct {
	TenantID      string `json:"tenant_id"`
	CheckpointSeq int64  `json:"checkpoint_seq"`
	LastSeq       int64  `json:"last_seq"`
	HeadHash      string `json:"head_hash"`
	IssuedAt      string `json:"issued_at"`
}

const header = "AuditCheckpoint"

// Policy is when a checkpoint is due (§32.4: every 1000 records or 5 minutes).
type Policy struct {
	Every    int64
	Interval time.Duration
}

// DefaultPolicy is the design's cadence.
var DefaultPolicy = Policy{Every: 1000, Interval: 5 * time.Minute}

// Issuer issues and acknowledges checkpoints.
type Issuer struct {
	app     *applier.Applier
	db      DB
	signer  Signer
	actorID string
	policy  Policy
}

// NewIssuer builds an issuer.
func NewIssuer(app *applier.Applier, db DB, signer Signer, actorID string, policy Policy) (*Issuer, error) {
	switch {
	case app == nil || db == nil || signer == nil:
		return nil, errors.New("checkpoint: an issuer needs an applier, a database and a signer")
	case !signer.Purpose().Allows(signing.CtxAuditCheckpoint):
		return nil, fmt.Errorf("checkpoint: a %s key may not sign audit checkpoints", signer.Purpose())
	case strings.TrimSpace(actorID) == "":
		return nil, errors.New("checkpoint: an issuer needs a service identity")
	case policy.Every <= 0 || policy.Interval <= 0:
		return nil, errors.New("checkpoint: a record count and an interval are required")
	}
	return &Issuer{app: app, db: db, signer: signer, actorID: actorID, policy: policy}, nil
}

// IssueIfDue issues a checkpoint when enough records have accumulated, or when
// records have waited long enough. Records the checkpointer itself wrote do not
// count, or an idle tenant would be checkpointed every interval forever.
func (i *Issuer) IssueIfDue(ctx context.Context, tenantID uuid.UUID) (Checkpoint, bool, error) {
	var lastSeq int64
	var lastIssued *time.Time
	latest, err := Latest(ctx, i.db, tenantID)
	switch {
	case err == nil:
		lastSeq, lastIssued = latest.LastSeq, &latest.IssuedAt
	case !fsm.IsCode(err, fsm.CodeNotFound):
		return Checkpoint{}, false, err
	}

	var (
		pending int64
		oldest  *time.Time
		now     time.Time
	)
	if err := i.db.QueryRow(ctx, `
		SELECT count(*), min(occurred_at), now() FROM audit_records
		 WHERE tenant_id = $1 AND seq > $2 AND audit_type NOT IN ($3, $4)`,
		tenantID, lastSeq, AuditIssued, AuditAcknowledged).Scan(&pending, &oldest, &now); err != nil {
		return Checkpoint{}, false, fmt.Errorf("checkpoint: count pending records: %w", err)
	}
	if pending == 0 {
		return latest, false, nil
	}
	waitedSince := oldest
	if lastIssued != nil {
		waitedSince = lastIssued
	}
	if pending < i.policy.Every && now.Sub(*waitedSince) < i.policy.Interval {
		return latest, false, nil
	}
	return i.Issue(ctx, tenantID)
}

// Issue signs the tenant's current head, if anything has been appended since
// the last checkpoint. Concurrent issuers settle on one checkpoint per head.
func (i *Issuer) Issue(ctx context.Context, tenantID uuid.UUID) (Checkpoint, bool, error) {
	var prevSeq, prevLast int64
	latest, err := Latest(ctx, i.db, tenantID)
	switch {
	case err == nil:
		prevSeq, prevLast = latest.Seq, latest.LastSeq
	case !fsm.IsCode(err, fsm.CodeNotFound):
		return Checkpoint{}, false, err
	}

	cp := Checkpoint{ID: uuid.Must(uuid.NewV7()), TenantID: tenantID, Seq: prevSeq + 1}
	err = i.db.QueryRow(ctx, `
		SELECT seq, record_hash, now() FROM audit_records WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, tenantID).
		Scan(&cp.LastSeq, &cp.HeadHash, &cp.IssuedAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && cp.LastSeq <= prevLast) {
		return latest, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, fmt.Errorf("checkpoint: read chain head: %w", err)
	}
	// Microseconds, UTC: what PostgreSQL stores, so the signed time and the
	// column agree exactly.
	cp.IssuedAt = cp.IssuedAt.UTC().Truncate(time.Microsecond)

	sig, err := signing.Sign(i.signer, signing.CtxAuditCheckpoint, signing.Header{Typ: header}, payloadOf(cp))
	if err != nil {
		return Checkpoint{}, false, fmt.Errorf("checkpoint: sign: %w", err)
	}
	cp.SignedBytes, cp.Signature, cp.SignerKeyID, cp.SignerPublicKey = sig.SignedBytes, sig.Bytes, sig.KeyID, i.signer.PublicKey()

	err = i.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO audit_checkpoints (checkpoint_id, tenant_id, checkpoint_seq, last_seq, head_hash, issued_at,
				signed_bytes, signature, signer_key_id, signer_public_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			cp.ID, cp.TenantID, cp.Seq, cp.LastSeq, cp.HeadHash, cp.IssuedAt,
			cp.SignedBytes, cp.Signature, cp.SignerKeyID, []byte(cp.SignerPublicKey)); err != nil {
			return err
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: tenantID, AuditType: AuditIssued,
			Actor:      applier.Actor{Kind: fsm.ActorService, ID: i.actorID},
			TargetType: "audit_checkpoint", TargetID: cp.ID.String(), Outcome: audit.OutcomeSuccess,
			Payload: map[string]any{"checkpoint_seq": cp.Seq, "last_seq": cp.LastSeq, "signer_key_id": cp.SignerKeyID},
		})
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.ConstraintName == "audit_checkpoints_consecutive" ||
		pgErr.ConstraintName == "audit_checkpoints_advance") {
		// Another issuer signed this head, or a later one, first.
		current, lerr := Latest(ctx, i.db, tenantID)
		return current, false, lerr
	}
	if err != nil {
		return Checkpoint{}, false, fmt.Errorf("checkpoint: record: %w", err)
	}
	return cp, true, nil
}

// AcknowledgeRequest is an institution confirming it holds a checkpoint.
type AcknowledgeRequest struct {
	TenantID      uuid.UUID
	CheckpointSeq int64
	// HeadHash is the head the institution downloaded, echoed back.
	HeadHash  []byte
	Principal string
	RequestID string
}

// Acknowledge records that the institution holds a checkpoint.
//
// Two things are checked before it is recorded, and a failure of either is
// written to the chain as an integrity alert: the echoed head must be the
// checkpoint's, and the chain must still hold that head at that sequence.
func (i *Issuer) Acknowledge(ctx context.Context, req AcknowledgeRequest) error {
	if req.TenantID == uuid.Nil || req.CheckpointSeq <= 0 || strings.TrimSpace(req.Principal) == "" {
		return errors.New("checkpoint: an acknowledgment names the tenant, checkpoint and principal")
	}
	cp, err := Load(ctx, i.db, req.TenantID, req.CheckpointSeq)
	if err != nil {
		return err
	}
	actor := applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal}

	alert := func(reason, detail string) error {
		if aerr := i.app.Audit(ctx, applier.AuditEntry{
			TenantID: req.TenantID, AuditType: AuditIntegrityAlert, Actor: actor,
			TargetType: "audit_checkpoint", TargetID: cp.ID.String(), Outcome: audit.OutcomeFailed,
			ReasonCodes: []string{reason}, RequestID: req.RequestID,
			Payload: map[string]any{"checkpoint_seq": cp.Seq, "last_seq": cp.LastSeq},
		}); aerr != nil {
			return errors.Join(fsm.PreconditionFailed(reason, "%s", detail), aerr)
		}
		return fsm.PreconditionFailed(reason, "%s", detail)
	}

	if !bytes.Equal(req.HeadHash, cp.HeadHash) {
		return alert(ReasonHeadMismatch, fmt.Sprintf("the echoed head is not checkpoint %d's", cp.Seq))
	}
	var current []byte
	if err := i.db.QueryRow(ctx, `SELECT record_hash FROM audit_records WHERE tenant_id = $1 AND seq = $2`,
		req.TenantID, cp.LastSeq).Scan(&current); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("checkpoint: read record %d: %w", cp.LastSeq, err)
	}
	if !bytes.Equal(current, cp.HeadHash) {
		return alert(ReasonChainRewritten, fmt.Sprintf("record %d no longer has checkpoint %d's hash", cp.LastSeq, cp.Seq))
	}

	return i.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		tag, err := u.Tx().Exec(ctx, `
			INSERT INTO audit_checkpoint_acknowledgments (checkpoint_id, tenant_id, acknowledged_by)
			VALUES ($1,$2,$3) ON CONFLICT (checkpoint_id) DO NOTHING`, cp.ID, req.TenantID, req.Principal)
		if err != nil {
			return fmt.Errorf("checkpoint: record acknowledgment: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil // already acknowledged
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: req.TenantID, AuditType: AuditAcknowledged, Actor: actor,
			TargetType: "audit_checkpoint", TargetID: cp.ID.String(), Outcome: audit.OutcomeSuccess,
			RequestID: req.RequestID, Payload: map[string]any{"checkpoint_seq": cp.Seq},
		})
	})
}

// Verify checks a checkpoint against a pinned key and the chain it covers.
//
// pinned is the key the verifier trusts, obtained outside the platform. The key
// stored with the checkpoint is not trusted: a platform able to rewrite history
// could store a key of its choosing next to it. chain must start at seq 1 and
// reach at least the checkpoint's last record.
func Verify(cp Checkpoint, pinned ed25519.PublicKey, chain []audit.Link) error {
	if len(pinned) != ed25519.PublicKeySize {
		return errors.New("checkpoint: a pinned public key is required")
	}
	obj, err := signing.Verify(signing.Key{
		KeyID: cp.SignerKeyID, Purpose: signing.PurposeRegistryOps, Algorithm: signing.Ed25519, Public: pinned,
	}, signing.CtxAuditCheckpoint, cp.SignedBytes, cp.Signature)
	if err != nil {
		return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
	}
	if obj.Hdr.Typ != header {
		return fmt.Errorf("checkpoint %d: signed object is a %q, not an audit checkpoint", cp.Seq, obj.Hdr.Typ)
	}
	var signed payload
	if err := json.Unmarshal(obj.Payload, &signed); err != nil {
		return fmt.Errorf("checkpoint %d: decode payload: %w", cp.Seq, err)
	}
	if signed != payloadOf(cp) {
		return fmt.Errorf("checkpoint %d: the stored columns do not match what was signed", cp.Seq)
	}

	if len(chain) == 0 || chain[0].Seq != 1 || int64(len(chain)) < cp.LastSeq {
		return fmt.Errorf("checkpoint %d: the chain supplied does not reach seq %d from genesis", cp.Seq, cp.LastSeq)
	}
	covered := chain[:cp.LastSeq]
	if err := audit.VerifyChain(audit.Genesis(), covered); err != nil {
		return fmt.Errorf("checkpoint %d: %w", cp.Seq, err)
	}
	if !bytes.Equal(covered[len(covered)-1].RecordHash, cp.HeadHash) {
		return fmt.Errorf("checkpoint %d: the chain's hash at seq %d is not the signed head", cp.Seq, cp.LastSeq)
	}
	return nil
}

func payloadOf(cp Checkpoint) payload {
	return payload{
		TenantID: cp.TenantID.String(), CheckpointSeq: cp.Seq, LastSeq: cp.LastSeq,
		HeadHash: base64.RawURLEncoding.EncodeToString(cp.HeadHash),
		IssuedAt: cp.IssuedAt.UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
}

const columns = `c.checkpoint_id, c.tenant_id, c.checkpoint_seq, c.last_seq, c.head_hash, c.issued_at, c.signed_bytes,
	c.signature, c.signer_key_id, c.signer_public_key, coalesce(a.acknowledged_by, '')`

// Latest reads a tenant's most recent checkpoint.
func Latest(ctx context.Context, db DB, tenantID uuid.UUID) (Checkpoint, error) {
	return scanOne(db.QueryRow(ctx, `
		SELECT `+columns+` FROM audit_checkpoints c
		  LEFT JOIN audit_checkpoint_acknowledgments a ON a.checkpoint_id = c.checkpoint_id
		 WHERE c.tenant_id = $1 ORDER BY c.checkpoint_seq DESC LIMIT 1`, tenantID))
}

// Load reads one checkpoint.
func Load(ctx context.Context, db DB, tenantID uuid.UUID, seq int64) (Checkpoint, error) {
	return scanOne(db.QueryRow(ctx, `
		SELECT `+columns+` FROM audit_checkpoints c
		  LEFT JOIN audit_checkpoint_acknowledgments a ON a.checkpoint_id = c.checkpoint_id
		 WHERE c.tenant_id = $1 AND c.checkpoint_seq = $2`, tenantID, seq))
}

// List reads every checkpoint of a tenant, in order.
func List(ctx context.Context, db DB, tenantID uuid.UUID) ([]Checkpoint, error) {
	rows, err := db.Query(ctx, `
		SELECT `+columns+` FROM audit_checkpoints c
		  LEFT JOIN audit_checkpoint_acknowledgments a ON a.checkpoint_id = c.checkpoint_id
		 WHERE c.tenant_id = $1 ORDER BY c.checkpoint_seq`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("checkpoint: list: %w", err)
	}
	defer rows.Close()
	var out []Checkpoint
	for rows.Next() {
		cp, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}

func scanOne(row pgx.Row) (Checkpoint, error) {
	cp, err := scan(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fsm.NotFound("no such audit checkpoint")
	}
	return cp, err
}

func scan(row pgx.Row) (Checkpoint, error) {
	var cp Checkpoint
	var public []byte
	err := row.Scan(&cp.ID, &cp.TenantID, &cp.Seq, &cp.LastSeq, &cp.HeadHash, &cp.IssuedAt, &cp.SignedBytes,
		&cp.Signature, &cp.SignerKeyID, &public, &cp.AcknowledgedBy)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Checkpoint{}, err
		}
		return Checkpoint{}, fmt.Errorf("checkpoint: scan: %w", err)
	}
	cp.SignerPublicKey = public
	return cp, nil
}
