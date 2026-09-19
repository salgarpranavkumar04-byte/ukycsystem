package trust

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Checkpoint is a signed statement of a registry's head (§21.3). A verifier
// that has accepted one accepts a later snapshot only if its log extends this
// head, so the operator cannot rewrite history unseen.
type Checkpoint struct {
	RegistryID  string
	Seq         int64
	TreeSize    int64
	HeadHash    []byte
	IssuedAt    time.Time
	SignedBytes []byte
	Signature   []byte
	SignerKeyID string
}

type checkpointPayload struct {
	RegistryID    string `json:"registry_id"`
	CheckpointSeq int64  `json:"checkpoint_seq"`
	TreeSize      int64  `json:"tree_size"`
	HeadHash      string `json:"head_hash"`
	IssuedAt      string `json:"issued_at"`
}

func payloadOfCheckpoint(cp Checkpoint) checkpointPayload {
	return checkpointPayload{
		RegistryID: cp.RegistryID, CheckpointSeq: cp.Seq, TreeSize: cp.TreeSize,
		HeadHash: b64(cp.HeadHash), IssuedAt: cp.IssuedAt.UTC().Format(time.RFC3339Nano),
	}
}

// CheckpointPolicy is when a registry checkpoint is due (§21.3: every 100
// entries or 60 seconds, whichever first).
type CheckpointPolicy struct {
	Every    int64
	Interval time.Duration
}

// DefaultCheckpointPolicy is the design's cadence.
var DefaultCheckpointPolicy = CheckpointPolicy{Every: 100, Interval: 60 * time.Second}

// IssueCheckpointIfDue signs the head when enough entries have accumulated
// since the last checkpoint, or the oldest of them has waited long enough.
func (l *Log) IssueCheckpointIfDue(ctx context.Context, policy CheckpointPolicy) (Checkpoint, bool, error) {
	if policy.Every <= 0 || policy.Interval <= 0 {
		return Checkpoint{}, false, errors.New("trust: a checkpoint policy needs a count and an interval")
	}
	var covered int64
	latest, err := LatestCheckpoint(ctx, l.db, l.registryID)
	switch {
	case err == nil:
		covered = latest.TreeSize
	case !fsm.IsCode(err, fsm.CodeNotFound):
		return Checkpoint{}, false, err
	}
	var (
		pending int64
		oldest  *time.Time
		now     time.Time
	)
	if err := l.db.QueryRow(ctx, `
		SELECT count(*), min(appended_at), now() FROM registry_entries WHERE registry_id = $1 AND log_seq > $2`,
		l.registryID, covered).Scan(&pending, &oldest, &now); err != nil {
		return Checkpoint{}, false, fmt.Errorf("trust: count pending entries: %w", err)
	}
	if pending == 0 || (pending < policy.Every && now.Sub(*oldest) < policy.Interval) {
		return latest, false, nil
	}
	return l.IssueCheckpoint(ctx)
}

// IssueCheckpoint signs the registry's current head, if it has moved since the
// last checkpoint. Concurrent issuers settle on one checkpoint per head.
func (l *Log) IssueCheckpoint(ctx context.Context) (Checkpoint, bool, error) {
	var prevSeq, prevSize int64
	latest, err := LatestCheckpoint(ctx, l.db, l.registryID)
	switch {
	case err == nil:
		prevSeq, prevSize = latest.Seq, latest.TreeSize
	case !fsm.IsCode(err, fsm.CodeNotFound):
		return Checkpoint{}, false, err
	}

	cp := Checkpoint{RegistryID: l.registryID, Seq: prevSeq + 1}
	err = l.db.QueryRow(ctx, `
		SELECT log_seq, entry_hash, now() FROM registry_entries WHERE registry_id = $1 ORDER BY log_seq DESC LIMIT 1`,
		l.registryID).Scan(&cp.TreeSize, &cp.HeadHash, &cp.IssuedAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && cp.TreeSize <= prevSize) {
		return latest, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, fmt.Errorf("trust: read the registry head: %w", err)
	}
	cp.IssuedAt = cp.IssuedAt.UTC().Truncate(time.Microsecond)
	if err := l.requireCertified(ctx, l.db, cp.TreeSize, nil); err != nil {
		return Checkpoint{}, false, err
	}

	sig, err := l.sign(ctx, signing.CtxRegistryCheckpoint, headerCheckpoint, payloadOfCheckpoint(cp))
	if err != nil {
		return Checkpoint{}, false, err
	}
	cp.SignedBytes, cp.Signature, cp.SignerKeyID = sig.SignedBytes, sig.Bytes, sig.KeyID

	err = l.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO registry_checkpoints (registry_id, checkpoint_seq, tree_size, head_hash, issued_at,
				signed_bytes, signature, signer_key_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			cp.RegistryID, cp.Seq, cp.TreeSize, cp.HeadHash, cp.IssuedAt, cp.SignedBytes, cp.Signature, cp.SignerKeyID); err != nil {
			return err
		}
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: l.tenantID, AuditType: AuditCheckpointIssued,
			Actor:      applier.Actor{Kind: fsm.ActorService, ID: l.actorID},
			TargetType: "registry_checkpoint", TargetID: fmt.Sprintf("%s:%d", l.registryID, cp.Seq), Outcome: audit.OutcomeSuccess,
			Payload: map[string]any{"registry_id": l.registryID, "checkpoint_seq": cp.Seq, "tree_size": cp.TreeSize},
		})
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.ConstraintName == "registry_checkpoints_consecutive" ||
		pgErr.ConstraintName == "registry_checkpoints_advance") {
		// Another issuer signed this head, or a later one, first.
		current, lerr := LatestCheckpoint(ctx, l.db, l.registryID)
		return current, false, lerr
	}
	if err != nil {
		return Checkpoint{}, false, fmt.Errorf("trust: record checkpoint: %w", err)
	}
	return cp, true, nil
}

// LatestCheckpoint reads a registry's most recent checkpoint.
func LatestCheckpoint(ctx context.Context, db DB, registryID string) (Checkpoint, error) {
	return readCheckpoint(ctx, db, `WHERE registry_id = $1 ORDER BY checkpoint_seq DESC LIMIT 1`, registryID)
}

// Checkpoints reads every checkpoint of a registry, in order.
func Checkpoints(ctx context.Context, db DB, registryID string) ([]Checkpoint, error) {
	rows, err := db.Query(ctx, `
		SELECT registry_id, checkpoint_seq, tree_size, head_hash, issued_at, signed_bytes, signature, signer_key_id
		  FROM registry_checkpoints WHERE registry_id = $1 ORDER BY checkpoint_seq`, registryID)
	if err != nil {
		return nil, fmt.Errorf("trust: read checkpoints: %w", err)
	}
	defer rows.Close()
	var out []Checkpoint
	for rows.Next() {
		var cp Checkpoint
		if err := rows.Scan(&cp.RegistryID, &cp.Seq, &cp.TreeSize, &cp.HeadHash, &cp.IssuedAt, &cp.SignedBytes, &cp.Signature,
			&cp.SignerKeyID); err != nil {
			return nil, fmt.Errorf("trust: read checkpoint: %w", err)
		}
		cp.IssuedAt = cp.IssuedAt.UTC()
		out = append(out, cp)
	}
	return out, rows.Err()
}

// LoadCheckpoint reads one checkpoint.
func LoadCheckpoint(ctx context.Context, db DB, registryID string, seq int64) (Checkpoint, error) {
	return readCheckpoint(ctx, db, `WHERE registry_id = $1 AND checkpoint_seq = $2`, registryID, seq)
}

func readCheckpoint(ctx context.Context, db DB, where string, args ...any) (Checkpoint, error) {
	var cp Checkpoint
	err := db.QueryRow(ctx, `
		SELECT registry_id, checkpoint_seq, tree_size, head_hash, issued_at, signed_bytes, signature, signer_key_id
		  FROM registry_checkpoints `+where, args...).Scan(
		&cp.RegistryID, &cp.Seq, &cp.TreeSize, &cp.HeadHash, &cp.IssuedAt, &cp.SignedBytes, &cp.Signature, &cp.SignerKeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fsm.NotFound("no such registry checkpoint")
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("trust: read checkpoint: %w", err)
	}
	cp.IssuedAt = cp.IssuedAt.UTC()
	return cp, nil
}
