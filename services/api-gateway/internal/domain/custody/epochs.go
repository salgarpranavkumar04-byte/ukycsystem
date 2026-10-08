package custody

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
)

// The epoch job (P2.9, R-18).
//
// Three steps per owner and purpose, each safe to repeat and to interrupt:
//
//  1. Turn the epoch when the current one is older than Length.
//  2. Rewrap live data keys still under an older version — the key changes,
//     no ciphertext under it does.
//  3. Retire a version once nothing live is wrapped under it and BackupWindow
//     has passed since it drained, so every backup that could hold one of its
//     wraps has aged out first. Retiring earlier would make a restored backup
//     unreadable for live data; never retiring is R-18.
//
// The bound this gives: a destroyed data key is unrecoverable from any copy
// within Length + BackupWindow, plus however long the rewrap takes to drain.

// EpochDB is what the job reads and writes.
type EpochDB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Provider is the custody boundary the job needs: rewrap, and epochs.
type Provider interface {
	keyprovider.KeyProvider
	keyprovider.EpochKeys
}

// Epochs runs the epoch schedule.
type Epochs struct {
	db   EpochDB
	keys Provider
	// Length is how long one KEK version is current.
	Length time.Duration
	// BackupWindow is how long the longest-kept backup or WAL archive lives.
	BackupWindow time.Duration
	// Batch bounds the rewraps of one run per owner and purpose.
	Batch int
	now   func() time.Time
}

// Defaults: a monthly epoch, and a backup window a little over a month.
const (
	DefaultEpochLength  = 30 * 24 * time.Hour
	DefaultBackupWindow = 35 * 24 * time.Hour
)

// NewEpochs builds the job. A provider without epochs is refused at start
// rather than discovered when the first epoch is due.
func NewEpochs(db EpochDB, keys keyprovider.KeyProvider, length, backupWindow time.Duration) (*Epochs, error) {
	if db == nil || keys == nil {
		return nil, errors.New("custody: the epoch job needs a database and a key provider")
	}
	p, ok := keys.(Provider)
	if !ok {
		return nil, errors.New("custody: this key provider cannot rotate or retire KEK versions")
	}
	if length <= 0 {
		length = DefaultEpochLength
	}
	if backupWindow <= 0 {
		backupWindow = DefaultBackupWindow
	}
	return &Epochs{db: db, keys: p, Length: length, BackupWindow: backupWindow, Batch: 500, now: time.Now}, nil
}

type ownerPurpose struct {
	owner   uuid.UUID
	purpose keyprovider.KEKPurpose
}

// Run is one pass over every owner and purpose with keys. It returns how many
// things it changed: epochs turned, keys rewrapped, versions retired.
func (e *Epochs) Run(ctx context.Context) (int, error) {
	pairs, err := e.pairs(ctx)
	if err != nil {
		return 0, err
	}
	var (
		moved  int
		failed error
	)
	for _, p := range pairs {
		n, err := e.runOne(ctx, p)
		moved += n
		if err != nil && failed == nil {
			// One owner's failure is not another's: the rest still turn.
			failed = fmt.Errorf("custody: epochs for %s/%s: %w", p.owner, p.purpose, err)
		}
	}
	return moved, failed
}

func (e *Epochs) pairs(ctx context.Context) ([]ownerPurpose, error) {
	rows, err := e.db.Query(ctx, `
		SELECT DISTINCT owner_institution_id, purpose FROM wrapped_deks WHERE destroyed_at IS NULL
		UNION
		SELECT owner_institution_id, purpose FROM kek_epochs WHERE retired_at IS NULL
		ORDER BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("custody: list key owners: %w", err)
	}
	defer rows.Close()
	var out []ownerPurpose
	for rows.Next() {
		var p ownerPurpose
		var purpose string
		if err := rows.Scan(&p.owner, &purpose); err != nil {
			return nil, err
		}
		p.purpose = keyprovider.KEKPurpose(purpose)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (e *Epochs) runOne(ctx context.Context, p ownerPurpose) (int, error) {
	moved := 0
	owner := p.owner.String()
	_, current, err := e.keys.CurrentKEK(ctx, owner, p.purpose)
	if err != nil {
		return 0, err
	}
	started, err := e.record(ctx, p, current)
	if err != nil {
		return 0, err
	}

	// 1. Turn the epoch.
	if e.now().Sub(started) >= e.Length {
		next, err := e.keys.RotateKEK(ctx, owner, p.purpose)
		if err != nil {
			return moved, fmt.Errorf("rotate: %w", err)
		}
		if _, err := e.record(ctx, p, next); err != nil {
			return moved, err
		}
		current = next
		moved++
	}

	// 2. Rewrap what is still under an older version.
	n, err := e.rewrap(ctx, p, current)
	moved += n
	if err != nil {
		return moved, err
	}

	// 3. Mark drained versions, and retire those past the backup window.
	n, err = e.retire(ctx, p, current)
	return moved + n, err
}

// record makes sure a version has its epoch row, and returns when it started.
func (e *Epochs) record(ctx context.Context, p ownerPurpose, version int) (time.Time, error) {
	if _, err := e.db.Exec(ctx, `
		INSERT INTO kek_epochs (owner_institution_id, purpose, kek_version, started_at)
		VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.owner, string(p.purpose), version, e.now()); err != nil {
		return time.Time{}, fmt.Errorf("record epoch: %w", err)
	}
	var started time.Time
	err := e.db.QueryRow(ctx, `
		SELECT started_at FROM kek_epochs WHERE owner_institution_id = $1 AND purpose = $2 AND kek_version = $3`,
		p.owner, string(p.purpose), version).Scan(&started)
	if err != nil {
		return time.Time{}, fmt.Errorf("read epoch: %w", err)
	}
	return started, nil
}

func (e *Epochs) rewrap(ctx context.Context, p ownerPurpose, current int) (int, error) {
	rows, err := e.db.Query(ctx, `
		SELECT dek_id, kek_id, kek_version, wrap_nonce, wrapped_key FROM wrapped_deks
		 WHERE owner_institution_id = $1 AND purpose = $2 AND kek_version < $3 AND destroyed_at IS NULL
		 ORDER BY kek_version, dek_id LIMIT $4`, p.owner, string(p.purpose), current, e.Batch)
	if err != nil {
		return 0, fmt.Errorf("list keys to rewrap: %w", err)
	}
	var stale []keyprovider.WrappedDEK
	for rows.Next() {
		w := keyprovider.WrappedDEK{OwnerInstitutionID: p.owner.String(), Purpose: p.purpose}
		if err := rows.Scan(&w.DEKID, &w.KEKID, &w.KEKVersion, &w.WrapNonce, &w.WrappedKey); err != nil {
			rows.Close()
			return 0, err
		}
		stale = append(stale, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	moved := 0
	for _, w := range stale {
		next, err := e.keys.RewrapDEK(ctx, w)
		if err != nil {
			return moved, fmt.Errorf("rewrap %s: %w", w.DEKID, err)
		}
		// Conditional on the version read: a key destroyed meanwhile stays
		// destroyed, and one another instance rewrapped is not written twice.
		tag, err := e.db.Exec(ctx, `
			UPDATE wrapped_deks SET kek_id = $1, kek_version = $2, wrap_nonce = $3, wrapped_key = $4
			 WHERE dek_id = $5 AND kek_version = $6 AND destroyed_at IS NULL`,
			next.KEKID, next.KEKVersion, next.WrapNonce, next.WrappedKey, w.DEKID, w.KEKVersion)
		if err != nil {
			return moved, fmt.Errorf("store rewrapped %s: %w", w.DEKID, err)
		}
		if tag.RowsAffected() == 1 {
			moved++
		}
	}
	return moved, nil
}

func (e *Epochs) retire(ctx context.Context, p ownerPurpose, current int) (int, error) {
	// A version below every live key's is drained.
	var oldestLive *int
	if err := e.db.QueryRow(ctx, `
		SELECT min(kek_version) FROM wrapped_deks
		 WHERE owner_institution_id = $1 AND purpose = $2 AND destroyed_at IS NULL`,
		p.owner, string(p.purpose)).Scan(&oldestLive); err != nil {
		return 0, fmt.Errorf("find the oldest live version: %w", err)
	}
	floor := current
	if oldestLive != nil && *oldestLive < floor {
		floor = *oldestLive
	}
	if _, err := e.db.Exec(ctx, `
		UPDATE kek_epochs SET drained_at = $4
		 WHERE owner_institution_id = $1 AND purpose = $2 AND kek_version < $3 AND drained_at IS NULL`,
		p.owner, string(p.purpose), floor, e.now()); err != nil {
		return 0, fmt.Errorf("mark drained versions: %w", err)
	}

	// The highest version whose backups have all aged out bounds the retirement.
	var below *int
	if err := e.db.QueryRow(ctx, `
		SELECT max(kek_version) + 1 FROM kek_epochs
		 WHERE owner_institution_id = $1 AND purpose = $2 AND retired_at IS NULL
		   AND drained_at IS NOT NULL AND drained_at <= $3`,
		p.owner, string(p.purpose), e.now().Add(-e.BackupWindow)).Scan(&below); err != nil {
		return 0, fmt.Errorf("find versions to retire: %w", err)
	}
	if below == nil || *below > current {
		return 0, nil
	}
	if err := e.keys.RetireKEKVersionsBelow(ctx, p.owner.String(), p.purpose, *below); err != nil {
		return 0, fmt.Errorf("retire: %w", err)
	}
	tag, err := e.db.Exec(ctx, `
		UPDATE kek_epochs SET retired_at = $4
		 WHERE owner_institution_id = $1 AND purpose = $2 AND kek_version < $3 AND retired_at IS NULL`,
		p.owner, string(p.purpose), *below, e.now())
	if err != nil {
		return 0, fmt.Errorf("record retirement: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
