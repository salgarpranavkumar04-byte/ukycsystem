package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DB is the part of a pgx pool the store needs.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Store authenticates presented keys against api_principals.
type Store struct {
	db DB
}

// NewStore builds a Store.
func NewStore(db DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("auth: database is required")
	}
	return &Store{db: db}, nil
}

// Authenticate verifies a presented key and returns its principal.
//
// Every failure returns the same sentinel to the caller's eye: which of the
// four possible reasons applied is a fact about the key, and telling an
// attacker whether a prefix exists is a probing oracle. The reason is wrapped
// for the log, not for the response.
func (s *Store) Authenticate(ctx context.Context, presented string) (Principal, error) {
	parsed, err := ParseKey(presented)
	if err != nil {
		return Principal{}, err
	}

	const q = `
		SELECT p.principal_id, p.tenant_id, p.label, p.roles, p.key_hash,
		       p.status, p.expires_at,
		       i.institution_id, i.can_issue, i.can_rely, i.environment
		  FROM api_principals p
		  LEFT JOIN institutions i ON i.tenant_id = p.tenant_id
		 WHERE p.key_prefix = $1`

	var (
		principal     Principal
		roles         []string
		storedHash    string
		status        string
		expiresAt     *time.Time
		institutionID *uuid.UUID
		canIssue      *bool
		canRely       *bool
		environment   *string
	)

	switch err := s.db.QueryRow(ctx, q, parsed.Prefix).Scan(
		&principal.ID, &principal.TenantID, &principal.Label, &roles, &storedHash,
		&status, &expiresAt, &institutionID, &canIssue, &canRely, &environment,
	); {
	case errors.Is(err, pgx.ErrNoRows):
		// Still spend the cost of a verification, so a request for an unknown
		// prefix does not return measurably faster than one for a known prefix
		// with a wrong secret.
		_ = VerifySecret(decoyHash, parsed.secret)
		return Principal{}, ErrUnknownKey
	case err != nil:
		return Principal{}, fmt.Errorf("auth: look up principal: %w", err)
	}

	if err := VerifySecret(storedHash, parsed.secret); err != nil {
		return Principal{}, err
	}

	// Verify the secret before any status check: doing it the other way round
	// would let someone learn that a prefix exists and is revoked without ever
	// holding the key.
	if status != "ACTIVE" && status != "ROTATING" {
		return Principal{}, fmt.Errorf("%w: status %s", ErrKeyNotActive, status)
	}
	if expiresAt != nil && expiresAt.Before(time.Now()) {
		return Principal{}, fmt.Errorf("%w: expired", ErrKeyNotActive)
	}
	if environment != nil && *environment != parsed.Environment {
		// A production key must not authenticate against a dev deployment, and
		// the reverse would be worse.
		return Principal{}, fmt.Errorf("%w: wrong environment", ErrKeyNotActive)
	}

	principal.Roles = make([]Role, 0, len(roles))
	for _, r := range roles {
		principal.Roles = append(principal.Roles, Role(r))
	}
	principal.InstitutionID = institutionID
	if canIssue != nil {
		principal.CanIssue = *canIssue
	}
	if canRely != nil {
		principal.CanRely = *canRely
	}
	return principal, nil
}

// decoyHash is a real Argon2id hash of a value nothing knows, so the
// unknown-prefix path costs the same as the wrong-secret path. Built at
// start-up rather than written out, because a hand-written constant that fails
// to parse would silently make the decoy free and reopen the timing channel.
var decoyHash = func() string {
	secret := make([]byte, secretBytes)
	if _, err := rand.Read(secret); err != nil {
		panic(fmt.Sprintf("auth: cannot build decoy hash: %v", err))
	}
	h, err := HashSecret(string(secret))
	if err != nil {
		panic(fmt.Sprintf("auth: cannot build decoy hash: %v", err))
	}
	return h
}()

// TouchLastUsed records that a key was used. Best-effort: a failure here must
// never fail an authenticated request.
func (s *Store) TouchLastUsed(ctx context.Context, principalID uuid.UUID) error {
	const q = `UPDATE api_principals SET last_used_at = now() WHERE principal_id = $1`
	if _, err := s.db.Exec(ctx, q, principalID); err != nil {
		return fmt.Errorf("auth: record key use: %w", err)
	}
	return nil
}
