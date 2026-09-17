// Package auth authenticates API principals.
//
// A tenant API key is `ukyc_<env>_<prefix>_<secret>`: the prefix is an indexed
// lookup handle and the secret is verified against an Argon2id hash
// (docs/phase-1/08-consent-authorization-revocation.md §24.1).
//
// Why a prefix at all: without one, verifying a key means hashing it against
// every stored principal, which is both slow and a timing oracle. The prefix
// selects exactly one row, and the secret is then verified in constant time.
// The prefix alone grants nothing — it is a public handle, and appears in logs
// where the key itself never does.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

// Role is a capability a principal may hold. The set is closed and mirrored by
// the api_principals_roles_known constraint.
type Role string

const (
	RoleOnboarding  Role = "onboarding"
	RoleReviewer    Role = "reviewer"
	RoleIssuerAdmin Role = "issuer_admin"
	RoleRelier      Role = "relier"
	RoleAuditReader Role = "audit_reader"
	RoleGovernance  Role = "governance"
)

// Roles lists every known role, in the constraint's order.
func Roles() []Role {
	return []Role{RoleOnboarding, RoleReviewer, RoleIssuerAdmin, RoleRelier, RoleAuditReader, RoleGovernance}
}

// Valid reports whether r is a role the system knows.
func (r Role) Valid() bool {
	for _, known := range Roles() {
		if r == known {
			return true
		}
	}
	return false
}

// Principal is an authenticated API client.
type Principal struct {
	ID       uuid.UUID
	TenantID uuid.UUID
	// InstitutionID is the institution this tenant owns, when it has one. The
	// platform tenant has none.
	InstitutionID *uuid.UUID
	Label         string
	Roles         []Role
	// Capabilities come from the institution row, not from the key: being
	// ACTIVE and being trusted to issue are different questions
	// (docs/phase-1/01-overview-scope-principles.md §5.4).
	CanIssue bool
	CanRely  bool
}

// HasRole reports whether the principal holds a role.
func (p Principal) HasRole(r Role) bool {
	for _, held := range p.Roles {
		if held == r {
			return true
		}
	}
	return false
}

// AuditID is the pseudonymous identifier recorded in events and audit records.
// Never the label, which is operator-chosen free text and could name a person.
func (p Principal) AuditID() string { return "prin_" + p.ID.String() }

// Errors returned by parsing and verification. They are deliberately
// indistinguishable to callers: every authentication failure is reported as
// UNAUTHENTICATED, so nothing tells an attacker which half was wrong.
var (
	ErrMalformedKey = errors.New("auth: malformed API key")
	ErrUnknownKey   = errors.New("auth: no such API key")
	ErrKeyNotActive = errors.New("auth: API key is not active")
	ErrBadSecret    = errors.New("auth: API key secret does not match")
)

const (
	keyVendor    = "ukyc"
	prefixBytes  = 8  // 64 bits: enough that prefixes do not collide
	secretBytes  = 32 // 256 bits, per §24.1
	keyPartCount = 4
)

// Argon2id parameters: OWASP's recommended minimum memory for Argon2id
// (19 MiB) over two passes, across four lanes.
//
// Why the minimum rather than something harder. The attack a slow KDF defends
// against is an offline guess at a stolen hash, and the secret here is 256 bits
// from crypto/rand — not guessable at any work factor. The hashing is defence
// in depth against a key that was somehow generated weakly, not the thing
// standing between an attacker and the account.
//
// Meanwhile the cost is paid on the request path, by every request including
// the ones presenting a garbage key, because the unknown-prefix path deliberately
// does the same work. A 64 MiB parameter set turned that into an amplifier: an
// unauthenticated caller could make the gateway allocate 64 MiB and burn 20 ms
// per request. Measured on the development machine, this set costs 5 ms.
//
// The four lanes are what make that difference: dropping to a single lane at the
// same memory measured 16 ms, because the passes no longer run in parallel.
//
// Phase 2 should add a short-lived verification cache keyed by the presented
// key's digest, which removes the per-request cost entirely for a repeat caller
// and is the proper fix; these parameters are what makes the gap survivable
// until then.
const (
	argonTime    uint32 = 2
	argonMemory  uint32 = 19 * 1024 // 19 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16
)

// Key is a freshly minted API key. The secret exists only here and in the
// response that hands it to the operator; the database stores its hash.
type Key struct {
	// Plaintext is the whole key, shown once and never recoverable.
	Plaintext string
	// Prefix is the public lookup handle.
	Prefix string
	// Hash is the encoded Argon2id hash stored in api_principals.key_hash.
	Hash string
}

// GenerateKey mints a key for an environment ("dev", "test", "prod").
func GenerateKey(environment string) (Key, error) {
	if environment == "" {
		return Key{}, errors.New("auth: environment is required")
	}
	if strings.Contains(environment, "_") {
		// The separator. An environment containing one would split the key into
		// the wrong number of parts and read as malformed.
		return Key{}, fmt.Errorf("auth: environment %q may not contain an underscore", environment)
	}

	prefixRaw := make([]byte, prefixBytes)
	if _, err := rand.Read(prefixRaw); err != nil {
		return Key{}, fmt.Errorf("auth: read entropy for key prefix: %w", err)
	}
	secretRaw := make([]byte, secretBytes)
	if _, err := rand.Read(secretRaw); err != nil {
		return Key{}, fmt.Errorf("auth: read entropy for key secret: %w", err)
	}

	prefix := encodeKeyPart(prefixRaw)
	secret := encodeKeyPart(secretRaw)

	hash, err := HashSecret(secret)
	if err != nil {
		return Key{}, err
	}

	return Key{
		Plaintext: strings.Join([]string{keyVendor, environment, prefix, secret}, "_"),
		Prefix:    prefix,
		Hash:      hash,
	}, nil
}

// ParsedKey is the public half of a presented credential.
type ParsedKey struct {
	Environment string
	Prefix      string
	secret      string
}

// ParseKey splits a presented key without verifying it.
func ParseKey(presented string) (ParsedKey, error) {
	parts := strings.Split(presented, "_")
	if len(parts) != keyPartCount || parts[0] != keyVendor {
		return ParsedKey{}, ErrMalformedKey
	}
	for _, p := range parts[1:] {
		if p == "" {
			return ParsedKey{}, ErrMalformedKey
		}
	}
	return ParsedKey{Environment: parts[1], Prefix: parts[2], secret: parts[3]}, nil
}

// HashSecret produces the encoded Argon2id hash stored for a key.
func HashSecret(secret string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: read entropy for salt: %w", err)
	}
	digest := argon2.IDKey([]byte(secret), salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	// PHC-style so the parameters travel with the hash and a later change to
	// them does not invalidate every existing key.
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		encode(salt), encode(digest)), nil
}

// VerifySecret checks a presented secret against a stored hash in constant time.
func VerifySecret(stored, presented string) error {
	params, salt, digest, err := parseHash(stored)
	if err != nil {
		return err
	}

	computed := argon2.IDKey([]byte(presented), salt,
		params.time, params.memory, params.threads, uint32(len(digest)))

	if subtle.ConstantTimeCompare(computed, digest) != 1 {
		return ErrBadSecret
	}
	return nil
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func parseHash(stored string) (argonParams, []byte, []byte, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash is not an argon2id hash")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash has no version: %w", err)
	}
	if version != argon2.Version {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash uses argon2 version %d, this build understands %d",
			version, argon2.Version)
	}

	var p argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash has no parameters: %w", err)
	}

	salt, err := decode(parts[4])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash has a malformed salt: %w", err)
	}
	digest, err := decode(parts[5])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash has a malformed digest: %w", err)
	}
	if len(salt) == 0 || len(digest) == 0 {
		return argonParams{}, nil, nil, fmt.Errorf("auth: stored hash is empty")
	}
	return p, salt, digest, nil
}

// Key parts use base32 rather than base64: base64's URL alphabet includes the
// underscore, which is the separator between a key's fields, so a prefix or
// secret that happened to encode one would split into the wrong number of
// parts. That failure would be intermittent and look like a corrupt key.
//
// The hash's salt and digest keep base64, as PHC strings conventionally do;
// they are separated by "$" and never see this problem.
var keyPartEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func encodeKeyPart(b []byte) string { return keyPartEncoding.EncodeToString(b) }

func encode(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func decode(s string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(s) }
