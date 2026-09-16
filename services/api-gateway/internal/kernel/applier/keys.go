package applier

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// Purpose separates the keys used for different digests. Two digests computed
// under one key would let a payload be moved from one surface to another
// without the digest changing.
type Purpose string

const (
	// PurposeEvent keys domain_events.payload_hmac.
	PurposeEvent Purpose = "event"
	// PurposeAudit keys audit_records.payload_hmac.
	PurposeAudit Purpose = "audit"
)

// Keys supplies the keyed digests the event and audit rows carry.
//
// Deliberately the smallest interface that lets the applier be written now:
// story P1.2/S5 introduces the full KeyProvider (versioning, rotation, rewrap,
// purpose-of-use authorisation) and supplies an implementation of this
// interface, without the applier changing. Nothing here reads a key from disk —
// that stays the key provider's job alone (ADR-010).
type Keys interface {
	// HMAC returns the keyed digest of canonical bytes and the version of the
	// key that produced it, so a later rotation stays verifiable.
	HMAC(p Purpose, canonical []byte) (digest []byte, version int, err error)
}

// StaticKeys is a single-version in-memory implementation for development and
// tests. It never touches the filesystem; callers pass the material in.
type StaticKeys struct {
	keys    map[Purpose][]byte
	version int
}

// NewStaticKeys builds a Keys from material the caller already holds. It fails
// rather than defaulting, so a missing key is a start-up error and never a
// silently unkeyed digest.
func NewStaticKeys(version int, material map[Purpose][]byte) (*StaticKeys, error) {
	if version <= 0 {
		return nil, fmt.Errorf("applier: key version must be positive, got %d", version)
	}
	keys := make(map[Purpose][]byte, len(material))
	for _, p := range []Purpose{PurposeEvent, PurposeAudit} {
		k, ok := material[p]
		if !ok || len(k) == 0 {
			return nil, fmt.Errorf("applier: no %s key supplied", p)
		}
		if len(k) < 32 {
			return nil, fmt.Errorf("applier: %s key is %d bytes; HMAC-SHA-256 keys must be at least 32", p, len(k))
		}
		keys[p] = append([]byte(nil), k...)
	}
	return &StaticKeys{keys: keys, version: version}, nil
}

// HMAC implements Keys.
func (s *StaticKeys) HMAC(p Purpose, canonical []byte) ([]byte, int, error) {
	key, ok := s.keys[p]
	if !ok {
		return nil, 0, fmt.Errorf("applier: no key for purpose %q", p)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("ukyc/" + p + "-payload/v1"))
	m.Write(canonical)
	return m.Sum(nil), s.version, nil
}
