// Package digest produces keyed digests over canonical bytes.
//
// Everything here is HMAC-SHA-256 rather than a bare hash, for one reason: the
// values being digested have low entropy. A plain SHA-256 of a date of birth,
// a document number or an event payload drawn from a small set of shapes can be
// brute-forced back to its input in seconds. A keyed digest cannot, as long as
// the key stays out of the same database as the digests
// (docs/phase-1/11-events-audit-data-model-cache.md §31.1, backlog P1.2/S9).
//
// Two uses:
//
//   - Payload digests. domain_events and audit_records store the digest of a
//     payload instead of the payload, so the audit trail holds no personal data
//     and still proves what it covered.
//   - Lookup indexes. An institution can find its own customer by an attribute
//     without storing that attribute in the clear. The index is scoped to the
//     institution, so two institutions computing an index over the same person
//     get different values and cannot join their tables on it. That scoping is
//     the difference between a private index and a cross-bank correlation key.
package digest

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Size is the digest length.
const Size = sha256.Size

// MinKeySize is the shortest key accepted. A key shorter than the digest it
// produces adds nothing over a bare hash.
const MinKeySize = 32

// Purposes for payload digests. Separate keys, so a payload cannot be moved
// from one surface to another with its digest intact.
const (
	PurposeEvent = "event"
	PurposeAudit = "audit"
	PurposeIndex = "index"
	// PurposeScoring keys the scoring input hash (§27.4): the inputs are a
	// handful of small integers and enums, which a bare hash would give away.
	PurposeScoring = "scoring"
)

// Purposes lists the purposes a keyring must carry, sorted.
func Purposes() []string {
	out := []string{PurposeAudit, PurposeEvent, PurposeIndex, PurposeScoring}
	sort.Strings(out)
	return out
}

// Keyring holds one key per purpose at a given version.
//
// Versioned because a key will eventually be rotated, and every stored digest
// has to record which key produced it or it becomes unverifiable the moment the
// key changes.
type Keyring struct {
	version int
	keys    map[string][]byte
}

// NewKeyring builds a keyring from material the caller already holds.
//
// It takes bytes rather than a path: reading key material from storage belongs
// to internal/crypto/keyprovider alone (ADR-010, enforced by depguard).
func NewKeyring(version int, material map[string][]byte) (*Keyring, error) {
	if version <= 0 {
		return nil, fmt.Errorf("digest: key version must be positive, got %d", version)
	}

	keys := make(map[string][]byte, len(material))
	for _, purpose := range Purposes() {
		k, ok := material[purpose]
		if !ok || len(k) == 0 {
			return nil, fmt.Errorf("digest: no %s key supplied", purpose)
		}
		if len(k) < MinKeySize {
			return nil, fmt.Errorf("digest: %s key is %d bytes; HMAC-SHA-256 keys must be at least %d",
				purpose, len(k), MinKeySize)
		}
		keys[purpose] = append([]byte(nil), k...)
	}

	// Two purposes sharing a key would let a digest computed for one be
	// presented as the other's.
	for i, a := range Purposes() {
		for _, b := range Purposes()[i+1:] {
			if hmac.Equal(keys[a], keys[b]) {
				return nil, fmt.Errorf("digest: the %s and %s keys are identical", a, b)
			}
		}
	}

	return &Keyring{version: version, keys: keys}, nil
}

// Version is the version of the keys in this keyring.
func (k *Keyring) Version() int { return k.version }

// HMAC returns the keyed digest of canonical bytes, and the key version that
// produced it.
//
// The purpose is mixed into the digest as well as selecting the key, so that
// even a misconfiguration that gave two purposes the same key would not make
// their digests interchangeable.
func (k *Keyring) HMAC(purpose string, data []byte) ([]byte, int, error) {
	key, ok := k.keys[purpose]
	if !ok {
		return nil, 0, fmt.Errorf("digest: no key for purpose %q", purpose)
	}

	m := hmac.New(sha256.New, key)
	m.Write([]byte("ukyc/" + purpose + "-payload/v1"))
	m.Write(data)
	return m.Sum(nil), k.version, nil
}

// Index computes an institution-scoped lookup value for an attribute.
//
// Scoping to the institution is the whole point. Without it, two banks
// computing an index over the same passport number would get the same value and
// could join their customer tables on it — a cross-institution correlation key,
// created by accident, exactly the thing this architecture exists to avoid
// (docs/phase-1/02-identity-blocks-and-reliance-graph.md).
//
// The value is normalised by the caller before it arrives: this function
// digests what it is given and makes no assumptions about case, spacing or
// formatting.
func (k *Keyring) Index(institutionID, attribute string, value []byte) ([]byte, int, error) {
	if strings.TrimSpace(institutionID) == "" {
		return nil, 0, errors.New("digest: an index must be scoped to an institution")
	}
	if strings.TrimSpace(attribute) == "" {
		return nil, 0, errors.New("digest: an index needs an attribute name")
	}
	if len(value) == 0 {
		return nil, 0, errors.New("digest: an index needs a value")
	}

	key := k.keys[PurposeIndex]
	m := hmac.New(sha256.New, key)
	m.Write([]byte("ukyc/index/v1"))
	// Length-prefixed, so that institution "ab" with attribute "c" cannot
	// collide with institution "a" and attribute "bc".
	writeField(m, []byte(institutionID))
	writeField(m, []byte(attribute))
	writeField(m, value)
	return m.Sum(nil), k.version, nil
}

func writeField(w interface{ Write([]byte) (int, error) }, b []byte) {
	var n [8]byte
	for i := range 8 {
		n[7-i] = byte(len(b) >> (8 * i))
	}
	_, _ = w.Write(n[:])
	_, _ = w.Write(b)
}

// Equal compares two digests in constant time.
func Equal(a, b []byte) bool { return hmac.Equal(a, b) }
