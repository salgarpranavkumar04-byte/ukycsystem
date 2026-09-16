// Package commit produces per-claim commitments for selective disclosure.
//
// A credential carries a commitment to each claim rather than the claim itself.
// The holder can later reveal one claim and its salt, and a verifier can check
// that it matches the commitment the issuer signed — without the issuer's
// signature ever having covered the value in the clear, and without revealing
// the claims that were not disclosed (backlog P1.2/S8).
//
// # Why every claim gets its own salt
//
// Claim values have very little entropy. A commitment to a date of birth is a
// hash over roughly thirty thousand possibilities; to a gender, two; to a
// postcode, a few hundred thousand. A plain hash of any of those is recoverable
// by enumeration in well under a second, which would make an "undisclosed"
// claim readable by anyone holding the credential.
//
// A 128-bit random salt per claim closes that, and being per-claim matters as
// much as being random: one salt shared across a credential would mean that
// disclosing any single claim hands over the salt, and every other commitment
// becomes enumerable again.
package commit

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// SaltSize is 128 bits.
const SaltSize = 16

// Size is the commitment length.
const Size = sha256.Size

// domain separates these digests from every other SHA-256 in the system.
const domain = "ukyc-claim-v1"

// Commitment is what the credential carries.
type Commitment struct {
	// Name is the claim's name, carried in the clear: which claims exist is not
	// the secret, their values are.
	Name string
	// Digest is the commitment itself.
	Digest []byte
}

// Disclosure is what a holder reveals to open one commitment.
type Disclosure struct {
	Name  string
	Value any
	Salt  []byte
}

var (
	// ErrMismatch means a disclosure does not open its commitment.
	ErrMismatch = errors.New("commit: the disclosed claim does not match its commitment")
)

// NewSalt returns a fresh per-claim salt.
func NewSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("commit: read entropy for a salt: %w", err)
	}
	return salt, nil
}

// Commit computes the commitment for one claim:
//
//	SHA-256(domain ‖ 0x00 ‖ salt ‖ JCS([name, value]))
//
// The name and value are canonicalised together as a two-element array, so a
// value cannot be moved to another claim name and still open the same
// commitment.
func Commit(name string, value any, salt []byte) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("commit: a claim name is required")
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("commit: salt is %d bytes, want %d", len(salt), SaltSize)
	}
	if value == nil {
		// A nil value would canonicalise to null, which the strict profile
		// rejects anyway; saying so here names the claim.
		return nil, fmt.Errorf("commit: claim %q has no value", name)
	}

	canonical, err := canonjson.Marshal([]any{name, value})
	if err != nil {
		return nil, fmt.Errorf("commit: canonicalise claim %q: %w", name, err)
	}

	h := sha256.New()
	h.Write([]byte(domain))
	// A zero byte between the domain tag and the salt, so no salt can be chosen
	// to make one input look like another with a different domain.
	h.Write([]byte{0x00})
	h.Write(salt)
	h.Write(canonical)
	return h.Sum(nil), nil
}

// New commits to a claim with a fresh salt, returning both.
func New(name string, value any) (Commitment, []byte, error) {
	salt, err := NewSalt()
	if err != nil {
		return Commitment{}, nil, err
	}
	digest, err := Commit(name, value, salt)
	if err != nil {
		return Commitment{}, nil, err
	}
	return Commitment{Name: name, Digest: digest}, salt, nil
}

// Verify checks a disclosure against a commitment, in constant time.
func Verify(c Commitment, d Disclosure) error {
	if c.Name != d.Name {
		return fmt.Errorf("%w: disclosure is for %q, commitment is for %q", ErrMismatch, d.Name, c.Name)
	}
	if len(c.Digest) != Size {
		return fmt.Errorf("commit: commitment is %d bytes, want %d", len(c.Digest), Size)
	}

	computed, err := Commit(d.Name, d.Value, d.Salt)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(computed, c.Digest) != 1 {
		return ErrMismatch
	}
	return nil
}

// Set commits to several claims at once, returning the commitments and the
// salts the holder must keep.
//
// Salts are returned keyed by claim name so that the caller stores each one
// with its claim; collapsing them into a single value per credential would undo
// the per-claim property this package exists for.
func Set(claims map[string]any) ([]Commitment, map[string][]byte, error) {
	commitments := make([]Commitment, 0, len(claims))
	salts := make(map[string][]byte, len(claims))

	for name, value := range claims {
		c, salt, err := New(name, value)
		if err != nil {
			return nil, nil, err
		}
		commitments = append(commitments, c)
		salts[name] = salt
	}

	// Sorted, so a credential's commitment list is deterministic and its
	// canonical form does not depend on Go's map iteration order.
	sortCommitments(commitments)
	return commitments, salts, nil
}

func sortCommitments(cs []Commitment) {
	for i := 1; i < len(cs); i++ {
		for j := i; j > 0 && cs[j].Name < cs[j-1].Name; j-- {
			cs[j], cs[j-1] = cs[j-1], cs[j]
		}
	}
}

// EncodeSalt renders a salt for transport, base64url without padding.
func EncodeSalt(salt []byte) string { return base64.RawURLEncoding.EncodeToString(salt) }

// DecodeSalt reads a transported salt.
func DecodeSalt(s string) ([]byte, error) {
	salt, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("commit: salt is not base64url: %w", err)
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("commit: salt is %d bytes, want %d", len(salt), SaltSize)
	}
	return salt, nil
}

// EncodeDigest renders a commitment for transport.
func EncodeDigest(d []byte) string { return base64.RawURLEncoding.EncodeToString(d) }
