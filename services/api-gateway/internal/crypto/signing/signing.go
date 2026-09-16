// Package signing produces and verifies detached Ed25519 signatures over
// domain-separated, canonical JSON.
//
// Every signature in the system is over the JCS bytes of one shape
// (docs/phase-1/06-signatures-trust-registry-keys.md §20.1):
//
//	{"ctx": "...", "hdr": {"typ", "issuer_institution_id", "key_id", "alg"}, "payload": {...}}
//
// Two properties come from that shape and matter more than the algorithm:
//
//   - ctx is a domain-separation tag, so a signature made over a status list
//     cannot be presented as a credential. Contexts are bound to key purposes in
//     contexts.go, and a key may sign only its own.
//   - hdr is *inside* the signed bytes, so key_id, issuer and typ cannot be
//     swapped after the fact. A signature that says it was made by one key
//     cannot be re-labelled as another's.
//
// # alg is not taken from the artefact
//
// hdr.alg says which algorithm the signer claims to have used. A verifier
// never acts on that claim: it reads the algorithm from the trust registry's
// record for key_id and rejects the artefact if the two disagree. Trusting the
// artefact's own alg is how algorithm-substitution attacks work. Verify takes
// the registry's algorithm as a parameter for exactly this reason.
package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// Algorithm names a signature algorithm as recorded in the trust registry.
type Algorithm string

// Ed25519 is the only algorithm Phase 1 allows. ECDSA P-256 can be added for
// HSM compatibility without changing the artefact shape, because the algorithm
// is a property of the key record rather than of the artefact.
const Ed25519 Algorithm = "Ed25519"

// allowed is the verifier's algorithm allowlist (§20.1).
var allowed = map[Algorithm]struct{}{Ed25519: {}}

// Allowed reports whether an algorithm is in the verifier allowlist.
func (a Algorithm) Allowed() bool {
	_, ok := allowed[a]
	return ok
}

// Header travels inside the signed bytes.
type Header struct {
	// Typ is the artefact type, e.g. "PortableCredential".
	Typ string `json:"typ"`
	// IssuerInstitutionID is the institution the signature speaks for. Platform
	// keys leave it empty.
	IssuerInstitutionID string `json:"issuer_institution_id,omitempty"`
	// KeyID identifies the signing key in the trust registry.
	KeyID string `json:"key_id"`
	// Alg is the signer's claim. A verifier compares it with the registry and
	// never substitutes it.
	Alg Algorithm `json:"alg"`
}

// Object is what gets canonicalised and signed.
type Object struct {
	Ctx     Context         `json:"ctx"`
	Hdr     Header          `json:"hdr"`
	Payload json.RawMessage `json:"payload"`
}

// Signature is a detached signature and what it was made with.
type Signature struct {
	// Bytes is the raw Ed25519 signature.
	Bytes []byte
	// SignedBytes is the canonical signing object the signature covers. A
	// verifier must check the signature against these exact bytes, not against
	// a re-serialisation of a parsed artefact.
	SignedBytes []byte
	// KeyID and Ctx repeat what is inside SignedBytes, for callers that need
	// them without parsing.
	KeyID string
	Ctx   Context
}

// Digest is the SHA-256 of the signed bytes. Transparency receipts attest to
// this value, so it is derived here rather than recomputed at each call site.
func (s Signature) Digest() [sha256.Size]byte {
	return sha256.Sum256(s.SignedBytes)
}

var (
	// ErrContextNotAllowed means the key's purpose may not sign this context.
	ErrContextNotAllowed = errors.New("signing: this purpose may not sign this context")
	// ErrAlgorithmMismatch means the artefact's claimed algorithm is not the
	// one the registry records for the key.
	ErrAlgorithmMismatch = errors.New("signing: the artefact's algorithm is not the key's algorithm")
	// ErrNotCanonical means the bytes presented are not their own canonical form.
	ErrNotCanonical = errors.New("signing: the signing object is not in canonical form")
	// ErrBadSignature means the signature does not verify.
	ErrBadSignature = errors.New("signing: the signature does not verify")
)

// Build assembles the canonical signing-object bytes.
//
// Exposed separately from Sign because the signing agent receives these bytes
// over the wire and must re-canonicalise and byte-compare them before signing;
// it never rebuilds the object from parsed parts (§20.3).
func Build(ctx Context, hdr Header, payload any) ([]byte, error) {
	if strings.TrimSpace(string(ctx)) == "" {
		return nil, errors.New("signing: a context is required")
	}
	if strings.TrimSpace(hdr.Typ) == "" {
		return nil, errors.New("signing: a header type is required")
	}
	if strings.TrimSpace(hdr.KeyID) == "" {
		return nil, errors.New("signing: a key id is required")
	}
	if hdr.Alg == "" {
		return nil, errors.New("signing: a header algorithm is required")
	}
	if payload == nil {
		return nil, errors.New("signing: a payload is required")
	}

	// The payload is canonicalised first so that a payload the strict profile
	// rejects fails here, naming the payload, rather than deep inside the
	// assembled object.
	payloadBytes, err := canonjson.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("signing: canonicalise payload: %w", err)
	}

	return canonjson.Marshal(Object{Ctx: ctx, Hdr: hdr, Payload: payloadBytes})
}

// Signer produces signatures. Implemented in-process for platform keys and by
// the per-institution signing agent for institution keys, which is why callers
// depend on this rather than on ed25519 directly.
type Signer interface {
	// Sign returns a detached signature over exactly the bytes given.
	Sign(signedBytes []byte) ([]byte, error)
	// KeyID identifies the key in the trust registry.
	KeyID() string
	// Purpose is what the key is for.
	Purpose() Purpose
	// Algorithm is the key's algorithm.
	Algorithm() Algorithm
}

// Sign builds the signing object and signs it.
//
// The purpose check happens here as well as in the agent, because an in-process
// platform key has no agent in front of it. A key that could sign any context
// is a signing oracle.
func Sign(s Signer, ctx Context, hdr Header, payload any) (Signature, error) {
	if s == nil {
		return Signature{}, errors.New("signing: a signer is required")
	}
	if !s.Purpose().Allows(ctx) {
		return Signature{}, fmt.Errorf("%w: purpose %q may sign %v, not %q",
			ErrContextNotAllowed, s.Purpose(), s.Purpose().Contexts(), ctx)
	}

	// The header's algorithm and key id describe the key that actually signs,
	// so they come from the signer rather than from the caller. A caller that
	// disagrees is a bug, not a preference.
	hdr.KeyID = s.KeyID()
	hdr.Alg = s.Algorithm()

	signedBytes, err := Build(ctx, hdr, payload)
	if err != nil {
		return Signature{}, err
	}

	sig, err := s.Sign(signedBytes)
	if err != nil {
		return Signature{}, fmt.Errorf("signing: sign: %w", err)
	}

	return Signature{Bytes: sig, SignedBytes: signedBytes, KeyID: s.KeyID(), Ctx: ctx}, nil
}

// Key is the public half of a signing key, as the trust registry records it.
type Key struct {
	KeyID     string
	Purpose   Purpose
	Algorithm Algorithm
	Public    ed25519.PublicKey
}

// Verify checks a detached signature over signed bytes received from elsewhere.
//
// The order matters. Canonical form and the header are checked before the
// signature, because a signature that verifies over bytes nobody agrees on
// proves nothing; and the registry's algorithm is checked against the
// artefact's claim, never adopted from it.
func Verify(key Key, expectedCtx Context, signedBytes, signature []byte) (Object, error) {
	var zero Object

	if len(signedBytes) == 0 || len(signature) == 0 {
		return zero, errors.New("signing: signed bytes and a signature are both required")
	}

	// V1: the bytes must be their own canonical form. Signing one encoding and
	// presenting another is the attack this rules out.
	canonical, err := canonjson.Canonicalize(signedBytes)
	if err != nil {
		return zero, fmt.Errorf("%w: %s", ErrNotCanonical, err)
	}
	if !bytes.Equal(canonical, signedBytes) {
		return zero, ErrNotCanonical
	}

	var obj Object
	if err := json.Unmarshal(signedBytes, &obj); err != nil {
		return zero, fmt.Errorf("signing: read signing object: %w", err)
	}

	// V2: the context must be the one the caller is verifying, so a signature
	// cannot be lifted from another artefact.
	if obj.Ctx != expectedCtx {
		return zero, fmt.Errorf("signing: context is %q, expected %q", obj.Ctx, expectedCtx)
	}

	// V5: the key's purpose must permit this context, and the registry's
	// algorithm must be the one the artefact claims.
	if !key.Purpose.Allows(obj.Ctx) {
		return zero, fmt.Errorf("%w: key %s has purpose %q", ErrContextNotAllowed, key.KeyID, key.Purpose)
	}
	if !key.Algorithm.Allowed() {
		return zero, fmt.Errorf("signing: algorithm %q is not in the verifier allowlist", key.Algorithm)
	}
	if obj.Hdr.Alg != key.Algorithm {
		return zero, fmt.Errorf("%w: artefact claims %q, registry records %q",
			ErrAlgorithmMismatch, obj.Hdr.Alg, key.Algorithm)
	}
	if obj.Hdr.KeyID != key.KeyID {
		return zero, fmt.Errorf("signing: signed key id %q is not the key being verified (%q)",
			obj.Hdr.KeyID, key.KeyID)
	}

	// V6: and only now, the signature itself.
	if len(key.Public) != ed25519.PublicKeySize {
		return zero, fmt.Errorf("signing: public key is %d bytes, want %d",
			len(key.Public), ed25519.PublicKeySize)
	}
	if len(signature) != ed25519.SignatureSize {
		return zero, fmt.Errorf("%w: signature is %d bytes, want %d",
			ErrBadSignature, len(signature), ed25519.SignatureSize)
	}
	if !ed25519.Verify(key.Public, signedBytes, signature) {
		return zero, ErrBadSignature
	}

	return obj, nil
}

// ---------------------------------------------------------------- local signer

// LocalSigner holds an Ed25519 private key in memory.
//
// For platform keys, tests and development only. Institution signing keys live
// in the per-institution signing agent and are never loaded by the core
// (§20.3, ADR-018).
type LocalSigner struct {
	keyID   string
	purpose Purpose
	private ed25519.PrivateKey
}

// NewLocalSigner wraps a private key.
func NewLocalSigner(keyID string, purpose Purpose, private ed25519.PrivateKey) (*LocalSigner, error) {
	if strings.TrimSpace(keyID) == "" {
		return nil, errors.New("signing: a key id is required")
	}
	if !purpose.Known() {
		return nil, fmt.Errorf("signing: %q is not a known key purpose", purpose)
	}
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signing: private key is %d bytes, want %d",
			len(private), ed25519.PrivateKeySize)
	}
	return &LocalSigner{keyID: keyID, purpose: purpose, private: private}, nil
}

// Sign implements Signer.
func (s *LocalSigner) Sign(signedBytes []byte) ([]byte, error) {
	return ed25519.Sign(s.private, signedBytes), nil
}

// KeyID implements Signer.
func (s *LocalSigner) KeyID() string { return s.keyID }

// Purpose implements Signer.
func (s *LocalSigner) Purpose() Purpose { return s.purpose }

// Algorithm implements Signer.
func (s *LocalSigner) Algorithm() Algorithm { return Ed25519 }

// PublicKey returns the verifying half, as the registry would record it.
func (s *LocalSigner) PublicKey() ed25519.PublicKey {
	return s.private.Public().(ed25519.PublicKey)
}

// RegistryKey returns the key record a verifier would read from the registry.
func (s *LocalSigner) RegistryKey() Key {
	return Key{
		KeyID:     s.keyID,
		Purpose:   s.purpose,
		Algorithm: Ed25519,
		Public:    s.PublicKey(),
	}
}
