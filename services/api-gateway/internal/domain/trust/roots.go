package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Root is a pinned trust_root public key (§21.1). Deployments pin one or two,
// for rollover, out of band (TRUST_ROOT_PUBKEYS). Nothing the registry says can
// add a root.
type Root struct {
	KeyID  string
	Public ed25519.PublicKey
}

// ParseRoots reads TRUST_ROOT_PUBKEYS: comma-separated key-id=base64url pairs.
func ParseRoots(s string) ([]Root, error) {
	var roots []Root
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, pub, ok := strings.Cut(part, "=")
		if !ok || strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("trust: %q is not key-id=public-key", part)
		}
		key, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(pub))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trust: root %s: not a base64url Ed25519 public key", id)
		}
		if err := signing.CheckPublicKey(key); err != nil {
			return nil, fmt.Errorf("trust: root %s: %w", id, err)
		}
		roots = append(roots, Root{KeyID: strings.TrimSpace(id), Public: key})
	}
	if len(roots) == 0 {
		return nil, errors.New("trust: no root keys pinned")
	}
	if len(roots) > 2 {
		return nil, errors.New("trust: at most two root keys are pinned (current and next, for rollover)")
	}
	return roots, nil
}

// certifiable are the platform purposes a root certifies (§21.1). Institution
// keys are never root-certified: they are registered by their institution.
var certifiable = map[signing.Purpose]bool{
	signing.PurposeRegistryOps:         true,
	signing.PurposeTrustLog:            true,
	signing.PurposePresentationBinding: true,
}

// Certification is what the offline root signs: a platform key, what it is for,
// and from which log position it may sign. A certification with RevokedFromSeq
// withdraws the key from that position on (a compromised platform key, §21.7).
type Certification struct {
	RegistryID     string `json:"registry_id"`
	CertifiedKeyID string `json:"certified_key_id"`
	Purpose        string `json:"purpose"`
	Alg            string `json:"alg"`
	PublicKey      string `json:"public_key"`
	NotBeforeSeq   int64  `json:"not_before_seq"`
	// NotAfter is an operational bound, enforced when the registry appends. Log
	// positions, not clocks, decide what verifies.
	NotAfter       string `json:"not_after"`
	RevokedFromSeq int64  `json:"revoked_from_seq,omitempty"`
}

// CertificationBody is the ROOT_CERTIFICATION entry body: the certification and
// the root's signature over it.
type CertificationBody struct {
	Certification
	RootKeyID     string `json:"root_key_id"`
	RootSignature string `json:"root_signature"`
}

const headerRootCertification = "RootCertification"

// Validate checks a certification's fields, not its signature.
func (c Certification) Validate() error {
	p := signing.Purpose(c.Purpose)
	key, err := base64.RawURLEncoding.DecodeString(c.PublicKey)
	switch {
	case !ValidRegistryID(c.RegistryID):
		return fmt.Errorf("trust: certification names no valid registry id")
	case strings.TrimSpace(c.CertifiedKeyID) == "":
		return errors.New("trust: a certification names the key it certifies")
	case !certifiable[p]:
		return fmt.Errorf("trust: a root does not certify %q keys", c.Purpose)
	case signing.Algorithm(c.Alg) != signing.Ed25519:
		return fmt.Errorf("trust: algorithm %q is not allowed", c.Alg)
	case err != nil || len(key) != ed25519.PublicKeySize:
		return errors.New("trust: the certified public key is not base64url Ed25519")
	case signing.CheckPublicKey(key) != nil:
		return fmt.Errorf("trust: the certified public key: %w", signing.CheckPublicKey(key))
	case c.NotBeforeSeq < 1:
		return errors.New("trust: not_before_seq starts at 1")
	case c.RevokedFromSeq != 0 && c.RevokedFromSeq < c.NotBeforeSeq:
		return errors.New("trust: a revocation cannot precede the certification it withdraws")
	}
	if _, err := time.Parse(time.RFC3339, c.NotAfter); err != nil {
		return fmt.Errorf("trust: not_after is not an RFC 3339 time: %w", err)
	}
	return nil
}

// SignCertification is the offline root's act: trustctl root certify.
func SignCertification(root signing.Signer, c Certification) (CertificationBody, error) {
	if root.Purpose() != signing.PurposeTrustRoot {
		return CertificationBody{}, fmt.Errorf("trust: a %s key does not certify platform keys", root.Purpose())
	}
	if err := c.Validate(); err != nil {
		return CertificationBody{}, err
	}
	sig, err := signing.Sign(root, signing.CtxRootCertification, signing.Header{Typ: headerRootCertification}, c)
	if err != nil {
		return CertificationBody{}, fmt.Errorf("trust: sign certification: %w", err)
	}
	return CertificationBody{Certification: c, RootKeyID: sig.KeyID, RootSignature: b64(sig.Bytes)}, nil
}

// ErrUncertified means a signature was made by a platform key the pinned roots
// have not certified for that log position.
var ErrUncertified = errors.New("trust: the key is not root-certified for this log position")

// VerifyCertification checks a certification body against the pinned roots.
func VerifyCertification(body CertificationBody, roots []Root) (Certification, error) {
	if err := body.Validate(); err != nil {
		return Certification{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(body.RootSignature)
	if err != nil {
		return Certification{}, fmt.Errorf("trust: root signature is not base64url: %w", err)
	}
	for _, r := range roots {
		if r.KeyID != body.RootKeyID {
			continue
		}
		signed, err := signing.Build(signing.CtxRootCertification,
			signing.Header{Typ: headerRootCertification, KeyID: r.KeyID, Alg: signing.Ed25519}, body.Certification)
		if err != nil {
			return Certification{}, err
		}
		if _, err := signing.Verify(signing.Key{KeyID: r.KeyID, Purpose: signing.PurposeTrustRoot, Algorithm: signing.Ed25519, Public: r.Public},
			signing.CtxRootCertification, signed, sig); err != nil {
			return Certification{}, fmt.Errorf("trust: root certification of %s: %w", body.CertifiedKeyID, err)
		}
		return body.Certification, nil
	}
	return Certification{}, fmt.Errorf("trust: certification of %s is signed by %q, which is not a pinned root",
		body.CertifiedKeyID, body.RootKeyID)
}

// decodeCertification reads a ROOT_CERTIFICATION body strictly.
func decodeCertification(raw []byte) (CertificationBody, error) {
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return CertificationBody{}, fmt.Errorf("trust: certification body: %w", err)
	}
	var body CertificationBody
	dec := json.NewDecoder(strings.NewReader(string(canonical)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return CertificationBody{}, fmt.Errorf("trust: certification body: %w", err)
	}
	return body, nil
}

// window is where a certified platform key may sign: log positions [from, until).
type window struct {
	purpose  signing.Purpose
	public   ed25519.PublicKey
	from     int64
	until    int64 // 0: open
	notAfter time.Time
}

// RootedKeys resolves platform keys from the root certifications in a log,
// verified against pinned roots. It is built from the whole log before any
// entry is verified: a root's signature does not depend on the registry's, so
// a revocation found late in the log still withdraws the key from the
// position it names — including entries already appended after it.
type RootedKeys struct {
	windows map[string][]window
}

// KeysFromLog collects every root certification in entries.
func KeysFromLog(registryID string, entries []Entry, roots []Root) (*RootedKeys, error) {
	if len(roots) == 0 {
		return nil, errors.New("trust: rooted verification needs at least one pinned root")
	}
	k := &RootedKeys{windows: map[string][]window{}}
	for _, e := range entries {
		if e.Type != EntryRootCertification {
			continue
		}
		body, err := decodeCertification(e.Body)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", e.LogSeq, err)
		}
		c, err := VerifyCertification(body, roots)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", e.LogSeq, err)
		}
		if c.RegistryID != registryID {
			return nil, fmt.Errorf("entry %d: %w: the certification is for registry %s", e.LogSeq, ErrForeignEntry, c.RegistryID)
		}
		if err := k.add(c, e.LogSeq); err != nil {
			return nil, fmt.Errorf("entry %d: %w", e.LogSeq, err)
		}
	}
	return k, nil
}

func (k *RootedKeys) add(c Certification, entrySeq int64) error {
	public, _ := base64.RawURLEncoding.DecodeString(c.PublicKey)
	existing := k.windows[c.CertifiedKeyID]
	if c.RevokedFromSeq != 0 {
		for i := range existing {
			if !existing[i].public.Equal(ed25519.PublicKey(public)) {
				return fmt.Errorf("trust: revocation of %s names a different public key", c.CertifiedKeyID)
			}
			if existing[i].until == 0 || c.RevokedFromSeq < existing[i].until {
				existing[i].until = c.RevokedFromSeq
			}
		}
		if len(existing) == 0 {
			return fmt.Errorf("trust: revocation of %s, which was never certified", c.CertifiedKeyID)
		}
		return nil
	}
	for _, w := range existing {
		if !w.public.Equal(ed25519.PublicKey(public)) {
			return fmt.Errorf("trust: key id %s is certified for two different public keys", c.CertifiedKeyID)
		}
	}
	// A certification cannot reach back before the entry that records it.
	from := c.NotBeforeSeq
	if from < entrySeq {
		from = entrySeq
	}
	notAfter, _ := time.Parse(time.RFC3339, c.NotAfter)
	k.windows[c.CertifiedKeyID] = append(existing, window{purpose: signing.Purpose(c.Purpose), public: public, from: from, notAfter: notAfter})
	return nil
}

// Key returns a certified platform key valid for a purpose at a log position.
func (k *RootedKeys) Key(keyID string, purpose signing.Purpose, atSeq int64) (ed25519.PublicKey, bool) {
	for _, w := range k.windows[keyID] {
		if w.purpose == purpose && atSeq >= w.from && (w.until == 0 || atSeq < w.until) {
			return w.public, true
		}
	}
	return nil, false
}

// SigningAllowed reports whether a key may make a new signature now at a log
// position: certified there, and within its certification's not_after. A key
// can hold several certifications — a renewal before the first ends — and any
// one that covers the position and has not ended is enough.
func (k *RootedKeys) SigningAllowed(keyID string, public ed25519.PublicKey, purpose signing.Purpose, atSeq int64, now time.Time) error {
	refusal := fmt.Errorf("%w: %s at entry %d", ErrUncertified, keyID, atSeq)
	for _, w := range k.windows[keyID] {
		if w.purpose != purpose || atSeq < w.from || (w.until != 0 && atSeq >= w.until) {
			continue
		}
		if !w.public.Equal(public) {
			return fmt.Errorf("%w: %s is certified for a different public key", ErrUncertified, keyID)
		}
		if now.After(w.notAfter) {
			refusal = fmt.Errorf("%w: %s's certification ended at %s", ErrUncertified, keyID, w.notAfter.Format(time.RFC3339))
			continue
		}
		return nil
	}
	return refusal
}

// RegistryOpsKey implements RegistryKeys.
func (k *RootedKeys) RegistryOpsKey(keyID string, atSeq int64) (ed25519.PublicKey, bool) {
	return k.Key(keyID, signing.PurposeRegistryOps, atSeq)
}

// CertifiedKey is one root-certified window of a platform key: where it may
// sign, log positions [FromSeq, UntilSeq), UntilSeq 0 meaning open.
type CertifiedKey struct {
	KeyID    string
	Purpose  signing.Purpose
	Public   ed25519.PublicKey
	FromSeq  int64
	UntilSeq int64
}

// Certified lists every certified window, sorted by key id, for a verifier's
// snapshot.
func (k *RootedKeys) Certified() []CertifiedKey {
	var out []CertifiedKey
	for _, id := range k.KeyIDs() {
		for _, w := range k.windows[id] {
			out = append(out, CertifiedKey{KeyID: id, Purpose: w.purpose, Public: w.public, FromSeq: w.from, UntilSeq: w.until})
		}
	}
	return out
}

// KeyIDs lists the certified platform keys, for reports.
func (k *RootedKeys) KeyIDs() []string {
	out := make([]string, 0, len(k.windows))
	for id := range k.windows {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
