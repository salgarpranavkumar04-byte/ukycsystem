package digest_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/digest"
)

func material(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, p := range digest.Purposes() {
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			t.Fatalf("read entropy: %v", err)
		}
		out[p] = k
	}
	return out
}

func keyring(t *testing.T) *digest.Keyring {
	t.Helper()
	k, err := digest.NewKeyring(1, material(t))
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return k
}

func TestDigestsAreDeterministicAndVersioned(t *testing.T) {
	k := keyring(t)
	payload := []byte(`{"state":"ACTIVE"}`)

	a, v1, err := k.HMAC(digest.PurposeEvent, payload)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	b, v2, err := k.HMAC(digest.PurposeEvent, payload)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the same payload digested differently twice")
	}
	if v1 != 1 || v2 != 1 {
		t.Fatalf("key versions are %d and %d, want 1", v1, v2)
	}
	if len(a) != digest.Size {
		t.Fatalf("digest is %d bytes, want %d", len(a), digest.Size)
	}
}

func TestADigestIsNotABareHash(t *testing.T) {
	// The whole reason for a key: a low-entropy payload's plain SHA-256 can be
	// brute-forced back to its input.
	k := keyring(t)
	payload := []byte(`{"state":"ACTIVE"}`)

	keyed, _, err := k.HMAC(digest.PurposeEvent, payload)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	bare := sha256.Sum256(payload)
	if bytes.Equal(keyed, bare[:]) {
		t.Fatal("the digest is a plain hash of the payload")
	}
}

func TestDifferentKeysGiveDifferentDigests(t *testing.T) {
	a := keyring(t)
	b := keyring(t)
	payload := []byte(`{"x":1}`)

	da, _, err := a.HMAC(digest.PurposeAudit, payload)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	db, _, err := b.HMAC(digest.PurposeAudit, payload)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	if bytes.Equal(da, db) {
		t.Fatal("two keyrings produced the same digest")
	}
}

func TestPurposesAreSeparated(t *testing.T) {
	// One key across surfaces would let a payload be moved between them with
	// its digest intact.
	k := keyring(t)
	payload := []byte(`{"x":1}`)

	seen := map[string]string{}
	for _, p := range digest.Purposes() {
		d, _, err := k.HMAC(p, payload)
		if err != nil {
			t.Fatalf("HMAC(%s): %v", p, err)
		}
		if other, dup := seen[string(d)]; dup {
			t.Fatalf("purposes %s and %s produced the same digest", p, other)
		}
		seen[string(d)] = p
	}
}

func TestAnUnknownPurposeHasNoKey(t *testing.T) {
	k := keyring(t)
	if _, _, err := k.HMAC("made_up", []byte("x")); err == nil {
		t.Fatal("a digest was produced for a purpose with no key")
	}
}

func TestNewKeyringRefusesUnusableMaterial(t *testing.T) {
	good := material(t)

	if _, err := digest.NewKeyring(0, good); err == nil {
		t.Error("accepted key version 0")
	}

	missing := material(t)
	delete(missing, digest.PurposeIndex)
	if _, err := digest.NewKeyring(1, missing); err == nil {
		t.Error("accepted a keyring with no index key")
	}

	short := material(t)
	short[digest.PurposeEvent] = []byte("too short")
	if _, err := digest.NewKeyring(1, short); err == nil {
		t.Error("accepted a key shorter than the digest it produces")
	}

	// Two purposes sharing a key defeats the separation between them.
	shared := material(t)
	shared[digest.PurposeAudit] = shared[digest.PurposeEvent]
	if _, err := digest.NewKeyring(1, shared); err == nil {
		t.Error("accepted a keyring where two purposes share a key")
	}
}

// ---------------------------------------------------------------- indexes

func TestAnIndexIsScopedToItsInstitution(t *testing.T) {
	// The property that stops a blind index becoming a cross-bank correlation
	// key: two institutions indexing the same person get different values.
	k := keyring(t)
	value := []byte("P1234567")

	a, _, err := k.Index("inst_a", "passport_number", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	b, _, err := k.Index("inst_b", "passport_number", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two institutions indexing the same value got the same index; this is a correlation key")
	}

	// And within one institution it is stable, or the index would be useless.
	again, _, err := k.Index("inst_a", "passport_number", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if !bytes.Equal(a, again) {
		t.Fatal("the same institution indexed the same value differently")
	}
}

func TestIndexFieldBoundariesAreUnambiguous(t *testing.T) {
	// Without length prefixing, institution "ab" with attribute "c" and
	// institution "a" with attribute "bc" would index identically, and one
	// institution could probe the other's table.
	k := keyring(t)
	value := []byte("x")

	a, _, err := k.Index("ab", "c", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	b, _, err := k.Index("a", "bc", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two different scopes produced the same index")
	}
}

func TestDifferentAttributesIndexDifferently(t *testing.T) {
	k := keyring(t)
	value := []byte("1990-04-17")

	a, _, err := k.Index("inst_a", "date_of_birth", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	b, _, err := k.Index("inst_a", "date_of_issue", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("the same value under two attributes indexed identically")
	}
}

func TestAnIndexIsNotThePayloadDigest(t *testing.T) {
	k := keyring(t)
	value := []byte("P1234567")

	idx, _, err := k.Index("inst_a", "passport_number", value)
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	d, _, err := k.HMAC(digest.PurposeIndex, value)
	if err != nil {
		t.Fatalf("HMAC: %v", err)
	}
	if bytes.Equal(idx, d) {
		t.Fatal("an index is the same as a bare digest under the index key; the scope is not bound")
	}
}

func TestIndexRejectsUnusableInput(t *testing.T) {
	k := keyring(t)

	if _, _, err := k.Index("", "attr", []byte("v")); err == nil {
		t.Error("Index accepted an unscoped call")
	}
	if _, _, err := k.Index("inst_a", "", []byte("v")); err == nil {
		t.Error("Index accepted an empty attribute")
	}
	if _, _, err := k.Index("inst_a", "attr", nil); err == nil {
		t.Error("Index accepted an empty value")
	}
}

func TestEqualIsConstantTimeAndCorrect(t *testing.T) {
	a := bytes.Repeat([]byte{1}, digest.Size)
	b := bytes.Repeat([]byte{1}, digest.Size)
	c := bytes.Repeat([]byte{2}, digest.Size)

	if !digest.Equal(a, b) {
		t.Error("equal digests compared unequal")
	}
	if digest.Equal(a, c) {
		t.Error("different digests compared equal")
	}
	if digest.Equal(a, a[:8]) {
		t.Error("digests of different lengths compared equal")
	}
}
