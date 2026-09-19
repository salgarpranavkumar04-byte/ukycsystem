package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

//go:embed testdata/small-order-ed25519.json
var smallOrderKeys []byte

// The eight points of small order in their canonical encodings, and
// non-canonical encodings of some of them: every one refused.
// weakKeys are the small-order points and non-canonical encodings in
// testdata/small-order-ed25519.json: every one must be refused.
func weakKeys(t *testing.T) map[string][]byte {
	t.Helper()
	var file struct {
		Keys []struct{ Name, Hex string } `json:"keys"`
	}
	if err := json.Unmarshal(smallOrderKeys, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, k := range file.Keys {
		b, err := hex.DecodeString(k.Hex)
		if err != nil || len(b) != ed25519.PublicKeySize {
			t.Fatalf("%s: %v", k.Name, err)
		}
		out[k.Name] = b
	}
	if len(out) != 12 {
		t.Fatalf("%d weak keys in the testdata, want 12", len(out))
	}
	return out
}

func TestWeakPublicKeysAreRefused(t *testing.T) {
	for name, key := range weakKeys(t) {
		if err := CheckPublicKey(key); !errors.Is(err, ErrWeakPublicKey) {
			t.Errorf("%s was accepted: %v", name, err)
		}
	}
	if err := CheckPublicKey(make([]byte, 31)); !errors.Is(err, ErrWeakPublicKey) {
		t.Errorf("a short key was accepted: %v", err)
	}
}

// Why it matters: under the identity point one fixed signature — R the
// identity, S zero — verifies for any message whatever.
func TestTheIdentityKeyVerifiesAForgery(t *testing.T) {
	identity := weakKeys(t)["identity"]
	forged := make([]byte, ed25519.SignatureSize)
	copy(forged, identity)
	for _, m := range []string{"an admin co-signature", "anything else"} {
		if !ed25519.Verify(identity, []byte(m), forged) {
			t.Fatalf("the forgery no longer verifies over %q; the reason for CheckPublicKey has changed", m)
		}
	}
}

func TestGeneratedKeysAreAccepted(t *testing.T) {
	for range 500 {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPublicKey(pub); err != nil {
			t.Fatalf("a generated key was refused: %v", err)
		}
	}
}
