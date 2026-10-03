package hpke_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cloudflare/circl/kem"

	"ukyc/services/api-gateway/internal/crypto/hpke"
)

const (
	relier    = "inst_B"
	relierKey = "inst_B.hpke_encryption.v1"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func binding() hpke.Binding {
	return hpke.Binding{
		PresentationID:      "pres-1",
		AuthorizationID:     "auth-1",
		DisclosedClaimNames: []string{"legal_name", "date_of_birth"},
	}
}

var claims = []byte(`{"legal_name":"A. Holder","date_of_birth":"1990-01-01"}`)

func sealed(t *testing.T) (hpke.Package, kem.PrivateKey) {
	t.Helper()
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	p, err := hpke.Seal(relier, relierKey, pub, binding(), claims)
	must(t, err)
	return p, priv
}

// A package sealed to a relier's key opens with it, and with nothing else.
func TestAPackageOpensWithTheKeyItWasSealedTo(t *testing.T) {
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	p, err := hpke.Seal(relier, relierKey, pub, binding(), claims)
	must(t, err)

	if p.V != hpke.Version || p.Mode != hpke.ModeBase ||
		p.Suite.KEM != hpke.KEMName || p.Suite.KDF != hpke.KDFName || p.Suite.AEAD != hpke.AEADName {
		t.Fatalf("the package does not declare the contracted suite: %+v", p)
	}
	if strings.Contains(string(mustDecode(t, p.CT)), "A. Holder") {
		t.Fatal("the claims are readable in the ciphertext")
	}
	out, err := hpke.Open(priv, p, relier, relierKey, binding())
	must(t, err)
	if string(out) != string(claims) {
		t.Fatalf("round trip returned %q", out)
	}

	_, other, err := hpke.GenerateKey()
	must(t, err)
	if _, err := hpke.Open(other, p, relier, relierKey, binding()); err == nil {
		t.Fatal("a package opened with a key it was not sealed to")
	}
}

// A package addressed elsewhere is refused before any decryption is attempted,
// so a relier cannot be handed another institution's delivery.
func TestAPackageAddressedElsewhereIsRefused(t *testing.T) {
	p, priv := sealed(t)
	for _, tc := range []struct{ name, institution, key string }{
		{"another institution", "inst_C", relierKey},
		{"another key of ours", relier, "inst_B.hpke_encryption.v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := hpke.Open(priv, p, tc.institution, tc.key, binding()); err == nil {
				t.Fatal("a package addressed elsewhere was opened")
			}
		})
	}
}

// The binding is the replay defence: the same sealed bytes must not open under
// a different presentation, authorization, or claim set.
func TestAPackageIsBoundToOnePresentation(t *testing.T) {
	p, priv := sealed(t)
	for _, tc := range []struct {
		name string
		b    hpke.Binding
	}{
		{"another presentation", hpke.Binding{PresentationID: "pres-2", AuthorizationID: "auth-1",
			DisclosedClaimNames: []string{"legal_name", "date_of_birth"}}},
		{"another authorization", hpke.Binding{PresentationID: "pres-1", AuthorizationID: "auth-2",
			DisclosedClaimNames: []string{"legal_name", "date_of_birth"}}},
		{"a wider claim set", hpke.Binding{PresentationID: "pres-1", AuthorizationID: "auth-1",
			DisclosedClaimNames: []string{"legal_name", "date_of_birth", "address"}}},
		{"a narrower claim set", hpke.Binding{PresentationID: "pres-1", AuthorizationID: "auth-1",
			DisclosedClaimNames: []string{"legal_name"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := hpke.Open(priv, p, relier, relierKey, tc.b); err == nil {
				t.Fatalf("a package bound to %s was opened", tc.name)
			}
		})
	}
}

// Claim-name order is a property of the caller, not of the package: two parties
// computing the same binding must compute the same bytes.
func TestClaimOrderDoesNotChangeTheBinding(t *testing.T) {
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	p, err := hpke.Seal(relier, relierKey, pub, hpke.Binding{PresentationID: "pres-1",
		AuthorizationID: "auth-1", DisclosedClaimNames: []string{"legal_name", "date_of_birth"}}, claims)
	must(t, err)
	if _, err := hpke.Open(priv, p, relier, relierKey, hpke.Binding{PresentationID: "pres-1",
		AuthorizationID: "auth-1", DisclosedClaimNames: []string{"date_of_birth", "legal_name"}}); err != nil {
		t.Fatalf("the same claims in another order did not open: %v", err)
	}
}

// Letting a sender name the cryptography would hand an attacker the choice of
// which cryptography to attack.
func TestTheSendersSuiteIsNotAccepted(t *testing.T) {
	p, priv := sealed(t)
	for _, tc := range []struct {
		name  string
		suite hpke.Suite
	}{
		{"a weaker aead", hpke.Suite{KEM: hpke.KEMName, KDF: hpke.KDFName, AEAD: "AES-128-GCM"}},
		{"another kem", hpke.Suite{KEM: "DHKEM(P-256, HKDF-SHA256)", KDF: hpke.KDFName, AEAD: hpke.AEADName}},
		{"nothing at all", hpke.Suite{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := p
			tampered.Suite = tc.suite
			if _, err := hpke.Open(priv, tampered, relier, relierKey, binding()); err == nil {
				t.Fatal("a package naming another suite was opened")
			}
		})
	}
}

// Modified ciphertext fails (07 §22.12).
func TestModifiedCiphertextFails(t *testing.T) {
	p, priv := sealed(t)
	for _, tc := range []struct {
		name   string
		break_ func(*hpke.Package)
	}{
		{"a flipped bit in the ciphertext", func(p *hpke.Package) { p.CT = flip(p.CT) }},
		{"a flipped bit in the encapsulated key", func(p *hpke.Package) { p.Enc = flip(p.Enc) }},
		{"an empty ciphertext", func(p *hpke.Package) { p.CT = "" }},
		{"a ciphertext that is not base64url", func(p *hpke.Package) { p.CT = "not base64!" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := p
			tc.break_(&tampered)
			if _, err := hpke.Open(priv, tampered, relier, relierKey, binding()); err == nil {
				t.Fatal("a modified package was opened")
			}
		})
	}
}

// Keys survive the registry's encoding.
func TestKeysRoundTripThroughTheirEncoding(t *testing.T) {
	pub, priv, err := hpke.GenerateKey()
	must(t, err)
	pubText, err := hpke.MarshalPublicKey(pub)
	must(t, err)
	privText, err := hpke.MarshalPrivateKey(priv)
	must(t, err)

	parsedPub, err := hpke.ParsePublicKey(pubText)
	must(t, err)
	parsedPriv, err := hpke.ParsePrivateKey(privText)
	must(t, err)

	p, err := hpke.Seal(relier, relierKey, parsedPub, binding(), claims)
	must(t, err)
	out, err := hpke.Open(parsedPriv, p, relier, relierKey, binding())
	must(t, err)
	if string(out) != string(claims) {
		t.Fatal("a package sealed to a re-parsed key did not open with the re-parsed private key")
	}
	if _, err := hpke.ParsePublicKey("not base64!"); err == nil {
		t.Fatal("a public key that is not base64url was accepted")
	}
	if _, err := hpke.ParsePublicKey(base64.RawURLEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("a public key of the wrong length was accepted")
	}
}

// A binding that names nothing cannot bind anything.
func TestAnIncompleteBindingIsRefused(t *testing.T) {
	pub, _, err := hpke.GenerateKey()
	must(t, err)
	for _, b := range []hpke.Binding{
		{AuthorizationID: "auth-1", DisclosedClaimNames: []string{"legal_name"}},
		{PresentationID: "pres-1", DisclosedClaimNames: []string{"legal_name"}},
		{PresentationID: "pres-1", AuthorizationID: "auth-1"},
	} {
		if _, err := hpke.Seal(relier, relierKey, pub, b, claims); err == nil {
			t.Fatalf("an incomplete binding was sealed: %+v", b)
		}
	}
}

func flip(s string) string {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return s
	}
	b[len(b)/2] ^= 0x01
	return base64.RawURLEncoding.EncodeToString(b)
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	must(t, err)
	return b
}
