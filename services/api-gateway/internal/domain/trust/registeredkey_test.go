package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// A registered key says which kind it is, and the two accessors are the only
// way to read it. ed25519.PublicKey is itself []byte, so without a distinct
// type a KEM key would reach a signature check with nothing to stop it.

func TestAnEncryptionKeyVerifiesNothing(t *testing.T) {
	pub, _, err := hpke.GenerateKey()
	if err != nil {
		t.Fatalf("%v", err)
	}
	raw, err := pub.MarshalBinary()
	if err != nil {
		t.Fatalf("%v", err)
	}
	k := KeyRow{KeyID: "bank-a.hpke_encryption.v1", Purpose: signing.PurposeHPKEEncryption, PublicKey: raw}

	if _, err := k.Signing(); err == nil {
		t.Fatal("an encryption key was handed out as a verification key")
	}
	if _, err := k.Encryption(); err != nil {
		t.Fatalf("an encryption key would not read as one: %v", err)
	}
}

func TestASigningKeySealsNothing(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%v", err)
	}
	k := KeyRow{KeyID: "bank-a.credential_signing.v1", Purpose: signing.PurposeCredentialSigning, PublicKey: RegisteredKey(pub)}

	if _, err := k.Encryption(); err == nil {
		t.Fatal("a signing key was handed out as an encryption key")
	}
	got, err := k.Signing()
	if err != nil {
		t.Fatalf("a signing key would not read as one: %v", err)
	}
	if !got.Equal(pub) {
		t.Fatal("the key read back as a different key")
	}
}

// A key of the right purpose but the wrong length is refused rather than
// handed to ed25519, which would panic or silently fail.
func TestAKeyOfTheWrongLengthIsRefused(t *testing.T) {
	k := KeyRow{KeyID: "short", Purpose: signing.PurposeCredentialSigning, PublicKey: RegisteredKey("too short")}
	if _, err := k.Signing(); err == nil {
		t.Fatal("a key of the wrong length was handed out for verification")
	}
}
