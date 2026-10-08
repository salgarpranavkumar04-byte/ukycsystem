package keyprovider_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// An agent's key lives in OpenBao and signs there (P2.1): what the agent holds
// is a public key and a way to ask, and a signature it hands on verifies under
// the public key the registry knows.
func TestTransitSignsWithAKeyThatNeverLeavesOpenBao(t *testing.T) {
	ctx := context.Background()
	p := transit(t, &recorder{})
	owner := fmt.Sprintf("banksign%d", time.Now().UnixNano())

	if _, err := p.EnsureSigningKey(ctx, owner, signing.PurposeCredentialSigning); err != nil {
		t.Fatalf("EnsureSigningKey: %v", err)
	}
	signers, err := p.TransitSigners(ctx, owner, signing.PurposeCredentialSigning)
	if err != nil || len(signers) != 1 {
		t.Fatalf("TransitSigners = %d, %v; want one", len(signers), err)
	}
	s := signers[0]
	if want := owner + ".credential_signing.v1"; s.KeyID() != want {
		t.Fatalf("key id %s, want %s", s.KeyID(), want)
	}

	_, err = signing.Sign(s, signing.CtxStatusList,
		signing.Header{Typ: "StatusList", IssuerInstitutionID: owner, KeyID: s.KeyID(), Alg: signing.Ed25519},
		map[string]string{"list": "1"})
	if err == nil {
		t.Fatal("a credential_signing key signed a status list")
	}
	sig, err := signing.Sign(s, signing.CtxCredential,
		signing.Header{Typ: "PortableCredential", IssuerInstitutionID: owner, KeyID: s.KeyID(), Alg: signing.Ed25519},
		map[string]string{"credential_id": "c1"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	key := signing.Key{KeyID: s.KeyID(), Purpose: s.Purpose(), Algorithm: signing.Ed25519, Public: s.PublicKey()}
	if _, err := signing.Verify(key, signing.CtxCredential, sig.SignedBytes, sig.Bytes); err != nil {
		t.Fatalf("the signature does not verify under the registry's public key: %v", err)
	}

	// The private half cannot be asked for: the key was created not exportable.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/transit/export/signing-key/ukyctest-dev-sign-%s-credential_signing",
		os.Getenv("BAO_ADDR"), owner), nil)
	req.Header.Set("X-Vault-Token", os.Getenv("BAO_TOKEN"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode < 400 {
		t.Fatalf("exporting the signing key answered %d", res.StatusCode)
	}

	// A rotation gives the agent both versions; withdrawing the old one leaves
	// only the successor.
	if _, err := p.RotateSigningKey(ctx, owner, signing.PurposeCredentialSigning); err != nil {
		t.Fatalf("RotateSigningKey: %v", err)
	}
	if signers, _ = p.TransitSigners(ctx, owner, signing.PurposeCredentialSigning); len(signers) != 2 {
		t.Fatalf("%d signers after a rotation, want 2", len(signers))
	}
	if err := p.WithdrawSigningKeyVersionsBelow(ctx, owner, signing.PurposeCredentialSigning, 2); err != nil {
		t.Fatalf("WithdrawSigningKeyVersionsBelow: %v", err)
	}
	signers, _ = p.TransitSigners(ctx, owner, signing.PurposeCredentialSigning)
	if len(signers) != 1 || signers[0].KeyID() != owner+".credential_signing.v2" {
		t.Fatalf("after withdrawal the agent holds %v", signers)
	}
}

// A platform purpose is not an institution's, and the reverse: the names keep
// the trust agent's keys and an institution's apart.
func TestTransitSigningKeysStayInTheirLane(t *testing.T) {
	p := transit(t, &recorder{})
	if _, err := p.EnsureSigningKey(context.Background(), "bank", signing.PurposeRegistryOps); err == nil {
		t.Fatal("an institution got a registry_ops key")
	}
	if _, err := p.EnsureSigningKey(context.Background(), keyprovider.PlatformOwner, signing.PurposeCredentialSigning); err == nil {
		t.Fatal("the platform got a credential_signing key")
	}
}
