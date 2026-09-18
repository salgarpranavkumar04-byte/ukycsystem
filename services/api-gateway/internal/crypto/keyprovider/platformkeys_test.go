package keyprovider_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

type refuseUnwrap struct{}

func (refuseUnwrap) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return errors.New("no unwraps here")
}

func TestPlatformSigningKeysRotateAndStayScoped(t *testing.T) {
	root := t.TempDir()
	p, err := keyprovider.NewLocalKeyring(root, "dev", refuseUnwrap{})
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}

	if _, err := p.PlatformSigner(signing.PurposeRegistryOps); !errors.Is(err, keyprovider.ErrNoSuchSigningKey) {
		t.Fatalf("a signer before any key was generated: %v", err)
	}
	if _, err := p.GeneratePlatformSigningKey(signing.PurposeCredentialSigning); err == nil {
		t.Fatal("the platform keyring generated an institution credential-signing key")
	}

	v1, err := p.GeneratePlatformSigningKey(signing.PurposeRegistryOps)
	if err != nil || v1 != 1 {
		t.Fatalf("generate: %d %v", v1, err)
	}
	first, err := p.PlatformSigner(signing.PurposeRegistryOps)
	if err != nil {
		t.Fatalf("PlatformSigner: %v", err)
	}
	if first.KeyID() != "platform/registry_ops/v1" || first.Purpose() != signing.PurposeRegistryOps {
		t.Fatalf("signer %s %s", first.KeyID(), first.Purpose())
	}

	if _, err := p.GeneratePlatformSigningKey(signing.PurposeRegistryOps); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	second, err := p.PlatformSigner(signing.PurposeRegistryOps)
	if err != nil || second.KeyID() != "platform/registry_ops/v2" || string(second.PublicKey()) == string(first.PublicKey()) {
		t.Fatalf("after rotation: %v %v", second, err)
	}

	path := filepath.Join(root, "platform", "registry_ops", "v2.key")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := p.PlatformSigner(signing.PurposeRegistryOps); err == nil {
		t.Fatal("a world-readable signing key was loaded")
	}

	if _, err := keyprovider.NewLocalKeyring(root, "prod", refuseUnwrap{}); err == nil {
		t.Fatal("the local keyring started with ENV=prod")
	}
}

func TestDigestKeysRotateAndRefuseLooseFiles(t *testing.T) {
	root := t.TempDir()
	p, err := keyprovider.NewLocalKeyring(root, "dev", refuseUnwrap{})
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	if _, err := p.DigestKeyring(); !errors.Is(err, keyprovider.ErrNoDigestKeys) {
		t.Fatalf("a keyring before any digest keys: %v", err)
	}
	if v, err := p.GenerateDigestKeys(); err != nil || v != 1 {
		t.Fatalf("generate: %d %v", v, err)
	}
	first, err := p.DigestKeyring()
	if err != nil || first.Version() != 1 {
		t.Fatalf("DigestKeyring: %v", err)
	}
	a, _, _ := first.HMAC("audit", []byte("x"))
	if _, err := p.GenerateDigestKeys(); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	second, err := p.DigestKeyring()
	if err != nil || second.Version() != 2 {
		t.Fatalf("after rotation: %v", err)
	}
	if b, _, _ := second.HMAC("audit", []byte("x")); string(a) == string(b) {
		t.Fatal("a new version produced the same digest")
	}
	if err := os.Chmod(filepath.Join(root, "digest", "v2", "index.key"), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := p.DigestKeyring(); err == nil {
		t.Fatal("a world-readable digest key was loaded")
	}
}
