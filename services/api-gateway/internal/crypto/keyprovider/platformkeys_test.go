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

// An institution key's id names its institution, purpose and version, and is
// path-safe: the registry serves keys at /api/v1/trust/keys/{key_id}.
func TestInstitutionKeyIDsArePathSafe(t *testing.T) {
	p, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", refuseUnwrap{})
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	const inst = "3f0c1a52-7b7e-4d0e-9f59-4f1b6f3e2a10"
	if _, err := p.GenerateInstitutionSigningKey(inst, signing.PurposeCredentialSigning); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GenerateInstitutionSigningKey(inst, signing.PurposeCredentialSigning); err != nil {
		t.Fatal(err)
	}
	s, err := p.InstitutionSigner(inst, signing.PurposeCredentialSigning)
	if err != nil {
		t.Fatal(err)
	}
	if want := inst + ".credential_signing.v2"; s.KeyID() != want {
		t.Fatalf("key id %q, want %q", s.KeyID(), want)
	}
	if _, err := p.GenerateInstitutionSigningKey(inst, signing.PurposeRegistryOps); err == nil {
		t.Fatal("an institution keyring generated a platform key")
	}
}

// An institution's agent loads every version it may still use; a version an
// operator disabled is left out, and stays out.
func TestAnAgentKeyringLoadsEveryVersionButDisabledOnes(t *testing.T) {
	p, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", refuseUnwrap{})
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	const inst = "bank-a"
	if got, err := p.InstitutionSigners(inst, signing.PurposeStatusSigning); err != nil || len(got) != 0 {
		t.Fatalf("before any key: %v %v", got, err)
	}
	for range 3 {
		if _, err := p.GenerateInstitutionSigningKey(inst, signing.PurposeStatusSigning); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.DisableInstitutionKey(inst, signing.PurposeStatusSigning, 2); err != nil {
		t.Fatal(err)
	}
	if err := p.DisableInstitutionKey(inst, signing.PurposeStatusSigning, 7); err == nil {
		t.Fatal("disabled a version that does not exist")
	}
	got, err := p.InstitutionSigners(inst, signing.PurposeStatusSigning)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range got {
		ids = append(ids, s.KeyID())
	}
	if len(ids) != 2 || ids[0] != "bank-a.status_signing.v1" || ids[1] != "bank-a.status_signing.v3" {
		t.Fatalf("loaded %v", ids)
	}
}
