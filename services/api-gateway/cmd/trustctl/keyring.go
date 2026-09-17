package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// noAudit is the audit sink for the key-generation path.
//
// The provider requires a sink because no unwrap may go unrecorded. trustctl
// keyring init never unwraps — it only writes new key files — so nothing can
// reach this. It refuses rather than discarding, so that if a future change
// does make it reachable, the operation fails instead of decrypting silently.
type noAudit struct{}

func (noAudit) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return errors.New("trustctl: this command must not unwrap keys")
}

func keyringInit(args []string) error {
	fs := flag.NewFlagSet("keyring init", flag.ContinueOnError)
	institution := fs.String("institution", "", "institution identifier the keys belong to")
	purpose := fs.String("purpose", "", "key purpose; omit to generate one of each")
	path := fs.String("path", "", "keyring root; defaults to SECRETS_PATH")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *institution == "" {
		return errors.New("--institution is required")
	}

	root := *path
	if root == "" {
		root = os.Getenv("SECRETS_PATH")
	}
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("no --path and no SECRETS_PATH: %w", err)
		}
		root = filepath.Join(home, ".ukyc", "secrets")
	}

	env := os.Getenv("ENV")
	if env == "" {
		env = "dev"
	}

	provider, err := keyprovider.NewLocalKeyring(root, env, noAudit{})
	if err != nil {
		return err
	}

	purposes := keyprovider.KEKPurposes()
	if *purpose != "" {
		p := keyprovider.KEKPurpose(*purpose)
		if !p.Valid() {
			return fmt.Errorf("%q is not a known key purpose", *purpose)
		}
		purposes = []keyprovider.KEKPurpose{p}
	}

	for _, p := range purposes {
		version, err := provider.GenerateKEK(*institution, p)
		if err != nil {
			return fmt.Errorf("generate %s key: %w", p, err)
		}
		fmt.Printf("wrote %s\n", filepath.Join(root, "keyring", *institution, string(p), fmt.Sprintf("v%d.key", version)))
	}

	fmt.Fprintln(os.Stderr,
		"\nThese are development keys on the application's own filesystem. That is not custody:\n"+
			"anything able to read the process's files can read them. Phase 2 replaces this with\n"+
			"OpenBao Transit, where the keys never leave the vault.")
	return nil
}

// keyringPlatform generates a platform signing key and prints what an
// institution pins: the key id and the public key.
func keyringPlatform(args []string) error {
	fs := flag.NewFlagSet("keyring platform", flag.ContinueOnError)
	purpose := fs.String("purpose", string(signing.PurposeRegistryOps), "platform key purpose")
	path := fs.String("path", "", "keyring root; defaults to SECRETS_PATH")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root := *path
	if root == "" {
		root = os.Getenv("SECRETS_PATH")
	}
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("no --path and no SECRETS_PATH: %w", err)
		}
		root = filepath.Join(home, ".ukyc", "secrets")
	}
	env := os.Getenv("ENV")
	if env == "" {
		env = "dev"
	}
	provider, err := keyprovider.NewLocalKeyring(root, env, noAudit{})
	if err != nil {
		return err
	}
	if _, err := provider.GeneratePlatformSigningKey(signing.Purpose(*purpose)); err != nil {
		return err
	}
	signer, err := provider.PlatformSigner(signing.Purpose(*purpose))
	if err != nil {
		return err
	}
	fmt.Printf("key id      %s\npublic key  %s\n", signer.KeyID(), base64.RawURLEncoding.EncodeToString(signer.PublicKey()))
	fmt.Fprintln(os.Stderr, "\nA development key on the application's own filesystem. Institutions pin the public key\n"+
		"out of band in Phase 1A; the Phase 1B trust registry certifies it instead.")
	return nil
}
