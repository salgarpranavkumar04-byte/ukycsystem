package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// pkiDev writes a development CA and the mTLS certificates for the core and
// each named agent.
func pkiDev(args []string) error {
	fs := flag.NewFlagSet("pki dev", flag.ContinueOnError)
	out := fs.String("out", "", "directory for the CA and certificates")
	agents := fs.String("agents", "trust", "comma-separated agent names (trust, bank-a, …)")
	days := fs.Int("days", 90, "validity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	var names []string
	for _, n := range strings.Split(*agents, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if err := agent.DevPKI(*out, names, time.Duration(*days)*24*time.Hour); err != nil {
		return err
	}
	fmt.Printf("wrote ca, core and %d agent certificates to %s\n", len(names), *out)
	for _, n := range names {
		fmt.Printf("  agent %-10s server name %s\n", n, agent.ServerName(n))
	}
	fmt.Fprintln(os.Stderr, "\nA development CA. Real deployments issue these from their own PKI.")
	return nil
}

// agentKeygen creates an institution agent's keys in the agent's own keyring,
// under a name the institution chooses: it needs its admin key before the
// registry assigns its institution id.
func agentKeygen(args []string) error {
	fs := flag.NewFlagSet("agent keygen", flag.ContinueOnError)
	name := fs.String("name", "", "the agent's keyring name (AGENT_KEYRING_NAME); key ids are <name>.<purpose>.v<N>")
	path := fs.String("path", os.Getenv("AGENT_SECRETS_PATH"), "the agent's keyring; defaults to AGENT_SECRETS_PATH")
	purposes := fs.String("purposes", "institution_admin,credential_signing,status_signing", "which keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *path == "" {
		return errors.New("--name and --path (or AGENT_SECRETS_PATH) are required")
	}
	if core := os.Getenv("SECRETS_PATH"); core != "" && core == *path {
		return errors.New("an agent's keyring must not be the core's SECRETS_PATH")
	}
	keys, err := keyprovider.NewLocalKeyring(*path, keyringEnv(), noAudit{})
	if err != nil {
		return err
	}
	for _, p := range strings.Split(*purposes, ",") {
		purpose := signing.Purpose(strings.TrimSpace(p))
		if _, err := keys.GenerateInstitutionSigningKey(*name, purpose); err != nil {
			return err
		}
		s, err := keys.InstitutionSigner(*name, purpose)
		if err != nil {
			return err
		}
		fmt.Printf("%-19s key id %s\n%-19s public %s\n", purpose, s.KeyID(), "", base64.RawURLEncoding.EncodeToString(s.PublicKey()))
	}
	return nil
}

// agentBaoKeygen creates an agent's keys in OpenBao transit (P2.1): Ed25519,
// not exportable, so the private half is never anywhere but OpenBao. It is
// idempotent — an existing key is left as it is — and prints what the
// registry needs: each key id and its public half.
func agentBaoKeygen(args []string) error {
	fs := flag.NewFlagSet("agent bao-keygen", flag.ContinueOnError)
	name := fs.String("name", "", "the agent's keyring name (AGENT_KEYRING_NAME), or platform for the trust agent")
	purposes := fs.String("purposes", "institution_admin,credential_signing,status_signing", "which keys")
	rotate := fs.Bool("rotate", false, "add a new version to each key instead of creating it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || os.Getenv("AGENT_BAO_ADDR") == "" {
		return errors.New("--name and AGENT_BAO_ADDR (with AGENT_BAO_TOKEN, the agent's own token) are required")
	}
	bao, err := keyprovider.NewTransit(keyprovider.TransitConfig{
		Address: os.Getenv("AGENT_BAO_ADDR"), Token: os.Getenv("AGENT_BAO_TOKEN"), Mount: os.Getenv("AGENT_BAO_MOUNT"),
		Prefix: os.Getenv("AGENT_BAO_PREFIX"), Env: keyringEnv(), Audit: noAudit{},
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, p := range strings.Split(*purposes, ",") {
		purpose := signing.Purpose(strings.TrimSpace(p))
		if *rotate {
			_, err = bao.RotateSigningKey(ctx, *name, purpose)
		} else {
			_, err = bao.EnsureSigningKey(ctx, *name, purpose)
		}
		if err != nil {
			return err
		}
		signers, err := bao.TransitSigners(ctx, *name, purpose)
		if err != nil {
			return err
		}
		latest := signers[len(signers)-1]
		fmt.Printf("%-19s key id %s\n%-19s public %s\n", purpose, latest.KeyID(), "",
			base64.RawURLEncoding.EncodeToString(latest.PublicKey()))
	}
	return nil
}

// agentDisableKey withdraws one version of an institution key from its agent.
func agentDisableKey(args []string) error {
	fs := flag.NewFlagSet("agent disable-key", flag.ContinueOnError)
	name := fs.String("name", "", "the agent's keyring name (AGENT_KEYRING_NAME)")
	purpose := fs.String("purpose", "", "credential_signing, status_signing or institution_admin")
	version := fs.Int("version", 0, "the key version (the N in <name>.<purpose>.vN)")
	path := fs.String("path", os.Getenv("AGENT_SECRETS_PATH"), "the agent's keyring; defaults to AGENT_SECRETS_PATH")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *purpose == "" || *version < 1 || *path == "" {
		return errors.New("--name, --purpose, --version and --path (or AGENT_SECRETS_PATH) are required")
	}
	keys, err := keyprovider.NewLocalKeyring(*path, keyringEnv(), noAudit{})
	if err != nil {
		return err
	}
	if err := keys.DisableInstitutionKey(*name, signing.Purpose(*purpose), *version); err != nil {
		return err
	}
	fmt.Printf("disabled %s.%s.v%d; the agent drops it at its next reload (send it SIGHUP to reload now)\n", *name, *purpose, *version)
	fmt.Fprintln(os.Stderr, "Declare the compromise in the registry too: the key is still ACTIVE there until revoked.")
	return nil
}
