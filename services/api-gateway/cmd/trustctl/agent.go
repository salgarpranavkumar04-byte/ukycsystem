package main

import (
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

// agentKeygen creates an institution agent's keys in the agent's own keyring.
func agentKeygen(args []string) error {
	fs := flag.NewFlagSet("agent keygen", flag.ContinueOnError)
	institution := fs.String("institution", "", "the institution the agent signs for")
	path := fs.String("path", os.Getenv("AGENT_SECRETS_PATH"), "the agent's keyring; defaults to AGENT_SECRETS_PATH")
	purposes := fs.String("purposes", "institution_admin,credential_signing,status_signing", "which keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *institution == "" || *path == "" {
		return errors.New("--institution and --path (or AGENT_SECRETS_PATH) are required")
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
		if _, err := keys.GenerateInstitutionSigningKey(*institution, purpose); err != nil {
			return err
		}
		s, err := keys.InstitutionSigner(*institution, purpose)
		if err != nil {
			return err
		}
		fmt.Printf("%-19s key id %s\n%-19s public %s\n", purpose, s.KeyID(), "", base64.RawURLEncoding.EncodeToString(s.PublicKey()))
	}
	return nil
}
