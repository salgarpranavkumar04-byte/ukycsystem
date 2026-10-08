package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// The institution's side of P2.9 (OD-17).
//
// These two commands are run by the institution, not by the platform. The
// private half of an approval key must never reach a signing agent: the
// platform is what asks an agent for signatures, so an agent that could mint
// an approval could be asked to mint one, and the control would be worth
// nothing. Both commands refuse to write it into a keyring for that reason.

const approvalKeyFile = "approval.key"

// approvalKeygen writes an institution's approval keypair.
func approvalKeygen(args []string) error {
	fs := flag.NewFlagSet("approval keygen", flag.ContinueOnError)
	institution := fs.String("institution", "", "the institution this key approves for")
	out := fs.String("out", "", "a directory the institution controls — never an agent keyring")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *institution == "" || *out == "" {
		return errors.New("--institution and --out are required")
	}
	if err := notAKeyring(*out); err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", *out, err)
	}
	path := filepath.Join(*out, approvalKeyFile)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite an approval key", path)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	seed := base64.RawURLEncoding.EncodeToString(priv.Seed())
	if err := os.WriteFile(path, []byte(seed+"\n"), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	fmt.Printf("institution   %s\n", *institution)
	fmt.Printf("private key   %s (keep it here; it never goes to an agent)\n", path)
	fmt.Printf("public key    %s\n", base64.RawURLEncoding.EncodeToString(pub))
	fmt.Fprintln(os.Stderr, "\nGive the agent only the public key, as AGENT_APPROVAL_KEY. If the private\n"+
		"half ever reaches the platform, every approval it signs is worthless.")
	return nil
}

// approvalMint signs one approval: a window, a budget and a scope.
func approvalMint(args []string) error {
	fs := flag.NewFlagSet("approval mint", flag.ContinueOnError)
	keyPath := fs.String("key", "", "the approval private key written by 'approval keygen'")
	institution := fs.String("institution", "", "the institution the agent signs for")
	environment := fs.String("environment", "dev", "dev, test or prod — must match the agent's")
	purpose := fs.String("purpose", string(signing.PurposeCredentialSigning),
		"the key purpose approved, e.g. credential_signing or status_signing")
	requestedBy := fs.String("requested-by", "", "the platform principal allowed to ask")
	maxSignatures := fs.Int("max", 0, "how many signatures this approval permits")
	hours := fs.Int("hours", 24, "how long the window stays open, from now")
	id := fs.String("id", "", "the approval id; a random one is used if omitted")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *keyPath == "" || *institution == "" || *requestedBy == "":
		return errors.New("--key, --institution and --requested-by are required")
	case *maxSignatures <= 0:
		// An approval permitting nothing is a mistake, not a denial: denying is
		// what not issuing one does.
		return errors.New("--max must be a positive number of signatures")
	case *hours <= 0:
		return errors.New("--hours must be positive")
	case *environment != "dev" && *environment != "test" && *environment != "prod":
		return errors.New("--environment is dev, test or prod")
	}
	priv, err := readApprovalKey(*keyPath)
	if err != nil {
		return err
	}
	if *id == "" {
		*id = "ap-" + uuid.NewString()
	}
	now := time.Now().UTC()
	approval := agent.Approval{
		InstitutionID: *institution, Environment: *environment, Purpose: *purpose,
		RequestedBy:   *requestedBy,
		NotBefore:     now.Format(time.RFC3339),
		NotAfter:      now.Add(time.Duration(*hours) * time.Hour).Format(time.RFC3339),
		MaxSignatures: *maxSignatures, ApprovalID: *id,
	}
	object, err := signing.Build(signing.CtxSigningApproval, signing.Header{
		Typ: "SigningApproval", IssuerInstitutionID: *institution,
		KeyID: *institution + ".institution_approval.v1", Alg: signing.Ed25519,
	}, approval)
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(agent.SignedApproval{
		Signed: base64.RawURLEncoding.EncodeToString(object),
		Sig:    base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, object)),
	}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	fmt.Fprintf(os.Stderr, "\napproval %s: %d signatures of %s for %s, until %s\n",
		approval.ApprovalID, approval.MaxSignatures, approval.Purpose, approval.RequestedBy, approval.NotAfter)
	return nil
}

func readApprovalKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names their own key file
	if err != nil {
		return nil, fmt.Errorf("read the approval key: %w", err)
	}
	seed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("the approval key is not base64url: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the approval key is not an Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// notAKeyring refuses to put an approval key anywhere an agent reads from.
func notAKeyring(dir string) error {
	for _, env := range []string{"AGENT_SECRETS_PATH", "SECRETS_PATH"} {
		p := os.Getenv(env)
		if p == "" {
			continue
		}
		a, err1 := filepath.Abs(p)
		b, err2 := filepath.Abs(dir)
		if err1 == nil && err2 == nil && (a == b || strings.HasPrefix(b, a+string(filepath.Separator))) {
			return fmt.Errorf("refusing to write an approval key inside %s (%s): "+
				"an agent that holds it can approve its own requests", env, p)
		}
	}
	return nil
}
