package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// An approval key inside an agent's keyring would let the agent approve its own
// requests, which is the one thing this control exists to prevent.
func TestAnApprovalKeyIsRefusedInsideAnAgentKeyring(t *testing.T) {
	keyring := t.TempDir()
	t.Setenv("AGENT_SECRETS_PATH", keyring)
	for _, dir := range []string{keyring, filepath.Join(keyring, "nested")} {
		if err := notAKeyring(dir); err == nil {
			t.Fatalf("an approval key was allowed inside the agent keyring at %s", dir)
		}
	}
	if err := notAKeyring(t.TempDir()); err != nil {
		t.Fatalf("a directory outside every keyring was refused: %v", err)
	}
}

// The minted approval must be exactly what the agent verifies. The two are
// written in different packages, so a drift between them would leave both
// sides passing their own tests while no signature could ever be approved.
func TestAMintedApprovalIsWhatTheAgentChecks(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "keys")
	must(t, approvalKeygen([]string{"--institution", "bank-a", "--out", out}))

	priv, err := readApprovalKey(filepath.Join(out, approvalKeyFile))
	must(t, err)

	minted := captureStdout(t, func() {
		must(t, approvalMint([]string{
			"--key", filepath.Join(out, approvalKeyFile), "--institution", "bank-a",
			"--requested-by", "svc_core", "--max", "50", "--hours", "12",
			"--purpose", string(signing.PurposeCredentialSigning), "--id", "ap-1",
		}))
	})

	var signed agent.SignedApproval
	must(t, json.Unmarshal([]byte(minted), &signed))
	object, err := base64.RawURLEncoding.DecodeString(signed.Signed)
	must(t, err)
	sig, err := base64.RawURLEncoding.DecodeString(signed.Sig)
	must(t, err)

	// The agent refuses anything that is not its own canonical form, and
	// verifies against the public half of this key.
	canonical, err := canonjson.Canonicalize(object)
	must(t, err)
	if string(canonical) != string(object) {
		t.Fatal("the minted approval is not canonical, so the agent would refuse it")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("the approval key is not Ed25519")
	}
	if !ed25519.Verify(pub, object, sig) {
		t.Fatal("the minted approval does not verify under its own key")
	}

	var obj signing.Object
	must(t, json.Unmarshal(object, &obj))
	if obj.Ctx != signing.CtxSigningApproval {
		t.Fatalf("the approval is signed under %q, not %s", obj.Ctx, signing.CtxSigningApproval)
	}
	var approval agent.Approval
	must(t, json.Unmarshal(obj.Payload, &approval))
	if approval.InstitutionID != "bank-a" || approval.RequestedBy != "svc_core" ||
		approval.MaxSignatures != 50 || approval.ApprovalID != "ap-1" ||
		approval.Purpose != string(signing.PurposeCredentialSigning) {
		t.Fatalf("the minted approval does not carry its scope: %+v", approval)
	}
}

// An approval that permits nothing is a mistake; refusing is what not issuing
// one already does.
func TestApprovalMintRefusesAnEmptyBudget(t *testing.T) {
	dir := t.TempDir()
	must(t, approvalKeygen([]string{"--institution", "bank-a", "--out", dir}))
	if err := approvalMint([]string{"--key", filepath.Join(dir, approvalKeyFile),
		"--institution", "bank-a", "--requested-by", "svc_core", "--max", "0"}); err == nil {
		t.Fatal("an approval permitting no signatures was minted")
	}
}

// Overwriting an approval key would silently invalidate every approval already
// issued under it.
func TestApprovalKeygenRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	must(t, approvalKeygen([]string{"--institution", "bank-a", "--out", dir}))
	if err := approvalKeygen([]string{"--institution", "bank-a", "--out", dir}); err == nil {
		t.Fatal("an existing approval key was overwritten")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdout")
	file, err := os.Create(path) //nolint:gosec // a test's own temp file
	must(t, err)
	saved := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = saved }()
	f()
	must(t, file.Close())
	b, err := os.ReadFile(path) //nolint:gosec // a test's own temp file
	must(t, err)
	return string(b)
}
