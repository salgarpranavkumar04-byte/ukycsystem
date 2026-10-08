//go:build dev

package e2e_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/service"
)

const issuanceYAML = `issuance:
  issue_credential: true
  portable_claims: [legal_name, date_of_birth, subject_token]
  max_credential_age_days: 365
  require_holder_binding: false
`

// Gate 1B item 2, over the wire: a bank registered in the trust registry, its
// credential key in its own agent behind mTLS, onboards a customer through the
// gateway's API — and the gateway, driven by nothing but its own timer jobs,
// issues the credential. The bank's agent signed it (and logged that it did),
// the trust agent's trust_log key receipted it, and the platform held neither
// key.
func TestABankIssuesThroughItsOwnAgent(t *testing.T) {
	ctx := context.Background()
	registryID := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ta, ops := trustAgent(t, registryID, signing.PurposeTrustLog)
	pki := filepath.Dir(ta.CAFile)
	trustTLS, err := agent.ClientTLS(ta.CAFile, ta.CertFile, ta.KeyFile, agent.ServerName("trust"))
	must(t, err)
	trustClient, err := agentclient.New(ta.URL, trustTLS, "svc_trustctl")
	must(t, err)
	opsSigner, err := trustClient.Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)
	trustLog, err := trustClient.Signer(ctx, signing.PurposeTrustLog)
	must(t, err)

	// The registry, bootstrapped as trustctl does: the root certifies the
	// agent's registry_ops and trust_log keys.
	root := newRoot(t)
	roots := []trust.Root{{KeyID: root.KeyID(), Public: root.PublicKey()}}
	pool := connect(t, "APP_DSN")
	k := func(p string) []byte { return []byte("issuance-" + p + "-key-0123456789abcdefghijklmnop") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	app, err := applier.New(pool, digests)
	must(t, err)
	platform, err := trust.PlatformTenant(ctx, pool)
	must(t, err)
	registry, err := trust.NewLog(app, pool, opsSigner, roots, registryID, platform, "svc_trustctl")
	must(t, err)
	for _, s := range []*agentclient.Signer{opsSigner, trustLog} {
		cert, err := trust.SignCertification(root, trust.Certification{
			RegistryID: registryID, CertifiedKeyID: s.KeyID(), Purpose: string(s.Purpose()), Alg: "Ed25519",
			PublicKey: base64.RawURLEncoding.EncodeToString(s.PublicKey()), NotBeforeSeq: 1,
			NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		must(t, err)
		_, err = registry.Append(ctx, trust.EntryRootCertification, cert)
		must(t, err)
	}
	if ops.KeyID() != opsSigner.KeyID() {
		t.Fatalf("the agent's registry_ops key is %s, not %s", opsSigner.KeyID(), ops.KeyID())
	}

	// The bank: its keys in its own keyring, registered, proven, approved to
	// issue, its credential key registered with its admin's co-signature.
	gov, err := trust.NewGovernance(registry)
	must(t, err)
	name := "bank-" + uuid.NewString()[:8]
	keyring, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", noUnwrap{})
	must(t, err)
	for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning} {
		_, err := keyring.GenerateInstitutionSigningKey(name, p)
		must(t, err)
	}
	admin, err := keyring.InstitutionSigner(name, signing.PurposeInstitutionAdmin)
	must(t, err)
	credKey, err := keyring.InstitutionSigner(name, signing.PurposeCredentialSigning)
	must(t, err)
	statusKey, err := keyring.InstitutionSigner(name, signing.PurposeStatusSigning)
	must(t, err)
	const principal = "prin_governance-e2e"
	reg, err := gov.Register(ctx, trust.RegisterRequest{LegalEntityRef: "LEI-ISSUE-" + uuid.NewString()[:8], DisplayName: "Issuing Bank",
		Environment: "dev", AdminKeyID: admin.KeyID(), AdminPublicKey: admin.PublicKey(), CanIssue: true, Principal: principal,
		CommandID: uuid.NewString()})
	must(t, err)
	pop, err := trust.PoPFor(registryID, reg.InstitutionID, admin.KeyID(), signing.PurposeInstitutionAdmin, admin.PublicKey(), "dev", reg.Nonce)
	must(t, err)
	popSig, err := admin.Sign(pop)
	must(t, err)
	must(t, gov.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce, Signature: popSig,
		Principal: principal, CommandID: uuid.NewString()}))
	must(t, gov.Approve(ctx, trust.DecisionRequest{InstitutionID: reg.InstitutionID, ReasonCode: "DUE_DILIGENCE_COMPLETE", CanIssue: true,
		Principal: principal, CommandID: uuid.NewString()}))
	register := func(k *signing.LocalSigner) {
		t.Helper()
		nonce, _, err := gov.IssueKeyNonce(ctx, reg.InstitutionID, uuid.NewString())
		must(t, err)
		record := trust.KeyRecord{RegistryID: registryID, InstitutionID: reg.InstitutionID.String(), KeyID: k.KeyID(),
			Purpose: string(k.Purpose()), Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey()),
			Environment: "dev", ValidUntil: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonce}
		keyPoP, err := record.PoP()
		must(t, err)
		keyPoPSig, err := k.Sign(keyPoP)
		must(t, err)
		cosign, err := record.Cosign(admin.KeyID())
		must(t, err)
		cosignSig, err := admin.Sign(cosign)
		must(t, err)
		_, _, err = gov.RegisterKey(ctx, trust.KeyRegistrationRequest{Record: record, PoPSignature: keyPoPSig, AdminSignature: cosignSig,
			InstitutionID: reg.InstitutionID, Principal: "prin_bank-admin", CommandID: uuid.NewString()})
		must(t, err)
		must(t, gov.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: k.KeyID(), Principal: principal, CommandID: uuid.NewString()}))
	}
	register(credKey)
	register(statusKey)

	// The bank's agent, under the deployment's agent CA.
	bankLog := filepath.Join(t.TempDir(), "signing-log.jsonl")
	signLog, err := agent.OpenSigningLog(bankLog)
	must(t, err)
	bank, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: reg.InstitutionID.String(), Environment: "dev",
		PerMinute: 100, PerDay: 1000}, []agent.Key{admin, credKey, statusKey}, signLog)
	must(t, err)
	serverTLS, err := agent.ServerTLS(filepath.Join(pki, "agent-bank.pem"), filepath.Join(pki, "agent-bank.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	bankSrv := httptest.NewUnstartedServer(bank.Handler())
	bankSrv.TLS = serverTLS
	bankSrv.StartTLS()
	t.Cleanup(bankSrv.Close)

	g := newGatewayFor(t, ta, &servedInstitution{tenantID: reg.TenantID, institutionID: reg.InstitutionID,
		policy: fmt.Sprintf(policyYAML, reg.InstitutionID) + issuanceYAML}, func(s *service.Settings) {
		s.RegistryID, s.Roots = registryID, roots
		s.InstitutionAgents = []agentclient.Route{{InstitutionID: reg.InstitutionID, Name: "bank", URL: bankSrv.URL}}
	})
	// The customer consents to reuse enrollment: the stand-in enrolls their
	// reference from the capture, and the credential is bound to it.
	done := g.onboard(t, g.key(t, auth.RoleOnboarding), "fx-pass-001", "BIOMETRIC_REUSE_ENROLLMENT")
	if done.str("state") != "VERIFIED" {
		t.Fatalf("onboarding ended %s", done.raw)
	}

	var (
		jobID       uuid.UUID
		signed, sig []byte
		receiptRaw  []byte
		listID      string
	)
	deadline := time.Now().Add(60 * time.Second)
	for {
		err = pool.QueryRow(ctx, `SELECT issuance_job_id, signed_bytes, signature, receipt, status_list_id FROM credentials WHERE session_id = $1`,
			done.str("session_id")).Scan(&jobID, &signed, &sig, &receiptRaw, &listID)
		if err == nil {
			break
		}
		if !errors.Is(err, pgx.ErrNoRows) || time.Now().After(deadline) {
			var state, failure string
			_ = pool.QueryRow(ctx, `SELECT state, coalesce(failure_reason, '') FROM issuance_jobs WHERE session_id = $1`,
				done.str("session_id")).Scan(&state, &failure)
			t.Fatalf("no credential for the session (job %s %s): %v", state, failure, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if _, err := signing.Verify(signing.Key{KeyID: credKey.KeyID(), Purpose: signing.PurposeCredentialSigning, Algorithm: signing.Ed25519,
		Public: credKey.PublicKey()}, signing.CtxCredential, signed, sig); err != nil {
		t.Fatalf("the credential is not signed by the bank's key: %v", err)
	}
	var stored credential.StoredReceipt
	must(t, json.Unmarshal(receiptRaw, &stored))
	receiptBytes, _ := base64.RawURLEncoding.DecodeString(stored.SignedBytes)
	receiptSig, _ := base64.RawURLEncoding.DecodeString(stored.Sig)
	robj, err := signing.Verify(signing.Key{KeyID: trustLog.KeyID(), Purpose: signing.PurposeTrustLog, Algorithm: signing.Ed25519,
		Public: trustLog.PublicKey()}, signing.CtxIssuanceReceipt, receiptBytes, receiptSig)
	must(t, err)
	var receipt portable.ReceiptPayload
	must(t, portable.Strict(robj.Payload, &receipt))
	sum := sha256.Sum256(signed)
	digestB64 := base64.RawURLEncoding.EncodeToString(sum[:])
	if receipt.CredentialDigest != digestB64 || receipt.IssuerInstitutionID != reg.InstitutionID.String() || receipt.RegistryID != registryID {
		t.Fatalf("receipt %+v", receipt)
	}
	var obj signing.Object
	must(t, json.Unmarshal(signed, &obj))
	payload, err := portable.ParsePayload(obj.Payload)
	must(t, err)
	var bound bool
	must(t, pool.QueryRow(ctx, `
		SELECT c.holder_reference_id IS NOT NULL AND h.state = 'ACTIVE' AND h.template_format = 'standin-template-v1'
		  FROM credentials c JOIN holder_biometric_references h ON h.reference_id = c.holder_reference_id
		 WHERE c.issuance_job_id = $1`, jobID).Scan(&bound))
	if payload.HolderBinding == nil || payload.HolderBinding.Method != credential.HolderBindingFace || !bound {
		t.Fatalf("the credential is not bound to the stand-in enrollment: %+v", payload.HolderBinding)
	}

	// The bank's agent logged the signature, for the issuance job, requested by
	// the issuance service; nothing else of its was used. The job kept the
	// counter of that line (§30.12).
	records, err := agent.ReadSigningLog(bankLog)
	must(t, err)
	var counter int64
	must(t, pool.QueryRow(ctx, `SELECT agent_counter FROM issuance_jobs WHERE issuance_job_id = $1`, jobID).Scan(&counter))
	found := false
	for _, r := range records {
		if r.Ctx == string(signing.CtxCredential) && r.ObjectHash == digestB64 && r.JobID == jobID.String() &&
			r.RequestedBy == "svc_issuance" && r.KeyID == credKey.KeyID() && r.Counter == counter {
			found = true
		}
	}
	if !found {
		t.Fatalf("the bank's agent has no record of signing the credential at counter %d: %+v", counter, records)
	}

	// The gateway publishes the credential's status list on its own: signed
	// in the bank's agent by its status_signing key, anchored in the registry.
	var published credential.PublishedList
	for deadline := time.Now().Add(60 * time.Second); ; {
		published, err = credential.LatestList(ctx, pool, reg.InstitutionID, listID)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the credential's status list was never published: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := signing.Verify(signing.Key{KeyID: statusKey.KeyID(), Purpose: signing.PurposeStatusSigning, Algorithm: signing.Ed25519,
		Public: statusKey.PublicKey()}, signing.CtxStatusList, published.SignedBytes, published.Signature); err != nil {
		t.Fatalf("the list is not signed by the bank's status key: %v", err)
	}
}

func newRoot(t *testing.T) *signing.LocalSigner {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	root, err := signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, key)
	must(t, err)
	return root
}
