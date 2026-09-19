package agentclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// server starts a trust agent over mTLS with the development PKI in dir.
func server(t *testing.T, dir, registryID string, key *signing.LocalSigner) *httptest.Server {
	t.Helper()
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, PerMinute: 1000, PerDay: 10000},
		[]agent.Key{key}, log)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(dir, "agent-trust.pem"), filepath.Join(dir, "agent-trust.key"), filepath.Join(dir, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func client(t *testing.T, dir, url string) *agentclient.Client {
	t.Helper()
	cfg, err := agent.ClientTLS(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "core.pem"), filepath.Join(dir, "core.key"), agent.ServerName("trust"))
	must(t, err)
	c, err := agentclient.New(url, cfg, "svc_gateway")
	must(t, err)
	return c
}

func opsKey(t *testing.T) *signing.LocalSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner("platform/registry_ops/v1", signing.PurposeRegistryOps, priv)
	must(t, err)
	return k
}

// The registry signs through a trust agent over mTLS: the core holds no
// registry_ops key, and the log still verifies against the pinned root.
func TestTheRegistrySignsThroughTheTrustAgent(t *testing.T) {
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	must(t, err)
	t.Cleanup(pool.Close)

	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	registryID := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	held := opsKey(t)
	srv := server(t, pki, registryID, held)
	signer, err := client(t, pki, srv.URL).Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)

	k := func(p string) []byte { return []byte("agent-test-" + p + "-key-0123456789abcdefghijklmnop") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	app, err := applier.New(pool, digests)
	must(t, err)
	platform, err := trust.PlatformTenant(ctx, pool)
	must(t, err)
	_, rootKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	root, err := signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, rootKey)
	must(t, err)
	roots := []trust.Root{{KeyID: root.KeyID(), Public: root.PublicKey()}}

	log, err := trust.NewLog(app, pool, signer, roots, registryID, platform, "svc_trust")
	must(t, err)
	cert, err := trust.SignCertification(root, trust.Certification{
		RegistryID: registryID, CertifiedKeyID: signer.KeyID(), Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(signer.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	_, err = log.Append(ctx, trust.EntryRootCertification, cert)
	must(t, err)
	_, err = log.Append(ctx, trust.EntryKeyRetired, map[string]any{"note": "signed by the agent"})
	must(t, err)
	cp, did, err := log.IssueCheckpoint(ctx)
	if err != nil || !did {
		t.Fatalf("checkpoint: %v", err)
	}

	entries, err := trust.Entries(ctx, pool, registryID, 1, 0)
	must(t, err)
	keys, err := trust.KeysFromLog(registryID, entries, roots)
	must(t, err)
	must(t, trust.VerifyEntries(registryID, trust.Genesis(), entries, keys))
	must(t, trust.VerifyCheckpoint(cp, entries, keys))
	if !signer.PublicKey().Equal(held.PublicKey()) {
		t.Fatal("the client's advertised key is not the agent's")
	}
}

// Without the right certificates there is no conversation at all.
func TestOnlyTheCoreWithItsCertificateReachesTheAgent(t *testing.T) {
	ctx := context.Background()
	pki, other := t.TempDir(), t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	must(t, agent.DevPKI(other, []string{"trust"}, time.Hour))
	srv := server(t, pki, "test-x", opsKey(t))

	// No client certificate: the handshake is refused.
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig}}
	if res, err := noCert.Get(srv.URL + "/v1/keys"); err == nil {
		_ = res.Body.Close()
		t.Fatalf("a client without a certificate got %d", res.StatusCode)
	}
	// A certificate from another CA: refused.
	if _, err := client(t, other, srv.URL).Signer(ctx, signing.PurposeRegistryOps); err == nil {
		t.Fatal("a client whose certificate another CA issued reached the agent")
	}
	// The right CA, but an agent certificate for a different name: refused by the client.
	cfg, err := agent.ClientTLS(filepath.Join(pki, "ca.pem"), filepath.Join(pki, "core.pem"), filepath.Join(pki, "core.key"), agent.ServerName("bank-a"))
	must(t, err)
	c, err := agentclient.New(srv.URL, cfg, "svc_gateway")
	must(t, err)
	if _, err := c.Signer(ctx, signing.PurposeRegistryOps); err == nil {
		t.Fatal("the client accepted an agent certificate issued for another agent")
	}
	if _, err := agentclient.New(strings.Replace(srv.URL, "https", "http", 1), cfg, "svc_gateway"); err == nil {
		t.Fatal("the client accepted a plain-http agent")
	}
}

// The client trusts nothing on the wire: a signature that does not verify under
// the advertised key is an error, not a signature.
func TestTheClientRejectsASignatureThatDoesNotVerify(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	advertised := opsKey(t)
	impostor := opsKey(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []agent.PublicKey{{KeyID: advertised.KeyID(), Purpose: "registry_ops",
			Algorithm: "Ed25519", Public: base64.RawURLEncoding.EncodeToString(advertised.PublicKey())}}})
	})
	mux.HandleFunc("POST /v1/sign", func(w http.ResponseWriter, r *http.Request) {
		var req agent.SignRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		b, _ := base64.RawURLEncoding.DecodeString(req.SigningObject)
		sig, _ := impostor.Sign(b)
		_ = json.NewEncoder(w).Encode(agent.SignResponse{Signature: base64.RawURLEncoding.EncodeToString(sig), KeyID: advertised.KeyID(), AgentCounter: 1})
	})
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-trust.pem"), filepath.Join(pki, "agent-trust.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)

	s, err := client(t, pki, srv.URL).Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)
	if _, err := s.Sign([]byte(`{"ctx":"x"}`)); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("an impostor's signature was accepted: %v", err)
	}
}

// An institution agent mid-rotation holds two keys of one purpose: asking for
// "the" credential key is ambiguous, and each key is reached by its id — the
// old one to vouch for its successor, the new one to prove itself.
func TestAnAgentMidRotationIsReachedByKeyID(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"bank-a"}, time.Hour))
	newKey := func(id string) *signing.LocalSigner {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		k, err := signing.NewLocalSigner(id, signing.PurposeCredentialSigning, priv)
		must(t, err)
		return k
	}
	v1, v2 := newKey("bank-a.credential_signing.v1"), newKey("bank-a.credential_signing.v2")
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: "bank-a", Environment: "dev", PerMinute: 100, PerDay: 1000},
		[]agent.Key{v1, v2}, log)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-bank-a.pem"), filepath.Join(pki, "agent-bank-a.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg, err := agent.ClientTLS(filepath.Join(pki, "ca.pem"), filepath.Join(pki, "core.pem"), filepath.Join(pki, "core.key"), agent.ServerName("bank-a"))
	must(t, err)
	c, err := agentclient.New(srv.URL, cfg, "prin_bank-admin")
	must(t, err)

	if _, err := c.Signer(ctx, signing.PurposeCredentialSigning); err == nil || !strings.Contains(err.Error(), "name one") {
		t.Fatalf("an ambiguous purpose: %v", err)
	}
	old, err := c.SignerFor(ctx, v1.KeyID())
	must(t, err)
	signed, err := signing.Build(signing.CtxKeyContinuity,
		signing.Header{Typ: signing.HeaderContinuity, IssuerInstitutionID: "bank-a", KeyID: v1.KeyID(), Alg: signing.Ed25519},
		signing.ContinuityPayload{RegistryID: "test-registry", InstitutionID: "bank-a", Purpose: "credential_signing",
			PredecessorKeyID: v1.KeyID(), SuccessorKeyID: v2.KeyID(), RecordDigest: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	must(t, err)
	sig, err := old.Sign(signed)
	must(t, err)
	if !ed25519.Verify(v1.PublicKey(), signed, sig) {
		t.Fatal("the continuity signature is not by the key it names")
	}
	if _, err := c.SignerFor(ctx, "bank-a.credential_signing.v9"); err == nil {
		t.Fatal("a signer for a key the agent does not hold")
	}
}

// The agent exports its signing log over mTLS for reconciliation, and the
// client verifies the whole chain: a log altered on the agent's disk is
// refused, not reconciled.
func TestTheSigningLogIsExportedAndVerified(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	registryID := "test-export"
	held := opsKey(t)
	logPath := filepath.Join(t.TempDir(), "signing-log.jsonl")
	signLog, err := agent.OpenSigningLog(logPath)
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, PerMinute: 1000, PerDay: 10000}, []agent.Key{held}, signLog)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-trust.pem"), filepath.Join(pki, "agent-trust.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := client(t, pki, srv.URL)

	if records, err := c.SigningLog(ctx); err != nil || len(records) != 0 {
		t.Fatalf("an empty log: %v, %v", records, err)
	}
	signer, err := c.Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)
	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for seq := 1; seq <= 3; seq++ {
		signed, err := signing.Build(signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: held.KeyID(), Alg: signing.Ed25519},
			map[string]any{"registry_id": registryID, "log_seq": seq, "prev_entry_hash": zero, "entry_type": "KEY_RETIRED", "body_digest": zero})
		must(t, err)
		_, err = signer.Sign(signed)
		must(t, err)
	}
	records, err := c.SigningLog(ctx)
	must(t, err)
	if len(records) != 3 || records[2].Counter != 3 || records[0].KeyID != held.KeyID() {
		t.Fatalf("exported %+v", records)
	}

	raw, err := os.ReadFile(logPath) //nolint:gosec // test file
	must(t, err)
	altered := strings.Replace(string(raw), held.KeyID(), "platform/registry_ops/v9", 1)
	must(t, os.WriteFile(logPath, []byte(altered), 0o600))
	if _, err := c.SigningLog(ctx); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("an altered log: %v", err)
	}
}

// A platform key rotated in the trust agent's keyring: the agent reloads it
// and refuses the old key id. The core's signer, found by purpose, fails that
// one call and signs the next with the new key — the registry keeps running
// without a gateway restart.
func TestASignerFollowsTheAgentsRotatedKey(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	v1 := opsKey(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	v2, err := signing.NewLocalSigner("platform/registry_ops/v2", signing.PurposeRegistryOps, priv)
	must(t, err)
	signLog, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: "test-follow", PerMinute: 1000, PerDay: 10000}, []agent.Key{v1}, signLog)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-trust.pem"), filepath.Join(pki, "agent-trust.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	signer, err := client(t, pki, srv.URL).Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)

	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	entry := func(seq int) map[string]any {
		return map[string]any{"registry_id": "test-follow", "log_seq": seq, "prev_entry_hash": zero, "entry_type": "KEY_RETIRED", "body_digest": zero}
	}
	if _, err := signing.Sign(signer, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry"}, entry(1)); err != nil {
		t.Fatal(err)
	}
	must(t, a.Reload([]agent.Key{v2}))
	_, err = signing.Sign(signer, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry"}, entry(2))
	var refused *agentclient.ErrRefused
	if !errors.As(err, &refused) || refused.Code != agent.ReasonWrongKey {
		t.Fatalf("signing with the replaced key: %v", err)
	}
	if signer.KeyID() != v2.KeyID() || !signer.PublicKey().Equal(v2.PublicKey()) {
		t.Fatalf("the signer still names %s", signer.KeyID())
	}
	sig, err := signing.Sign(signer, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry"}, entry(2))
	must(t, err)
	if sig.KeyID != v2.KeyID() || !ed25519.Verify(v2.PublicKey(), sig.SignedBytes, sig.Bytes) {
		t.Fatalf("the next signature is not v2's: %s", sig.KeyID)
	}
}
