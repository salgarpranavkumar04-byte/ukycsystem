//go:build dev

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/devwiring"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/providers/standin"
	"ukyc/services/api-gateway/internal/server"
	"ukyc/services/api-gateway/internal/service"
)

// lockedBuffer collects the service's logs while its workers are running.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// noUnwrap is the audit sink for generating keys, which never unwraps.
type noUnwrap struct{}

func (noUnwrap) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return fmt.Errorf("the key-generation provider must not unwrap")
}

// gateway is an assembled service: the same wiring cmd/api-gateway-dev runs,
// with its background work going and its API served over HTTP.
type gateway struct {
	pool     *pgxpool.Pool
	tenantID uuid.UUID
	instID   uuid.UUID
	srv      *httptest.Server
	logs     *lockedBuffer
}

func newGateway(t *testing.T) *gateway {
	t.Helper()
	return newGatewayWith(t, nil, nil)
}

// newGatewayWith builds a gateway; with a trust agent, the gateway's keyring
// holds no platform key and every registry_ops signature goes through the agent.
// configure, when given, adjusts the settings before the service is built.
func newGatewayWith(t *testing.T, trustAgent *service.TrustAgent, configure func(*service.Settings)) *gateway {
	t.Helper()
	return newGatewayFor(t, trustAgent, nil, configure)
}

// servedInstitution is an institution that exists before the gateway starts —
// registered in its trust registry — with the policy it runs under.
type servedInstitution struct {
	tenantID, institutionID uuid.UUID
	policy                  string
}

// newGatewayFor builds a gateway for an institution: a new one, inserted
// directly, or one already registered.
func newGatewayFor(t *testing.T, trustAgent *service.TrustAgent, existing *servedInstitution, configure func(*service.Settings)) *gateway {
	t.Helper()
	ctx := context.Background()
	pool := connect(t, "APP_DSN")
	migrator := connect(t, "MIGRATE_DSN")
	g := &gateway{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), logs: &lockedBuffer{}}

	args, err := devwiring.IssuerArgs()
	must(t, err)
	_, err = migrator.Exec(ctx, devwiring.SeedIssuerSQL, args...)
	must(t, err)

	policy := fmt.Sprintf(policyYAML, g.instID)
	if existing != nil {
		g.tenantID, g.instID, policy = existing.tenantID, existing.institutionID, existing.policy
	} else {
		_, err = pool.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','gateway bank')`, g.tenantID)
		must(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
			VALUES ($1,$2,$3,'Gateway Bank','ACTIVE','dev')`, g.instID, g.tenantID, "LEI-"+g.instID.String())
		must(t, err)
	}

	// The trust material a gateway starts with, created exactly as trustctl
	// creates it.
	secrets := t.TempDir()
	keys, err := keyprovider.NewLocalKeyring(secrets, "dev", noUnwrap{})
	must(t, err)
	for _, p := range keyprovider.KEKPurposes() {
		_, err := keys.GenerateKEK(g.instID.String(), p)
		must(t, err)
	}
	_, err = keys.GenerateDigestKeys()
	must(t, err)
	if trustAgent == nil {
		_, err = keys.GeneratePlatformSigningKey(signing.PurposeRegistryOps)
		must(t, err)
	}

	policies := t.TempDir()
	must(t, os.WriteFile(filepath.Join(policies, "gateway-bank.yaml"), []byte(policy), 0o600))

	logger := slog.New(slog.NewJSONHandler(g.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	settings := service.Settings{
		Env: "dev", SecretsPath: secrets, BlobPath: t.TempDir(), PolicyPath: policies,
		Name: "gateway-test-" + uuid.NewString()[:8],
		// Scoped to this test's tenant: the development database is shared, and
		// background work that swept every tenant would move another test's
		// records underneath it.
		Tenants:     []uuid.UUID{g.tenantID},
		JobInterval: 100 * time.Millisecond,
		Checkpoint:  checkpoint.Policy{Every: 5, Interval: time.Second},
		Logger:      logger,
	}
	if trustAgent != nil {
		settings.TrustAgent = *trustAgent
	}
	if configure != nil {
		configure(&settings)
	}
	must(t, devwiring.Extend(ctx, pool, &settings))
	svc, err := service.Build(ctx, pool, settings)
	must(t, err)

	runCtx, stop := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() {
		defer close(ran)
		svc.Run(runCtx)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-ran:
		case <-time.After(30 * time.Second):
			t.Error("the service did not stop when its context was cancelled")
		}
	})

	srv := server.NewServer(&config.Config{Port: "0"}, logger, nil, nil,
		server.Options{API: svc.API, Authenticator: svc.Authenticator, Idempotency: svc.Idempotency})
	g.srv = httptest.NewServer(srv.Handler())
	t.Cleanup(g.srv.Close)
	return g
}

// key mints an API key for the gateway's tenant.
func (g *gateway) key(t *testing.T, roles ...auth.Role) string {
	t.Helper()
	return g.keyFor(t, g.tenantID, roles...)
}

// keyFor mints an API key for any tenant.
func (g *gateway) keyFor(t *testing.T, tenant uuid.UUID, roles ...auth.Role) string {
	t.Helper()
	key, err := auth.GenerateKey("dev")
	must(t, err)
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = string(r)
	}
	_, err = g.pool.Exec(context.Background(), `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'gateway test key',$3,$4,$5,'ACTIVE')`, uuid.Must(uuid.NewV7()), tenant, key.Prefix, key.Hash, names)
	must(t, err)
	return key.Plaintext
}

type call struct {
	status int
	body   map[string]any
	raw    []byte
}

func (c call) str(field string) string {
	s, _ := c.body[field].(string)
	return s
}

func (g *gateway) do(t *testing.T, key, method, path string, body any) call {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		must(t, err)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, g.srv.URL+path, reader)
	must(t, err)
	req.Header.Set("Authorization", "Bearer "+key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Idempotency-Key", "gw-"+uuid.NewString())
	}
	res, err := g.srv.Client().Do(req)
	must(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	out := call{status: res.StatusCode, raw: raw}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

func (g *gateway) expect(t *testing.T, key, method, path string, body any, status int) call {
	t.Helper()
	got := g.do(t, key, method, path, body)
	if got.status != status {
		t.Fatalf("%s %s: status %d, want %d: %s", method, path, got.status, status, got.raw)
	}
	return got
}

// until polls an endpoint until check passes, and fails with what it last saw.
func (g *gateway) until(t *testing.T, key, path string, what string, check func(call) bool) call {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last call
	for time.Now().Before(deadline) {
		last = g.do(t, key, http.MethodGet, path, nil)
		if last.status == http.StatusOK && check(last) {
			return last
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("waited for %s at %s; last response %d %s", what, path, last.status, last.raw)
	return last
}

// The gateway carries a session from a document pull to a verified identity
// block with no test driving the domain: the API accepts the request, the
// outbox relay runs the checks, and the sweeps advance what is left
// (Gate 1A, known issue 4).
func TestTheGatewayRunsOnboardingWithoutBeingDriven(t *testing.T) {
	g := newGateway(t)
	onboarding := g.key(t, auth.RoleOnboarding)
	reviewer := g.key(t, auth.RoleReviewer)
	auditor := g.key(t, auth.RoleAuditReader)

	created := g.expect(t, onboarding, http.MethodPost, "/api/v1/verification-sessions",
		map[string]any{"subtype": "INITIAL"}, http.StatusCreated)
	session := created.str("session_id")
	sessionPath := "/api/v1/verification-sessions/" + session

	g.expect(t, onboarding, http.MethodPost, sessionPath+"/consents", map[string]any{
		"consent_type": "SOURCE_DOCUMENT_FETCH", "text_version": "fetch-v1", "valid_until": "2099-01-01T00:00:00Z",
	}, http.StatusCreated)
	g.expect(t, onboarding, http.MethodPost, sessionPath+"/ovd-sources", map[string]any{
		"subject_ref": "fx-pass-001", "document_type": "DRIVING_LICENCE",
	}, http.StatusCreated)

	// Nothing else is called: the document checks run because the gateway's own
	// worker claimed them from the outbox.
	g.until(t, onboarding, sessionPath, "the document stage to finish",
		func(c call) bool { return c.str("waiting_for") == "CAPTURE" })

	g.expect(t, onboarding, http.MethodPost, sessionPath+"/captures", map[string]any{
		"capture_ref": standin.CaptureSubject("fx-pass-001", uuid.Must(uuid.NewV7())),
	}, http.StatusAccepted)

	verified := g.until(t, onboarding, sessionPath, "the session to be verified",
		func(c call) bool { return c.str("state") == "VERIFIED" || c.str("state") == "REJECTED" })
	if verified.str("state") != "VERIFIED" {
		t.Fatalf("session %s", verified.raw)
	}
	block := g.expect(t, onboarding, http.MethodGet, "/api/v1/identity-blocks/"+verified.str("block_id"), nil, http.StatusOK)
	if block.str("state") != "ACTIVE" {
		t.Fatalf("block %s", block.raw)
	}
	checks := g.expect(t, reviewer, http.MethodGet, sessionPath+"/checks", nil, http.StatusOK)
	if list, _ := checks.body["checks"].([]any); len(list) < 6 {
		t.Fatalf("checks %s", checks.raw)
	}

	// The checkpoint job signs the chain on its own cadence, and what it signs
	// verifies against the platform key the gateway loaded from its keyring.
	cp := g.until(t, auditor, "/api/v1/audit/checkpoints/latest", "a checkpoint to be issued",
		func(c call) bool { return c.str("signature") != "" })
	if cp.body["acknowledged"] != false || cp.str("signer_key_id") != "platform/registry_ops/v1" {
		t.Fatalf("checkpoint %s", cp.raw)
	}
	seq, _ := cp.body["checkpoint_seq"].(float64)
	acked := g.expect(t, auditor, http.MethodPost,
		fmt.Sprintf("/api/v1/audit/checkpoints/%d/acknowledge", int64(seq)),
		map[string]any{"head_hash": cp.str("head_hash")}, http.StatusOK)
	if acked.body["acknowledged"] != true {
		t.Fatalf("acknowledgement %s", acked.raw)
	}

}

// onboard takes a fixture subject through the API the way an institution
// would, and returns the session once it has stopped moving: decided, in
// review, or waiting for a document that will not come.
func (g *gateway) onboard(t *testing.T, key, fixture string, consents ...string) call {
	t.Helper()
	created := g.expect(t, key, http.MethodPost, "/api/v1/verification-sessions",
		map[string]any{"subtype": "INITIAL"}, http.StatusCreated)
	path := "/api/v1/verification-sessions/" + created.str("session_id")
	for _, c := range append([]string{"SOURCE_DOCUMENT_FETCH"}, consents...) {
		g.expect(t, key, http.MethodPost, path+"/consents", map[string]any{
			"consent_type": c, "text_version": strings.ToLower(c) + "-v1", "valid_until": "2099-01-01T00:00:00Z",
		}, http.StatusCreated)
	}
	g.expect(t, key, http.MethodPost, path+"/ovd-sources", map[string]any{
		"subject_ref": fixture, "document_type": "DRIVING_LICENCE",
	}, http.StatusCreated)

	settled := func(c call) bool {
		switch c.str("state") {
		case "VERIFIED", "REJECTED", "MANUAL_REVIEW", "EXPIRED", "CANCELLED":
			return true
		}
		return c.str("waiting_for") == "CAPTURE"
	}
	got := g.until(t, key, path, fixture+"'s document stage", settled)
	if got.str("waiting_for") != "CAPTURE" {
		return got
	}
	g.expect(t, key, http.MethodPost, path+"/captures", map[string]any{
		"capture_ref": standin.CaptureSubject(fixture, uuid.Must(uuid.NewV7())),
	}, http.StatusAccepted)
	return g.until(t, key, path, fixture+"'s decision", func(c call) bool {
		return settled(c) && c.str("waiting_for") != "CAPTURE"
	})
}

// What the running service logged — HTTP server, outbox relay, check workers
// and every sweep, at debug level, across passing and failing subjects — holds
// no fixture identifier and nothing shaped like personal data (Gate 1A item 4).
func TestTheGatewayLogsNothingPersonal(t *testing.T) {
	g := newGateway(t)
	key := g.key(t, auth.RoleOnboarding)

	for fixture, want := range map[string]string{
		"fx-pass-001":         "VERIFIED",
		"fx-docsig-fail-002":  "REJECTED",
		"fx-lowquality-007":   "REJECTED",
		"fx-sanctions-010":    "MANUAL_REVIEW",
		"fx-bioauth-fail-011": "MANUAL_REVIEW",
	} {
		if got := g.onboard(t, key, fixture); got.str("state") != want {
			t.Fatalf("%s ended %s, want %s: %s", fixture, got.str("state"), want, got.raw)
		}
	}
	// A request the API refuses is logged too.
	g.expect(t, key, http.MethodPost, "/api/v1/verification-sessions/"+uuid.NewString()+"/ovd-sources",
		map[string]any{"subject_ref": "fx-pass-001", "document_type": "DRIVING_LICENCE"}, http.StatusNotFound)

	requireCleanLogs(t, g.logs.String(), 10)
}

// A session nobody finishes ends by itself: the expiry sweep closes it once its
// TTL has passed (§30.4 TIMER).
func TestTheGatewayExpiresAbandonedSessions(t *testing.T) {
	g := newGateway(t)
	onboarding := g.key(t, auth.RoleOnboarding)

	created := g.expect(t, onboarding, http.MethodPost, "/api/v1/verification-sessions",
		map[string]any{"subtype": "INITIAL"}, http.StatusCreated)
	session := created.str("session_id")

	// The TTL is hours away; moving the deadline is what a test can do that
	// waiting cannot.
	_, err := g.pool.Exec(context.Background(),
		`UPDATE verification_sessions SET expires_at = now() - interval '1 minute' WHERE session_id = $1 AND tenant_id = $2`,
		uuid.MustParse(session), g.tenantID)
	must(t, err)

	g.until(t, onboarding, "/api/v1/verification-sessions/"+session, "the session to expire",
		func(c call) bool { return c.str("state") == "EXPIRED" })

	// The block provisioned for the session goes with it, rather than being
	// left provisional forever (§30.9).
	var blockState string
	must(t, g.pool.QueryRow(context.Background(),
		`SELECT state FROM identity_blocks WHERE block_id = $1`, uuid.MustParse(created.str("block_id"))).Scan(&blockState))
	if blockState != "DISCARDED" {
		t.Fatalf("the provisional block is %s, want DISCARDED", blockState)
	}
}

// With a trust agent configured, the gateway holds no platform key at all: its
// audit checkpoints are signed in the agent's process, recorded in the agent's
// signing log, and verify under the agent's key (Sprint 1.4 batch 3).
func TestTheGatewaySignsCheckpointsThroughTheTrustAgent(t *testing.T) {
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust"}, time.Hour))
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	held, err := signing.NewLocalSigner("platform/registry_ops/v1", signing.PurposeRegistryOps, priv)
	must(t, err)
	logPath := filepath.Join(t.TempDir(), "signing-log.jsonl")
	signLog, err := agent.OpenSigningLog(logPath)
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: "test-gateway", PerMinute: 1000, PerDay: 10000},
		[]agent.Key{held}, signLog)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-trust.pem"), filepath.Join(pki, "agent-trust.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	agentSrv := httptest.NewUnstartedServer(a.Handler())
	agentSrv.TLS = tlsConfig
	agentSrv.StartTLS()
	t.Cleanup(agentSrv.Close)

	g := newGatewayWith(t, &service.TrustAgent{URL: agentSrv.URL, CAFile: filepath.Join(pki, "ca.pem"),
		CertFile: filepath.Join(pki, "core.pem"), KeyFile: filepath.Join(pki, "core.key")}, nil)
	onboarding := g.key(t, auth.RoleOnboarding)
	auditor := g.key(t, auth.RoleAuditReader)
	if got := g.onboard(t, onboarding, "fx-pass-001"); got.str("state") != "VERIFIED" {
		t.Fatalf("onboarding ended %s", got.str("state"))
	}
	cp := g.until(t, auditor, "/api/v1/audit/checkpoints/latest", "a checkpoint signed through the agent",
		func(c call) bool { return c.str("signature") != "" })
	if cp.str("signer_key_id") != held.KeyID() || cp.str("signer_public_key") != base64.RawURLEncoding.EncodeToString(held.PublicKey()) {
		t.Fatalf("checkpoint %s is not the agent's key's", cp.raw)
	}
	signed, _ := base64.RawURLEncoding.DecodeString(cp.str("signed_bytes"))
	sig, _ := base64.RawURLEncoding.DecodeString(cp.str("signature"))
	if _, err := signing.Verify(held.RegistryKey(), signing.CtxAuditCheckpoint, signed, sig); err != nil {
		t.Fatalf("the checkpoint does not verify under the agent's key: %v", err)
	}
	records, err := agent.ReadSigningLog(logPath)
	must(t, err)
	found := false
	for _, r := range records {
		found = found || (r.Ctx == string(signing.CtxAuditCheckpoint) && r.RequestedBy == "svc_gateway")
	}
	if !found {
		t.Fatalf("the agent's signing log has no audit checkpoint signature: %+v", records)
	}
}

// trustAgent starts a trust-mode agent over mTLS for a registry, and returns
// how the gateway reaches it and the key it holds.
//
// Its development PKI also issues a certificate for an agent named "bank", in
// the directory of CAFile, so an institution's agent can be served under the
// same CA the gateway trusts.
func trustAgent(t *testing.T, registryID string, more ...signing.Purpose) (*service.TrustAgent, *signing.LocalSigner) {
	t.Helper()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"trust", "bank"}, time.Hour))
	platformKey := func(p signing.Purpose) *signing.LocalSigner {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		k, err := signing.NewLocalSigner("platform/"+string(p)+"/v1", p, priv)
		must(t, err)
		return k
	}
	held := platformKey(signing.PurposeRegistryOps)
	keys := []agent.Key{held}
	for _, p := range more {
		keys = append(keys, platformKey(p))
	}
	signLog, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, PerMinute: 1000, PerDay: 10000},
		keys, signLog)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-trust.pem"), filepath.Join(pki, "agent-trust.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &service.TrustAgent{URL: srv.URL, CAFile: filepath.Join(pki, "ca.pem"),
		CertFile: filepath.Join(pki, "core.pem"), KeyFile: filepath.Join(pki, "core.key")}, held
}

// The assembled gateway serves the trust registry: its registry_ops key is in
// the trust agent, the registry is bootstrapped by the root the way trustctl
// does it, governance registers an institution over HTTP, and the gateway
// checkpoints the registry on its own. Any tenant then verifies it all from
// the API against the pinned root (Sprint 1.4 batch 4).
func TestTheGatewayServesTheTrustRegistry(t *testing.T) {
	ctx := context.Background()
	registryID := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ta, held := trustAgent(t, registryID)
	_, rootKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	root, err := signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, rootKey)
	must(t, err)
	roots := []trust.Root{{KeyID: root.KeyID(), Public: root.PublicKey()}}

	g := newGatewayWith(t, ta, func(s *service.Settings) {
		s.RegistryID, s.Roots = registryID, roots
		s.RegistryCheckpoint = trust.CheckpointPolicy{Every: 2, Interval: time.Second}
	})
	// Bootstrap, as trustctl root certify + registry certify do: the root
	// certifies the agent's key, and the registry appends that first.
	cert, err := trust.SignCertification(root, trust.Certification{
		RegistryID: registryID, CertifiedKeyID: held.KeyID(), Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(held.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	governor := g.platformKey(t, auth.RoleGovernance)
	// Before the bootstrap, the registry refuses to sign: its key is uncertified.
	if res := g.do(t, governor, http.MethodPost, "/api/v1/admin/institutions", registration()); res.status != http.StatusServiceUnavailable {
		t.Fatalf("a registration before the root certified the registry key: %d %s", res.status, res.raw)
	}
	bootstrap(t, g, ta, roots, registryID, cert)

	reg := g.expect(t, governor, http.MethodPost, "/api/v1/admin/institutions", registration(), http.StatusCreated)
	if reg.str("state") != "REGISTERED" {
		t.Fatalf("registration %s", reg.raw)
	}
	reader := g.key(t, auth.RoleOnboarding)
	cp := g.until(t, reader, "/api/v1/trust/registry/checkpoints/latest", "a registry checkpoint",
		func(c call) bool { return c.str("signature") != "" && c.body["tree_size"] == float64(2) })
	if cp.str("signer_key_id") != held.KeyID() {
		t.Fatalf("checkpoint %s", cp.raw)
	}
	var entries []trust.Entry
	page := g.expect(t, reader, http.MethodGet, "/api/v1/trust/registry/entries", nil, http.StatusOK)
	var decoded struct {
		Entries []struct {
			LogSeq      int64           `json:"log_seq"`
			EntryType   string          `json:"entry_type"`
			Body        json.RawMessage `json:"body"`
			BodyDigest  string          `json:"body_digest"`
			PrevHash    string          `json:"prev_entry_hash"`
			EntryHash   string          `json:"entry_hash"`
			SignedBytes string          `json:"signed_bytes"`
			Signature   string          `json:"signature"`
			SignerKeyID string          `json:"signer_key_id"`
		} `json:"entries"`
	}
	must(t, json.Unmarshal(page.raw, &decoded))
	d := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	for _, e := range decoded.Entries {
		entries = append(entries, trust.Entry{RegistryID: registryID, LogSeq: e.LogSeq, Type: trust.EntryType(e.EntryType), Body: e.Body,
			BodyDigest: d(e.BodyDigest), PrevHash: d(e.PrevHash), EntryHash: d(e.EntryHash), SignedBytes: d(e.SignedBytes),
			Signature: d(e.Signature), SignerKeyID: e.SignerKeyID})
	}
	keys, err := trust.KeysFromLog(registryID, entries, roots)
	must(t, err)
	must(t, trust.VerifyEntries(registryID, trust.Genesis(), entries, keys))
	_ = ctx
}

// A gateway will not serve a registry with a key it holds itself.
func TestARegistryRequiresTheTrustAgent(t *testing.T) {
	ctx := context.Background()
	pool := connect(t, "APP_DSN")
	secrets := t.TempDir()
	keys, err := keyprovider.NewLocalKeyring(secrets, "dev", noUnwrap{})
	must(t, err)
	_, err = keys.GenerateDigestKeys()
	must(t, err)
	_, err = keys.GeneratePlatformSigningKey(signing.PurposeRegistryOps)
	must(t, err)
	_, err = service.Build(ctx, pool, service.Settings{
		Env: "dev", SecretsPath: secrets, BlobPath: t.TempDir(), PolicyPath: t.TempDir(), Name: "no-agent",
		RegistryID: "test-no-agent", Roots: []trust.Root{{KeyID: "r", Public: make([]byte, 32)}},
	})
	if err == nil || !strings.Contains(err.Error(), "TRUST_AGENT_URL") {
		t.Fatalf("a gateway served a registry with its own key: %v", err)
	}
	// Institution agents sign credentials only a registry receipts: without
	// one, the gateway does not start.
	_, err = service.Build(ctx, pool, service.Settings{
		Env: "dev", SecretsPath: secrets, BlobPath: t.TempDir(), PolicyPath: t.TempDir(), Name: "no-registry",
		InstitutionAgents: []agentclient.Route{{InstitutionID: uuid.New(), Name: "bank-a", URL: "https://localhost:9101"}},
	})
	if err == nil || !strings.Contains(err.Error(), "TRUST_REGISTRY_ID") {
		t.Fatalf("a gateway routed issuance with no registry: %v", err)
	}
}

// Issuance is receipted by the trust agent's trust_log key: a gateway routing
// institutions to their agents does not start without one, and with one it
// has a receipt service.
func TestIssuanceNeedsTheTrustLogKey(t *testing.T) {
	ctx := context.Background()
	pool := connect(t, "APP_DSN")
	secrets := t.TempDir()
	keys, err := keyprovider.NewLocalKeyring(secrets, "dev", noUnwrap{})
	must(t, err)
	_, err = keys.GenerateDigestKeys()
	must(t, err)
	settings := func(ta *service.TrustAgent, registryID string) service.Settings {
		return service.Settings{
			Env: "dev", SecretsPath: secrets, BlobPath: t.TempDir(), PolicyPath: t.TempDir(), Name: "issuance-" + uuid.NewString()[:8],
			RegistryID: registryID, Roots: []trust.Root{{KeyID: "r", Public: make([]byte, 32)}}, TrustAgent: *ta,
			InstitutionAgents: []agentclient.Route{{InstitutionID: uuid.New(), Name: "bank-a", URL: "https://localhost:9101"}},
		}
	}
	registryID := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ta, _ := trustAgent(t, registryID)
	if _, err := service.Build(ctx, pool, settings(ta, registryID)); err == nil || !strings.Contains(err.Error(), "trust_log") {
		t.Fatalf("a gateway issued with no trust_log key: %v", err)
	}
	registryID = "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ta, _ = trustAgent(t, registryID, signing.PurposeTrustLog)
	svc, err := service.Build(ctx, pool, settings(ta, registryID))
	must(t, err)
	if svc.Receipts == nil || svc.Agents == nil {
		t.Fatal("a gateway with a trust_log key and institution agents has no receipt service")
	}
}

func registration() map[string]any {
	// A real key: the registry refuses a weak one, such as all zeros.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return map[string]any{
		"legal_entity_ref": "LEI-GW-" + uuid.NewString()[:8], "display_name": "Gateway Registered Bank", "environment": "dev",
		"admin_key_id": "gw-bank-" + uuid.NewString()[:8] + ".institution_admin.v1", "admin_public_key": base64.RawURLEncoding.EncodeToString(pub),
	}
}

// bootstrap appends the root certification through the agent.
func bootstrap(t *testing.T, g *gateway, ta *service.TrustAgent, roots []trust.Root, registryID string, cert trust.CertificationBody) {
	t.Helper()
	ctx := context.Background()
	tlsConfig, err := agent.ClientTLS(ta.CAFile, ta.CertFile, ta.KeyFile, agent.ServerName("trust"))
	must(t, err)
	client, err := agentclient.New(ta.URL, tlsConfig, "svc_trustctl")
	must(t, err)
	signer, err := client.Signer(ctx, signing.PurposeRegistryOps)
	must(t, err)
	k := func(p string) []byte { return []byte("bootstrap-" + p + "-key-0123456789abcdefghijklmnop") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	app, err := applier.New(g.pool, digests)
	must(t, err)
	platform, err := trust.PlatformTenant(ctx, g.pool)
	must(t, err)
	l, err := trust.NewLog(app, g.pool, signer, roots, registryID, platform, "svc_trustctl")
	must(t, err)
	_, err = l.Append(ctx, trust.EntryRootCertification, cert)
	must(t, err)
}

// platformKey mints a key in the platform tenant.
func (g *gateway) platformKey(t *testing.T, roles ...auth.Role) string {
	t.Helper()
	platform, err := trust.PlatformTenant(context.Background(), g.pool)
	must(t, err)
	return g.keyFor(t, platform, roles...)
}

// registryGateway is a gateway serving a bootstrapped trust registry: its
// registry_ops key in a trust agent, certified by a root it pins.
func registryGateway(t *testing.T) (*gateway, string, []trust.Root) {
	t.Helper()
	registryID := "test-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	ta, held := trustAgent(t, registryID)
	_, rootKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	root, err := signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, rootKey)
	must(t, err)
	roots := []trust.Root{{KeyID: root.KeyID(), Public: root.PublicKey()}}
	g := newGatewayWith(t, ta, func(s *service.Settings) { s.RegistryID, s.Roots = registryID, roots })
	cert, err := trust.SignCertification(root, trust.Certification{
		RegistryID: registryID, CertifiedKeyID: held.KeyID(), Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(held.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	bootstrap(t, g, ta, roots, registryID, cert)
	return g, registryID, roots
}
