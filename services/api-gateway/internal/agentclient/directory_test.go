package agentclient_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

func TestInstitutionAgentsAreParsedStrictly(t *testing.T) {
	a, b := uuid.NewString(), uuid.NewString()
	routes, err := agentclient.ParseRoutes(" " + a + "=bank-a@https://localhost:9101/ , " + b + "=bank-b@https://localhost:9102,")
	if err != nil || len(routes) != 2 {
		t.Fatalf("two institutions' agents: %+v, %v", routes, err)
	}
	for _, r := range routes {
		if r.InstitutionID.String() == a && (r.Name != "bank-a" || r.URL != "https://localhost:9101") {
			t.Fatalf("bank a's route: %+v", r)
		}
	}
	if routes, err := agentclient.ParseRoutes(""); err != nil || len(routes) != 0 {
		t.Fatalf("no agents: %+v, %v", routes, err)
	}
	for name, s := range map[string]string{
		"no agent name":                         a + "=https://localhost:9101",
		"no institution":                        "bank-a@https://localhost:9101",
		"an institution that is not an id":      "bank-a=bank-a@https://localhost:9101",
		"a malformed agent name":                a + "=Bank A@https://localhost:9101",
		"the trust agent":                       a + "=trust@https://localhost:9100",
		"plain http":                            a + "=bank-a@http://localhost:9101",
		"one institution, two agents":           a + "=bank-a@https://localhost:9101," + a + "=bank-c@https://localhost:9103",
		"one agent, two institutions":           a + "=bank-a@https://localhost:9101," + b + "=bank-a@https://localhost:9102",
		"one address, two institutions' agents": a + "=bank-a@https://localhost:9101," + b + "=bank-b@https://localhost:9101",
	} {
		if _, err := agentclient.ParseRoutes(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Each institution is reached at its own agent, which must present that
// agent's certificate: an address that leads to another bank's agent is refused
// at the handshake, and an institution with no agent has no signer at all.
func TestEachInstitutionReachesOnlyItsOwnAgent(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"bank-a", "bank-b"}, time.Hour))
	start := func(name, institution string) *httptest.Server {
		log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
		must(t, err)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		credential, err := signing.NewLocalSigner(name+".credential_signing.v1", signing.PurposeCredentialSigning, priv)
		must(t, err)
		a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: institution, Environment: "dev", PerMinute: 10, PerDay: 10},
			[]agent.Key{credential}, log)
		must(t, err)
		tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-"+name+".pem"), filepath.Join(pki, "agent-"+name+".key"), filepath.Join(pki, "ca.pem"))
		must(t, err)
		srv := httptest.NewUnstartedServer(a.Handler())
		srv.TLS = tlsConfig
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	instA, instB, instC := uuid.New(), uuid.New(), uuid.New()
	srvA, srvB := start("bank-a", instA.String()), start("bank-b", instB.String())
	material := agentclient.TLS{CAFile: filepath.Join(pki, "ca.pem"), CertFile: filepath.Join(pki, "core.pem"), KeyFile: filepath.Join(pki, "core.key")}

	dir, err := agentclient.NewDirectory([]agentclient.Route{
		{InstitutionID: instA, Name: "bank-a", URL: srvA.URL},
		// Bank C's agent is named bank-c, but its address leads to Bank B's.
		{InstitutionID: instC, Name: "bank-c", URL: srvB.URL},
	}, material, "svc_test")
	must(t, err)
	c, err := dir.For(instA)
	must(t, err)
	keys, err := c.Keys(ctx)
	if err != nil || len(keys) != 1 || !strings.HasPrefix(keys[0].KeyID, "bank-a.") {
		t.Fatalf("bank a's own agent: %+v, %v", keys, err)
	}
	c, err = dir.For(instC)
	must(t, err)
	if _, err := c.Keys(ctx); err == nil {
		t.Fatal("bank c's route reached bank b's agent")
	}
	if _, err := dir.For(instB); !errors.Is(err, agentclient.ErrNoAgent) {
		t.Fatalf("an institution with no agent: %v", err)
	}
}

// trustctl prints this refusal to operators, and the drill reads it: the key
// is named as before, and callers can still test for it.
func TestAKeyNotHeldIsNamed(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"bank-a"}, time.Hour))
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner("bank-a.credential_signing.v1", signing.PurposeCredentialSigning, priv)
	must(t, err)
	a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: "bank-a", Environment: "dev", PerMinute: 10, PerDay: 10},
		[]agent.Key{k}, log)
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
	_, err = c.SignerFor(ctx, "bank-a.credential_signing.v9")
	if !errors.Is(err, agentclient.ErrKeyNotHeld) || !strings.Contains(err.Error(), `holds no key "bank-a.credential_signing.v9"`) {
		t.Fatalf("a key the agent does not hold: %v", err)
	}
}
