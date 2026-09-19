package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/credential"
)

// The issuer must tell a refusal (fail the job) from an agent it cannot reach
// (retry): the adapter maps each way an agent can decline to an AgentRefusal,
// and leaves a transport failure a plain error.
func TestAgentSignersTellRefusalsFromOutages(t *testing.T) {
	ctx := context.Background()
	pki := t.TempDir()
	if err := agent.DevPKI(pki, []string{"bank"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	inst := uuid.New()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key, err := signing.NewLocalSigner(inst.String()+".credential_signing.v1", signing.PurposeCredentialSigning, priv)
	if err != nil {
		t.Fatal(err)
	}
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: inst.String(), Environment: "dev", PerMinute: 10, PerDay: 10},
		[]agent.Key{key}, log)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-bank.pem"), filepath.Join(pki, "agent-bank.key"), filepath.Join(pki, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	material := agentclient.TLS{CAFile: filepath.Join(pki, "ca.pem"), CertFile: filepath.Join(pki, "core.pem"), KeyFile: filepath.Join(pki, "core.key")}
	dir, err := agentclient.NewDirectory([]agentclient.Route{{InstitutionID: inst, Name: "bank", URL: srv.URL}}, material, issuanceActor)
	if err != nil {
		t.Fatal(err)
	}
	signers := agentSigners{agents: dir}
	notACredential, err := signing.Build(signing.CtxCredential, signing.Header{Typ: "PortableCredential", IssuerInstitutionID: inst.String(),
		KeyID: key.KeyID(), Alg: signing.Ed25519}, map[string]any{"x": 1})
	if err != nil {
		t.Fatal(err)
	}

	refused := func(err error) string {
		var r *credential.AgentRefusal
		if errors.As(err, &r) {
			return r.Code
		}
		return ""
	}
	if _, err := signers.Sign(ctx, uuid.New(), key.KeyID(), notACredential, "job"); refused(err) != "NO_AGENT" {
		t.Fatalf("an institution with no agent: %v", err)
	}
	if _, err := signers.Sign(ctx, inst, inst.String()+".credential_signing.v9", notACredential, "job"); refused(err) != "KEY_NOT_HELD" {
		t.Fatalf("a key the agent does not hold: %v", err)
	}
	if _, err := signers.Sign(ctx, inst, key.KeyID(), notACredential, "job"); refused(err) != agent.ReasonSchemaInvalid {
		t.Fatalf("an object the agent's schema refuses: %v", err)
	}
	srv.Close()
	if _, err := signers.Sign(ctx, inst, key.KeyID(), notACredential, "job"); err == nil || refused(err) != "" {
		t.Fatalf("an agent that is down is an outage, not a refusal: %v", err)
	}
}
