//go:build dev

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// bankAgent is an institution's signing agent, served over mTLS from the
// bank's own keyring, and the bank's client for it.
type bankAgent struct {
	agent   *agent.Agent
	client  *agentclient.Client
	keyring *keyprovider.LocalKeyringProvider
	name    string
	logPath string
}

func (b *bankAgent) keys(t *testing.T) []agent.Key {
	t.Helper()
	var out []agent.Key
	for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning} {
		versions, err := b.keyring.InstitutionSigners(b.name, p)
		must(t, err)
		for _, k := range versions {
			out = append(out, k)
		}
	}
	return out
}

// reload re-reads the keyring, as the agent does on SIGHUP.
func (b *bankAgent) reload(t *testing.T) { t.Helper(); must(t, b.agent.Reload(b.keys(t))) }

func startBankAgent(t *testing.T, keyring *keyprovider.LocalKeyringProvider, name, institutionID string) *bankAgent {
	t.Helper()
	pki := t.TempDir()
	must(t, agent.DevPKI(pki, []string{"bank"}, time.Hour))
	b := &bankAgent{keyring: keyring, name: name, logPath: filepath.Join(t.TempDir(), "signing-log.jsonl")}
	signLog, err := agent.OpenSigningLog(b.logPath)
	must(t, err)
	b.agent, err = agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: institutionID, Environment: "dev", PerMinute: 100, PerDay: 1000},
		b.keys(t), signLog)
	must(t, err)
	tlsConfig, err := agent.ServerTLS(filepath.Join(pki, "agent-bank.pem"), filepath.Join(pki, "agent-bank.key"), filepath.Join(pki, "ca.pem"))
	must(t, err)
	srv := httptest.NewUnstartedServer(b.agent.Handler())
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	clientTLS, err := agent.ClientTLS(filepath.Join(pki, "ca.pem"), filepath.Join(pki, "core.pem"), filepath.Join(pki, "core.key"), agent.ServerName("bank"))
	must(t, err)
	b.client, err = agentclient.New(srv.URL, clientTLS, "prin_bank-admin")
	must(t, err)
	return b
}

// sign has the bank's agent sign with one named key.
func (b *bankAgent) sign(t *testing.T, keyID string, signed []byte) string {
	t.Helper()
	s, err := b.client.SignerFor(context.Background(), keyID)
	must(t, err)
	sig, err := s.Sign(signed)
	must(t, err)
	return base64.RawURLEncoding.EncodeToString(sig)
}

// registryEntries reads the registry as a participant does, over the API.
func registryEntries(t *testing.T, g *gateway, key, registryID string) []trust.Entry {
	t.Helper()
	page := g.expect(t, key, http.MethodGet, "/api/v1/trust/registry/entries", nil, http.StatusOK)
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
	var entries []trust.Entry
	for _, e := range decoded.Entries {
		entries = append(entries, trust.Entry{RegistryID: registryID, LogSeq: e.LogSeq, Type: trust.EntryType(e.EntryType), Body: e.Body,
			BodyDigest: d(e.BodyDigest), PrevHash: d(e.PrevHash), EntryHash: d(e.EntryHash), SignedBytes: d(e.SignedBytes),
			Signature: d(e.Signature), SignerKeyID: e.SignerKeyID})
	}
	return entries
}

// A bank's own signing agent — its keys in its own keyring, reached over mTLS —
// makes every signature its key registrations need. The assembled gateway
// admits, activates and rotates the keys; an operator's local disable takes a
// key out of the agent at the next reload; and another tenant re-verifies all
// of it from the API against the pinned root (Sprint 1.4 batch 5).
func TestABanksAgentRegistersAndRotatesItsKeysThroughTheGateway(t *testing.T) {
	ctx := context.Background()
	g, registryID, roots := registryGateway(t)
	governor := g.platformKey(t, auth.RoleGovernance)

	// The bank names its keyring before the registry knows the bank, and brings
	// its admin key to registration.
	name := "bank-" + uuid.NewString()[:8]
	keyring, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", noUnwrap{})
	must(t, err)
	for _, p := range []signing.Purpose{signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning} {
		_, err := keyring.GenerateInstitutionSigningKey(name, p)
		must(t, err)
	}
	admin, err := keyring.InstitutionSigner(name, signing.PurposeInstitutionAdmin)
	must(t, err)
	reg := g.expect(t, governor, http.MethodPost, "/api/v1/admin/institutions", map[string]any{
		"legal_entity_ref": "LEI-AGENT-" + uuid.NewString()[:8], "display_name": "Agent Bank", "environment": "dev",
		"admin_key_id": admin.KeyID(), "admin_public_key": base64.RawURLEncoding.EncodeToString(admin.PublicKey()), "can_issue": true,
	}, http.StatusCreated)
	institutionID := reg.str("institution_id")
	bank := startBankAgent(t, keyring, name, institutionID)

	pop, err := trust.PoPFor(registryID, uuid.MustParse(institutionID), admin.KeyID(), signing.PurposeInstitutionAdmin, admin.PublicKey(), "dev", reg.str("nonce"))
	must(t, err)
	g.expect(t, governor, http.MethodPost, "/api/v1/admin/institutions/"+institutionID+"/verification",
		map[string]any{"nonce": reg.str("nonce"), "signature": bank.sign(t, admin.KeyID(), pop)}, http.StatusOK)
	g.expect(t, governor, http.MethodPost, "/api/v1/admin/institutions/"+institutionID+"/activate",
		map[string]any{"can_issue": true, "can_rely": false}, http.StatusOK)
	issuer := g.keyFor(t, uuid.MustParse(reg.str("tenant_id")), auth.RoleIssuerAdmin)

	register := func(k *signing.LocalSigner, previous string) call {
		t.Helper()
		nonce := g.expect(t, issuer, http.MethodPost, "/api/v1/trust/registry/nonces", nil, http.StatusCreated).str("nonce")
		r := trust.KeyRecord{
			RegistryID: registryID, InstitutionID: institutionID, KeyID: k.KeyID(), Purpose: string(k.Purpose()), Alg: "Ed25519",
			PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey()), Environment: "dev", PreviousKeyID: previous,
			ValidUntil: time.Now().Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonce,
		}
		pop, err := r.PoP()
		must(t, err)
		cosign, err := r.Cosign(admin.KeyID())
		must(t, err)
		body := map[string]any{
			"record": map[string]any{
				"registry_id": r.RegistryID, "institution_id": r.InstitutionID, "key_id": r.KeyID, "purpose": r.Purpose,
				"alg": r.Alg, "public_key": r.PublicKey, "environment": r.Environment, "previous_key_id": r.PreviousKeyID,
				"valid_until": r.ValidUntil, "registry_nonce": r.RegistryNonce,
			},
			"pop_signature": bank.sign(t, k.KeyID(), pop), "admin_signature": bank.sign(t, admin.KeyID(), cosign),
		}
		if previous != "" {
			cont, err := r.Continuity()
			must(t, err)
			body["continuity_signature"] = bank.sign(t, previous, cont)
		}
		return g.expect(t, issuer, http.MethodPost, "/api/v1/trust/key-registrations", body, http.StatusCreated)
	}

	v1, err := keyring.InstitutionSigner(name, signing.PurposeCredentialSigning)
	must(t, err)
	register(v1, "")
	g.expect(t, governor, http.MethodPost, "/api/v1/admin/trust/keys/"+v1.KeyID()+"/activate", map[string]any{}, http.StatusOK)

	// A planned rotation: the keyring gains the next version, the agent reloads
	// (as on SIGHUP), and the old key vouches for the new one.
	_, err = keyring.GenerateInstitutionSigningKey(name, signing.PurposeCredentialSigning)
	must(t, err)
	bank.reload(t)
	v2, err := keyring.InstitutionSigner(name, signing.PurposeCredentialSigning)
	must(t, err)
	register(v2, v1.KeyID())
	g.expect(t, governor, http.MethodPost, "/api/v1/admin/trust/keys/"+v2.KeyID()+"/activate", map[string]any{}, http.StatusOK)

	reader := g.key(t, auth.RoleOnboarding)
	if v := g.expect(t, reader, http.MethodGet, "/api/v1/trust/keys/"+v1.KeyID(), nil, http.StatusOK); v.str("state") != "RETIRING" {
		t.Fatalf("the rotated key: %s", v.raw)
	}

	// The operator withdraws the retiring key from the agent: it signs nothing
	// more, whatever the core asks.
	must(t, keyring.DisableInstitutionKey(name, signing.PurposeCredentialSigning, 1))
	bank.reload(t)
	if _, err := bank.client.SignerFor(ctx, v1.KeyID()); err == nil {
		t.Fatal("the agent still offers a key its operator disabled")
	}

	entries := registryEntries(t, g, reader, registryID)
	keys, err := trust.KeysFromLog(registryID, entries, roots)
	must(t, err)
	must(t, trust.VerifyEntries(registryID, trust.Genesis(), entries, keys))
	projected, err := trust.ProjectKeys(entries)
	must(t, err)
	if string(projected[v1.KeyID()].State) != "RETIRING" || string(projected[v2.KeyID()].State) != "ACTIVE" {
		t.Fatalf("the log says v1 %s, v2 %s", projected[v1.KeyID()].State, projected[v2.KeyID()].State)
	}

	// The bank's signing log holds every signature its agent made, by context:
	// the digest of each, never the object.
	records, err := agent.ReadSigningLog(bank.logPath)
	must(t, err)
	byCtx := map[string]int{}
	for _, r := range records {
		byCtx[r.Ctx]++
	}
	if byCtx[string(signing.CtxKeyRegistrationPoP)] != 3 || byCtx[string(signing.CtxInstitutionCosign)] != 2 ||
		byCtx[string(signing.CtxKeyContinuity)] != 1 || len(records) != 6 {
		t.Fatalf("the bank's signing log: %v", byCtx)
	}
}
