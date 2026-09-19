package agent_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

const (
	registryID  = "test-agent"
	institution = "bank-a"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func key(t *testing.T, id string, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner(id, purpose, priv)
	must(t, err)
	return k
}

type fixture struct {
	agent   *agent.Agent
	logPath string
	keys    map[signing.Purpose]*signing.LocalSigner
}

func newAgent(t *testing.T, mode agent.Mode, perMinute int, purposes ...signing.Purpose) *fixture {
	t.Helper()
	f := &fixture{logPath: filepath.Join(t.TempDir(), "signing-log.jsonl"), keys: map[signing.Purpose]*signing.LocalSigner{}}
	var keys []agent.Key
	for _, p := range purposes {
		k := key(t, string(p)+"/v1", p)
		f.keys[p] = k
		keys = append(keys, k)
	}
	log, err := agent.OpenSigningLog(f.logPath)
	must(t, err)
	f.agent, err = agent.New(agent.Config{Mode: mode, InstitutionID: institution, RegistryID: registryID, Environment: "dev",
		PerMinute: perMinute, PerDay: 1000}, keys, log)
	must(t, err)
	return f
}

var auth = agent.Authorization{JobID: "job-1", RequestID: "req-1", RequestedBy: "svc_test"}

func request(t *testing.T, ctx signing.Context, hdr signing.Header, payload any) agent.SignRequest {
	t.Helper()
	b, err := signing.Build(ctx, hdr, payload)
	must(t, err)
	return agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(b), Authorization: auth}
}

func digest() string { return base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }

func entry(reg string) map[string]any {
	return map[string]any{"registry_id": reg, "log_seq": 1, "prev_entry_hash": digest(), "entry_type": "KEY_RETIRED", "body_digest": digest()}
}

// A trust agent signs a registry entry for its own registry, the signature
// verifies under its key, and the signing log records it.
func TestAnAgentSignsWhatItsKeyMaySign(t *testing.T) {
	f := newAgent(t, agent.ModeTrust, 100, signing.PurposeRegistryOps)
	k := f.keys[signing.PurposeRegistryOps]
	req := request(t, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: k.KeyID(), Alg: signing.Ed25519}, entry(registryID))
	resp, err := f.agent.Sign(req)
	must(t, err)
	signed, _ := base64.RawURLEncoding.DecodeString(req.SigningObject)
	sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
	if _, err := signing.Verify(k.RegistryKey(), signing.CtxRegistryEntry, signed, sig); err != nil {
		t.Fatalf("the agent's signature does not verify: %v", err)
	}
	records, err := agent.ReadSigningLog(f.logPath)
	must(t, err)
	if len(records) != 1 || records[0].Counter != resp.AgentCounter || records[0].JobID != "job-1" || records[0].Ctx != string(signing.CtxRegistryEntry) {
		t.Fatalf("signing log %+v, response counter %d", records, resp.AgentCounter)
	}
	if strings.Contains(string(mustRead(t, f.logPath)), req.SigningObject) {
		t.Fatal("the signing log holds the signed object, not its digest")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test file
	must(t, err)
	return b
}

// T-SIG-13: the agent is not a signing oracle. Each refusal names its reason,
// and nothing refused reaches the signing log.
func TestTheAgentRefusesWhatItMustNotSign(t *testing.T) {
	trustAgent := newAgent(t, agent.ModeTrust, 100, signing.PurposeRegistryOps)
	ops := trustAgent.keys[signing.PurposeRegistryOps]
	instAgent := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning)
	admin := instAgent.keys[signing.PurposeInstitutionAdmin]
	credential := instAgent.keys[signing.PurposeCredentialSigning]
	opsHdr := signing.Header{Typ: "RegistryEntry", KeyID: ops.KeyID(), Alg: signing.Ed25519}
	cosign := func(inst string) map[string]any {
		return map[string]any{"registry_id": registryID, "institution_id": inst, "entry_type": "KEY_REGISTERED", "body_digest": digest()}
	}
	adminHdr := func(issuer string) signing.Header {
		return signing.Header{Typ: "InstitutionCosign", IssuerInstitutionID: issuer, KeyID: admin.KeyID(), Alg: signing.Ed25519}
	}

	good := request(t, signing.CtxRegistryEntry, opsHdr, entry(registryID))
	nonCanonical := good
	raw, _ := base64.RawURLEncoding.DecodeString(good.SigningObject)
	nonCanonical.SigningObject = base64.RawURLEncoding.EncodeToString(append([]byte(" "), raw...))
	unauthorized := good
	unauthorized.Authorization = agent.Authorization{JobID: "job-1"}
	extraField := entry(registryID)
	extraField["note"] = "not in the schema"
	badDigest := entry(registryID)
	badDigest["body_digest"] = "short"

	cases := []struct {
		name   string
		a      *fixture
		req    agent.SignRequest
		reason string
	}{
		{"no authorization", trustAgent, unauthorized, agent.ReasonUnauthorized},
		{"not base64", trustAgent, agent.SignRequest{SigningObject: "***", Authorization: auth}, agent.ReasonMalformed},
		{"non-canonical bytes", trustAgent, nonCanonical, agent.ReasonNonCanonical},
		{"a credential, to a trust agent", trustAgent, request(t, signing.CtxCredential,
			signing.Header{Typ: "PortableCredential", KeyID: ops.KeyID(), Alg: signing.Ed25519}, map[string]any{"x": 1}), agent.ReasonContextRefused},
		{"a credential that is not one", instAgent, request(t, signing.CtxCredential,
			signing.Header{Typ: "PortableCredential", IssuerInstitutionID: institution, KeyID: credential.KeyID(), Alg: signing.Ed25519},
			map[string]any{"x": 1}), agent.ReasonSchemaInvalid},
		{"a status list, by a credential key", instAgent, request(t, signing.CtxStatusList,
			signing.Header{Typ: "StatusList", IssuerInstitutionID: institution, KeyID: credential.KeyID(), Alg: signing.Ed25519},
			map[string]any{"x": 1}), agent.ReasonWrongKey},
		{"a co-signature, to a trust agent", trustAgent, request(t, signing.CtxInstitutionCosign, adminHdr(""), cosign(institution)), agent.ReasonContextRefused},
		{"a registry entry, to an institution agent", instAgent, request(t, signing.CtxRegistryEntry, opsHdr, entry(registryID)), agent.ReasonContextRefused},
		{"another institution's header", instAgent, request(t, signing.CtxInstitutionCosign, adminHdr("bank-b"), cosign(institution)), agent.ReasonForeignIssuer},
		{"a co-signature for another institution", instAgent, request(t, signing.CtxInstitutionCosign, adminHdr(institution), cosign("bank-b")), agent.ReasonSchemaInvalid},
		{"an institution header on a platform signature", trustAgent, request(t, signing.CtxRegistryEntry,
			signing.Header{Typ: "RegistryEntry", IssuerInstitutionID: institution, KeyID: ops.KeyID(), Alg: signing.Ed25519}, entry(registryID)), agent.ReasonForeignIssuer},
		{"a co-signature by a credential key", instAgent, request(t, signing.CtxInstitutionCosign,
			signing.Header{Typ: "InstitutionCosign", IssuerInstitutionID: institution, KeyID: credential.KeyID(), Alg: signing.Ed25519},
			cosign(institution)), agent.ReasonWrongKey},
		{"a key the agent does not hold", trustAgent, request(t, signing.CtxRegistryEntry,
			signing.Header{Typ: "RegistryEntry", KeyID: "platform/registry_ops/v9", Alg: signing.Ed25519}, entry(registryID)), agent.ReasonWrongKey},
		{"another registry's entry", trustAgent, request(t, signing.CtxRegistryEntry, opsHdr, entry("prod-registry")), agent.ReasonSchemaInvalid},
		{"a field the schema does not have", trustAgent, request(t, signing.CtxRegistryEntry, opsHdr, extraField), agent.ReasonSchemaInvalid},
		{"a digest of the wrong shape", trustAgent, request(t, signing.CtxRegistryEntry, opsHdr, badDigest), agent.ReasonSchemaInvalid},
		{"the wrong header type", trustAgent, request(t, signing.CtxRegistryEntry,
			signing.Header{Typ: "RegistryCheckpoint", KeyID: ops.KeyID(), Alg: signing.Ed25519}, entry(registryID)), agent.ReasonSchemaInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.a.agent.Sign(tc.req)
			var refusal *agent.Refusal
			if !errors.As(err, &refusal) || refusal.Reason != tc.reason {
				t.Fatalf("got %v, want refusal %s", err, tc.reason)
			}
		})
	}
	for _, f := range []*fixture{trustAgent, instAgent} {
		if records, _ := agent.ReadSigningLog(f.logPath); len(records) != 0 {
			t.Fatalf("%d refused requests reached the signing log", len(records))
		}
	}
}

// Over its rate limit the agent refuses (and alerts) rather than signing on.
func TestTheAgentRefusesOverItsRateLimit(t *testing.T) {
	f := newAgent(t, agent.ModeTrust, 2, signing.PurposeRegistryOps)
	k := f.keys[signing.PurposeRegistryOps]
	req := request(t, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: k.KeyID(), Alg: signing.Ed25519}, entry(registryID))
	for range 2 {
		_, err := f.agent.Sign(req)
		must(t, err)
	}
	_, err := f.agent.Sign(req)
	var refusal *agent.Refusal
	if !errors.As(err, &refusal) || refusal.Reason != agent.ReasonRateLimited {
		t.Fatalf("third signature in a minute limited to two: %v", err)
	}
}

// A signature the log cannot record is never released, and a log that has been
// altered stops the agent from starting.
func TestNothingIsSignedWithoutBeingLogged(t *testing.T) {
	f := newAgent(t, agent.ModeTrust, 100, signing.PurposeRegistryOps)
	k := f.keys[signing.PurposeRegistryOps]
	req := request(t, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: k.KeyID(), Alg: signing.Ed25519}, entry(registryID))
	_, err := f.agent.Sign(req)
	must(t, err)
	_, err = f.agent.Sign(req)
	must(t, err)

	lines := strings.Split(strings.TrimSpace(string(mustRead(t, f.logPath))), "\n")
	lines[0] = strings.Replace(lines[0], `"job_id":"job-1"`, `"job_id":"job-X"`, 1)
	must(t, os.WriteFile(f.logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
	if _, err := agent.OpenSigningLog(f.logPath); !errors.Is(err, agent.ErrSigningLogBroken) {
		t.Fatalf("an altered signing log opened: %v", err)
	}

	g := newAgent(t, agent.ModeTrust, 100, signing.PurposeRegistryOps)
	gk := g.keys[signing.PurposeRegistryOps]
	must(t, os.Mkdir(g.logPath, 0o700)) // a directory where the log file should be: every write fails
	resp, err := g.agent.Sign(request(t, signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: gk.KeyID(), Alg: signing.Ed25519}, entry(registryID)))
	var refusal *agent.Refusal
	if !errors.As(err, &refusal) || refusal.Reason != agent.ReasonSigningLogError || resp.Signature != "" {
		t.Fatalf("with no signing log: %+v, %v", resp, err)
	}
}

// An agent holds only the keys its mode may hold.
func TestAnAgentHoldsOnlyItsModesKeys(t *testing.T) {
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "log.jsonl"))
	must(t, err)
	cfg := agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, PerMinute: 1, PerDay: 1}
	if _, err := agent.New(cfg, []agent.Key{key(t, "k", signing.PurposeCredentialSigning)}, log); err == nil {
		t.Fatal("a trust agent accepted a credential_signing key")
	}
	cfg = agent.Config{Mode: agent.ModeInstitution, InstitutionID: institution, Environment: "dev", PerMinute: 1, PerDay: 1}
	if _, err := agent.New(cfg, []agent.Key{key(t, "k", signing.PurposeRegistryOps)}, log); err == nil {
		t.Fatal("an institution agent accepted a registry_ops key")
	}
	if _, err := agent.New(cfg, []agent.Key{key(t, "a", signing.PurposeInstitutionAdmin), key(t, "a", signing.PurposeCredentialSigning)}, log); err == nil {
		t.Fatal("an agent accepted two keys with one id")
	}
	// An institution agent holds a key and its successor during a rotation; a
	// trust agent, found by purpose, holds one key per purpose.
	if _, err := agent.New(cfg, []agent.Key{key(t, "c.v1", signing.PurposeCredentialSigning), key(t, "c.v2", signing.PurposeCredentialSigning)}, log); err != nil {
		t.Fatalf("an institution agent refused a key and its successor: %v", err)
	}
	cfg = agent.Config{Mode: agent.ModeTrust, RegistryID: registryID, PerMinute: 1, PerDay: 1}
	if _, err := agent.New(cfg, []agent.Key{key(t, "o1", signing.PurposeRegistryOps), key(t, "o2", signing.PurposeRegistryOps)}, log); err == nil {
		t.Fatal("a trust agent accepted two registry_ops keys")
	}
}

func refused(t *testing.T, f *fixture, req agent.SignRequest, reason string) {
	t.Helper()
	_, err := f.agent.Sign(req)
	var refusal *agent.Refusal
	if !errors.As(err, &refusal) || refusal.Reason != reason {
		t.Fatalf("got %v, want refusal %s", err, reason)
	}
}

// §26.1 inside the agent: holding a credential key and its successor, it signs
// the successor's proof of possession with the successor and the continuity
// signature with the key being replaced — and nothing else in their names.
func TestAnInstitutionAgentSignsARotation(t *testing.T) {
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "log.jsonl"))
	must(t, err)
	v1, v2 := key(t, "bank-a.credential_signing.v1", signing.PurposeCredentialSigning), key(t, "bank-a.credential_signing.v2", signing.PurposeCredentialSigning)
	status := key(t, "bank-a.status_signing.v1", signing.PurposeStatusSigning)
	admin := key(t, "bank-a.institution_admin.v1", signing.PurposeInstitutionAdmin)
	a, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: institution, Environment: "dev", PerMinute: 100, PerDay: 1000},
		[]agent.Key{v1, v2, status, admin}, log)
	must(t, err)
	f := &fixture{agent: a}

	continuity := func(signer *signing.LocalSigner, predecessor, successor, purpose, inst string) agent.SignRequest {
		return request(t, signing.CtxKeyContinuity,
			signing.Header{Typ: signing.HeaderContinuity, IssuerInstitutionID: institution, KeyID: signer.KeyID(), Alg: signing.Ed25519},
			signing.ContinuityPayload{RegistryID: registryID, InstitutionID: inst, Purpose: purpose,
				PredecessorKeyID: predecessor, SuccessorKeyID: successor, RecordDigest: digest()})
	}
	good := continuity(v1, v1.KeyID(), v2.KeyID(), "credential_signing", institution)
	resp, err := a.Sign(good)
	must(t, err)
	signed, _ := base64.RawURLEncoding.DecodeString(good.SigningObject)
	sig, _ := base64.RawURLEncoding.DecodeString(resp.Signature)
	if resp.KeyID != v1.KeyID() || !ed25519.Verify(v1.PublicKey(), signed, sig) {
		t.Fatalf("the continuity signature is not v1's: %+v", resp)
	}
	pop := request(t, signing.CtxKeyRegistrationPoP,
		signing.Header{Typ: signing.HeaderPoP, IssuerInstitutionID: institution, KeyID: v2.KeyID(), Alg: signing.Ed25519},
		signing.PoPPayload{RegistryID: registryID, InstitutionID: institution, KeyID: v2.KeyID(), Purpose: "credential_signing",
			Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(v2.PublicKey()), Environment: "dev",
			RegistryNonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	if resp, err := a.Sign(pop); err != nil || resp.KeyID != v2.KeyID() {
		t.Fatalf("the successor's proof of possession: %+v, %v", resp, err)
	}

	refused(t, f, continuity(v2, v1.KeyID(), v2.KeyID(), "credential_signing", institution), agent.ReasonSchemaInvalid)
	refused(t, f, continuity(status, status.KeyID(), v2.KeyID(), "credential_signing", institution), agent.ReasonSchemaInvalid)
	refused(t, f, continuity(v1, v1.KeyID(), v1.KeyID(), "credential_signing", institution), agent.ReasonSchemaInvalid)
	refused(t, f, continuity(v1, v1.KeyID(), v2.KeyID(), "credential_signing", "bank-b"), agent.ReasonSchemaInvalid)
	refused(t, f, continuity(v1, v1.KeyID(), v2.KeyID(), "institution_admin", institution), agent.ReasonSchemaInvalid)
	// The admin key is not rotated this way: it cannot vouch for a successor.
	refused(t, f, continuity(admin, admin.KeyID(), "bank-a.institution_admin.v2", "institution_admin", institution), agent.ReasonSchemaInvalid)
	// A key of one purpose never signs another purpose's context.
	refused(t, f, request(t, signing.CtxInstitutionCosign,
		signing.Header{Typ: signing.HeaderCosign, IssuerInstitutionID: institution, KeyID: v1.KeyID(), Alg: signing.Ed25519},
		signing.CosignPayload{RegistryID: registryID, InstitutionID: institution, EntryType: "KEY_REGISTERED", BodyDigest: digest()}),
		agent.ReasonWrongKey)
}

// A reload drops a key the operator disabled at once, and a reload that finds
// no usable key leaves the agent refusing everything — never signing on with
// the keys it had.
func TestAReloadDisablesKeysAndFailsClosed(t *testing.T) {
	f := newAgent(t, agent.ModeInstitution, 100, signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning)
	admin, credential := f.keys[signing.PurposeInstitutionAdmin], f.keys[signing.PurposeCredentialSigning]
	proof := func(k *signing.LocalSigner) agent.SignRequest {
		return request(t, signing.CtxKeyRegistrationPoP,
			signing.Header{Typ: signing.HeaderPoP, IssuerInstitutionID: institution, KeyID: k.KeyID(), Alg: signing.Ed25519},
			signing.PoPPayload{RegistryID: registryID, InstitutionID: institution, KeyID: k.KeyID(), Purpose: string(k.Purpose()),
				Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey()), Environment: "dev",
				RegistryNonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	}
	_, err := f.agent.Sign(proof(credential))
	must(t, err)

	must(t, f.agent.Reload([]agent.Key{admin}))
	refused(t, f, proof(credential), agent.ReasonWrongKey)
	if keys := f.agent.PublicKeys(); len(keys) != 1 || keys[0].KeyID != admin.KeyID() {
		t.Fatalf("after disabling the credential key the agent lists %+v", keys)
	}
	must(t, f.agent.Reload(nil))
	refused(t, f, proof(admin), agent.ReasonWrongKey)
	if err := f.agent.Reload([]agent.Key{key(t, "x", signing.PurposeRegistryOps)}); err == nil {
		t.Fatal("an institution agent reloaded a registry_ops key")
	}
	refused(t, f, proof(admin), agent.ReasonWrongKey)
}
