package reconcile_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/reconcile"
	"ukyc/services/api-gateway/internal/testenv"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func line(counter int64, ctx signing.Context, keyID string, object []byte, at time.Time) agent.LogRecord {
	return agent.LogRecord{Counter: counter, Time: at.UTC().Format(time.RFC3339Nano), Ctx: string(ctx), KeyID: keyID, ObjectHash: hashOf(object)}
}

func kinds(r reconcile.Report) map[reconcile.Kind]int {
	out := map[reconcile.Kind]int{}
	for _, f := range r.Findings {
		out[f.Kind]++
	}
	return out
}

// T-SIG-15 on the comparison alone: a registry signature the agent never
// logged — by its key or any other — and a logged signature the registry does
// not hold, are all found; what matches, and what may still be committing, are
// not.
func TestReconciliationFlagsBothDirections(t *testing.T) {
	readAt := time.Now()
	old := readAt.Add(-time.Hour)
	entry := func(seq int64, key string) trust.Entry {
		return trust.Entry{LogSeq: seq, SignerKeyID: key, SignedBytes: []byte(fmt.Sprintf("entry-%d-%s", seq, key))}
	}
	e1, e2, e3, foreign := entry(1, "ops.v1"), entry(2, "ops.v1"), entry(3, "ops.v2"), entry(4, "someone-else")
	cp := trust.Checkpoint{Seq: 1, TreeSize: 3, SignerKeyID: "ops.v1", SignedBytes: []byte("checkpoint-1")}
	orphan, inFlight := []byte("signed-never-appended"), []byte("still-committing")
	log := []agent.LogRecord{
		line(1, signing.CtxRegistryEntry, "ops.v1", e1.SignedBytes, old),
		line(2, signing.CtxRegistryCheckpoint, "ops.v1", cp.SignedBytes, old),
		line(3, signing.CtxRegistryEntry, "ops.v1", orphan, old),
		// ops.v2 appears only in the log: a rotated key is still reconciled.
		line(4, signing.CtxRegistryEntry, "ops.v2", e3.SignedBytes, old),
		line(5, signing.CtxRegistryEntry, "ops.v1", inFlight, readAt.Add(-time.Second)),
		// Another context entirely: not the registry's business.
		line(6, signing.CtxAuditCheckpoint, "ops.v1", []byte("audit"), old),
	}
	report := reconcile.TrustAgent(reconcile.Snapshot{
		Entries: []trust.Entry{e1, e2, e3, foreign}, Checkpoints: []trust.Checkpoint{cp},
		RegistryReadAt: readAt, Log: log, Settle: reconcile.DefaultSettle,
	})

	got := kinds(report)
	if got[reconcile.RecordWithoutSignature] != 2 || got[reconcile.SignatureWithoutRecord] != 1 || len(report.Findings) != 3 {
		t.Fatalf("findings %+v", report.Findings)
	}
	for _, f := range report.Findings {
		switch f.Kind {
		case reconcile.RecordWithoutSignature:
			want := map[int64][]byte{2: e2.SignedBytes, 4: foreign.SignedBytes}[f.LogSeq]
			if want == nil || f.Severity != reconcile.Critical || f.ObjectHash != hashOf(want) {
				t.Errorf("unsigned record: %+v", f)
			}
		case reconcile.SignatureWithoutRecord:
			if f.AgentCounter != 3 || f.Severity != reconcile.Warning || f.ObjectHash != hashOf(orphan) {
				t.Errorf("unrecorded signature: %+v", f)
			}
		}
	}
	if len(report.Critical()) != 2 {
		t.Fatalf("critical findings %+v", report.Critical())
	}
}

// Issuance receipts are the trust agent's signatures too: one it logged
// matches, one signed elsewhere is a compromise indicator, and one it signed
// that the registry never kept is flagged for a look.
func TestReceiptsAreReconciledWithTheTrustAgent(t *testing.T) {
	readAt := time.Now()
	old := readAt.Add(-time.Hour)
	logged := trust.StoredReceipt{LogSeq: 5, SignerKeyID: "trust_log.v1", SignedBytes: []byte("receipt-5")}
	forged := trust.StoredReceipt{LogSeq: 6, SignerKeyID: "trust_log.v1", SignedBytes: []byte("receipt-6")}
	orphan := []byte("receipt-signed-never-kept")
	report := reconcile.TrustAgent(reconcile.Snapshot{
		Receipts: []trust.StoredReceipt{logged, forged}, RegistryReadAt: readAt, Settle: reconcile.DefaultSettle,
		Log: []agent.LogRecord{
			line(1, signing.CtxIssuanceReceipt, "trust_log.v1", logged.SignedBytes, old),
			line(2, signing.CtxIssuanceReceipt, "trust_log.v1", orphan, old),
		},
	})
	if len(report.Findings) != 2 || report.Compared != 4 {
		t.Fatalf("findings %+v, compared %d", report.Findings, report.Compared)
	}
	for _, f := range report.Findings {
		switch {
		case f.Kind == reconcile.RecordWithoutSignature && f.LogSeq == 6 && f.Severity == reconcile.Critical &&
			f.Ctx == string(signing.CtxIssuanceReceipt) && f.ObjectHash == hashOf(forged.SignedBytes):
		case f.Kind == reconcile.SignatureWithoutRecord && f.AgentCounter == 2 && f.ObjectHash == hashOf(orphan):
		default:
			t.Errorf("unexpected finding %+v", f)
		}
	}
}

// agentSigner signs registry objects through an in-process trust agent, so
// every signature is in the agent's log exactly as it would be over mTLS.
type agentSigner struct {
	a   *agent.Agent
	key *signing.LocalSigner
}

func (s agentSigner) Sign(b []byte) ([]byte, error) {
	resp, err := s.a.Sign(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(b),
		Authorization: agent.Authorization{JobID: "sha256:" + hashOf(b), RequestID: uuid.NewString(), RequestedBy: "svc_test"}})
	if err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(resp.Signature)
}
func (s agentSigner) KeyID() string                { return s.key.KeyID() }
func (s agentSigner) Purpose() signing.Purpose     { return s.key.Purpose() }
func (s agentSigner) Algorithm() signing.Algorithm { return signing.Ed25519 }
func (s agentSigner) PublicKey() ed25519.PublicKey { return s.key.PublicKey() }

// fileSource reads an agent's log file the way the gateway reads a remote
// agent's log.
type fileSource struct {
	path string
}

func (f fileSource) SigningLog(context.Context) ([]agent.LogRecord, error) {
	records, err := agent.ReadSigningLog(f.path)
	if err != nil {
		return nil, err
	}
	return records, agent.VerifySigningLog(records)
}

type world struct {
	stack    *testenv.Stack
	log      *trust.Log
	ops      *signing.LocalSigner
	trust    *agent.Agent
	logPath  string
	gov      *trust.Governance
	registry string
}

// newWorld is a registry whose registry_ops key lives in a trust agent.
func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{stack: testenv.New(t), logPath: filepath.Join(t.TempDir(), "trust-signing-log.jsonl")}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	w.ops, err = signing.NewLocalSigner("platform/registry_ops/v1", signing.PurposeRegistryOps, priv)
	must(t, err)
	w.registry = "test-" + uuid.NewString()[:8]
	signLog, err := agent.OpenSigningLog(w.logPath)
	must(t, err)
	w.trust, err = agent.New(agent.Config{Mode: agent.ModeTrust, RegistryID: w.registry, PerMinute: 1000, PerDay: 10000},
		[]agent.Key{w.ops}, signLog)
	must(t, err)
	w.log, err = trust.NewLog(w.stack.App, w.stack.Pool, agentSigner{a: w.trust, key: w.ops}, w.stack.Roots, w.registry, w.stack.Platform, "svc_trust")
	must(t, err)
	cert, err := trust.SignCertification(w.stack.Root, trust.Certification{
		RegistryID: w.registry, CertifiedKeyID: w.ops.KeyID(), Purpose: "registry_ops", Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(w.ops.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	_, err = w.log.Append(context.Background(), trust.EntryRootCertification, cert)
	must(t, err)
	w.gov, err = trust.NewGovernance(w.log)
	must(t, err)
	return w
}

func (w *world) runner(t *testing.T) *reconcile.Runner {
	t.Helper()
	r, err := reconcile.NewRunner(w.stack.Pool, w.registry, fileSource{path: w.logPath}, w.stack.App, w.stack.Platform, nil)
	must(t, err)
	reconcile.SetSettle(r, 0)
	return r
}

func (w *world) mismatches(t *testing.T) int {
	t.Helper()
	var n int
	must(t, w.stack.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_records WHERE tenant_id = $1 AND audit_type = $2 AND target_id LIKE $3`,
		w.stack.Platform, reconcile.AuditMismatch, w.registry+":%").Scan(&n))
	return n
}

// T-SIG-15 against a live registry and trust agent: an honest registry
// reconciles clean; an entry signed with the agent's key outside the agent,
// and a signature the agent made that never landed, are each reported once —
// to the audit chain — and not again on the next run.
func TestTheGatewayJobFindsKeyUseOutsideTheAgent(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	for range 3 {
		_, err := w.log.Append(ctx, trust.EntryDocumentIssuerKeyChanged, fillerIssuerKey())
		must(t, err)
	}
	_, _, err := w.log.IssueCheckpoint(ctx)
	must(t, err)
	r := w.runner(t)
	if n, err := r.Run(ctx); err != nil || n != 0 {
		t.Fatalf("an honest registry: %d findings, %v", n, err)
	}

	// Someone holding a copy of the registry_ops key signs an entry directly.
	rogue, err := trust.NewLog(w.stack.App, w.stack.Pool, w.ops, w.stack.Roots, w.registry, w.stack.Platform, "svc_rogue")
	must(t, err)
	forged, err := rogue.Append(ctx, trust.EntryDocumentIssuerKeyChanged, fillerIssuerKey())
	must(t, err)
	// And the agent signs a registry entry that is never appended.
	orphan, err := signing.Build(signing.CtxRegistryEntry, signing.Header{Typ: "RegistryEntry", KeyID: w.ops.KeyID(), Alg: signing.Ed25519},
		map[string]any{"registry_id": w.registry, "log_seq": 999, "prev_entry_hash": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			"entry_type": "KEY_RETIRED", "body_digest": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
	must(t, err)
	_, err = agentSigner{a: w.trust, key: w.ops}.Sign(orphan)
	must(t, err)

	n, err := r.Run(ctx)
	must(t, err)
	if n != 2 || w.mismatches(t) != 2 {
		t.Fatalf("%d findings reported, %d audited; want the forged entry and the orphan signature", n, w.mismatches(t))
	}
	entries, err := trust.Entries(ctx, w.stack.Pool, w.registry, 1, 0)
	must(t, err)
	records, err := agent.ReadSigningLog(w.logPath)
	must(t, err)
	report := reconcile.TrustAgent(reconcile.Snapshot{Entries: entries, RegistryReadAt: time.Now(), Log: records})
	if c := report.Critical(); len(c) != 1 || c[0].LogSeq != forged.LogSeq {
		t.Fatalf("critical findings %+v; want the forged entry %d", c, forged.LogSeq)
	}
	if n, err := r.Run(ctx); err != nil || n != 0 || w.mismatches(t) != 2 {
		t.Fatalf("a second run reported %d more (%v); audited %d", n, err, w.mismatches(t))
	}
}

func localKey(t *testing.T, id string, purpose signing.Purpose) *signing.LocalSigner {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	k, err := signing.NewLocalSigner(id, purpose, priv)
	must(t, err)
	return k
}

// The §21.4 monitoring rule, run by the institution on its own agent's log. A
// key registered, activated or revoked in its name is checked against what
// its agent co-signed: the honest key reconciles clean; a rotation and a
// revocation made with copies of its keys — which the registry accepted, every
// signature being valid — are critical findings.
func TestAnInstitutionSeesWhatWasDoneInItsName(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	admin := localKey(t, "bank-r.institution_admin.v1", signing.PurposeInstitutionAdmin)
	v1 := localKey(t, "bank-r.credential_signing.v1", signing.PurposeCredentialSigning)
	reg, err := w.gov.Register(ctx, trust.RegisterRequest{LegalEntityRef: "LEI-R-" + uuid.NewString()[:8], DisplayName: "Watchful Bank",
		Environment: "dev", AdminKeyID: admin.KeyID(), AdminPublicKey: admin.PublicKey(), CanIssue: true,
		Principal: "prin_gov", CommandID: uuid.NewString()})
	must(t, err)
	inst := reg.InstitutionID.String()
	bankLogPath := filepath.Join(t.TempDir(), "bank-signing-log.jsonl")
	bankLog, err := agent.OpenSigningLog(bankLogPath)
	must(t, err)
	bank, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: inst, Environment: "dev", PerMinute: 100, PerDay: 1000},
		[]agent.Key{admin, v1}, bankLog)
	must(t, err)
	viaAgent := func(signed []byte) []byte {
		resp, err := bank.Sign(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(signed),
			Authorization: agent.Authorization{JobID: "job", RequestID: uuid.NewString(), RequestedBy: "prin_bank-admin"}})
		must(t, err)
		sig, err := base64.RawURLEncoding.DecodeString(resp.Signature)
		must(t, err)
		return sig
	}
	pop, err := trust.PoPFor(w.registry, reg.InstitutionID, admin.KeyID(), signing.PurposeInstitutionAdmin, admin.PublicKey(), "dev", reg.Nonce)
	must(t, err)
	must(t, w.gov.SubmitAdminProof(ctx, trust.AdminProofRequest{InstitutionID: reg.InstitutionID, Nonce: reg.Nonce,
		Signature: viaAgent(pop), Principal: "prin_gov", CommandID: uuid.NewString()}))
	must(t, w.gov.Approve(ctx, trust.DecisionRequest{InstitutionID: reg.InstitutionID, ReasonCode: "DUE_DILIGENCE_COMPLETE",
		CanIssue: true, Principal: "prin_gov", CommandID: uuid.NewString()}))

	record := func(k *signing.LocalSigner, previous string) trust.KeyRecord {
		nonce, _, err := w.gov.IssueKeyNonce(ctx, reg.InstitutionID, uuid.NewString())
		must(t, err)
		return trust.KeyRecord{RegistryID: w.registry, InstitutionID: inst, KeyID: k.KeyID(), Purpose: string(k.Purpose()),
			Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(k.PublicKey()), Environment: "dev",
			PreviousKeyID: previous, ValidUntil: time.Now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), RegistryNonce: nonce}
	}
	snapshot := func() reconcile.Report {
		t.Helper()
		entries, err := trust.Entries(ctx, w.stack.Pool, w.registry, 1, 0)
		must(t, err)
		readAt := time.Now()
		records, err := agent.ReadSigningLog(bankLogPath)
		must(t, err)
		report, err := reconcile.Institution(reconcile.Snapshot{Entries: entries, RegistryReadAt: readAt, Log: records}, inst)
		must(t, err)
		return report
	}

	// The honest key: every signature made by the bank's agent.
	r1 := record(v1, "")
	p1, err := r1.PoP()
	must(t, err)
	c1, err := r1.Cosign(admin.KeyID())
	must(t, err)
	_, _, err = w.gov.RegisterKey(ctx, trust.KeyRegistrationRequest{Record: r1, PoPSignature: viaAgent(p1), AdminSignature: viaAgent(c1),
		InstitutionID: reg.InstitutionID, Principal: "prin_bank-admin", CommandID: uuid.NewString()})
	must(t, err)
	must(t, w.gov.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v1.KeyID(), Principal: "prin_gov", CommandID: uuid.NewString()}))
	if report := snapshot(); len(report.Findings) != 0 || report.Compared == 0 {
		t.Fatalf("the honest key: %+v (compared %d)", report.Findings, report.Compared)
	}

	// Someone with copies of the admin key and v1 rotates in a key of their
	// own, then revokes v1 in the bank's name. The registry accepts it all.
	v2 := localKey(t, "bank-r.credential_signing.v2", signing.PurposeCredentialSigning)
	r2 := record(v2, v1.KeyID())
	p2, err := r2.PoP()
	must(t, err)
	c2, err := r2.Cosign(admin.KeyID())
	must(t, err)
	cont, err := r2.Continuity()
	must(t, err)
	req := trust.KeyRegistrationRequest{Record: r2, InstitutionID: reg.InstitutionID, Principal: "prin_intruder", CommandID: uuid.NewString()}
	req.PoPSignature, err = v2.Sign(p2)
	must(t, err)
	req.AdminSignature, err = admin.Sign(c2)
	must(t, err)
	req.ContinuitySignature, err = v1.Sign(cont)
	must(t, err)
	_, _, err = w.gov.RegisterKey(ctx, req)
	must(t, err)
	must(t, w.gov.ActivateKey(ctx, trust.KeyDecisionRequest{KeyID: v2.KeyID(), Principal: "prin_gov", CommandID: uuid.NewString()}))
	revocation := trust.RevocationRecord{RegistryID: w.registry, InstitutionID: inst, KeyID: v1.KeyID(), RevocationReason: trust.RevocationSuperseded}
	rc, err := revocation.Cosign(admin.KeyID())
	must(t, err)
	revSig, err := admin.Sign(rc)
	must(t, err)
	must(t, w.gov.RevokeKey(ctx, trust.KeyRevocationRequest{Record: revocation, AdminSignature: revSig, InstitutionID: reg.InstitutionID,
		Principal: "prin_intruder", CommandID: uuid.NewString()}))
	// And the bank's agent co-signed a registration nobody submitted.
	unsent := record(localKey(t, "bank-r.status_signing.v1", signing.PurposeStatusSigning), "")
	cu, err := unsent.Cosign(admin.KeyID())
	must(t, err)
	viaAgent(cu)
	// And suspends the bank in its own name.
	var last int64
	must(t, w.stack.Pool.QueryRow(ctx, `SELECT last_log_seq FROM institutions WHERE institution_id = $1`, reg.InstitutionID).Scan(&last))
	suspension := trust.SuspensionRecord{RegistryID: w.registry, InstitutionID: inst, ReasonCode: "ROGUE", AfterLogSeq: last}
	sc, err := suspension.Cosign(admin.KeyID())
	must(t, err)
	suspSig, err := admin.Sign(sc)
	must(t, err)
	must(t, w.gov.SuspendSelf(ctx, trust.SelfSuspensionRequest{Record: suspension, AdminSignature: suspSig, InstitutionID: reg.InstitutionID,
		Principal: "prin_intruder", CommandID: uuid.NewString()}))

	report := snapshot()
	got := kinds(report)
	want := map[reconcile.Kind]int{
		reconcile.UninitiatedKeyRegistration: 1, reconcile.UninitiatedKeyActivation: 1, reconcile.UninitiatedKeyRevocation: 1,
		reconcile.UninitiatedSuspension: 1, reconcile.RecordWithoutSignature: 2, reconcile.SignatureWithoutRecord: 1,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("findings %v, want %v:\n%+v", got, want, report.Findings)
	}
	critical := map[string]bool{}
	for _, f := range report.Critical() {
		critical[string(f.Kind)+":"+f.KeyID] = true
	}
	for _, k := range []string{"UNINITIATED_KEY_REGISTRATION:" + v2.KeyID(), "UNINITIATED_KEY_ACTIVATION:" + v2.KeyID(),
		"UNINITIATED_KEY_REVOCATION:" + v1.KeyID(), "RECORD_WITHOUT_SIGNATURE:" + v1.KeyID(), "UNINITIATED_SUSPENSION:" + admin.KeyID()} {
		if !critical[k] {
			t.Errorf("no critical finding %s in %v", k, critical)
		}
	}
	if len(critical) != 5 {
		t.Errorf("critical findings %v", critical)
	}
	if _, err := reconcile.Institution(reconcile.Snapshot{}, uuid.NewString()); err == nil {
		t.Error("reconciled an institution the registry does not know")
	}
}

// A trust agent that hands over an empty or replaced log does not make the
// registry look clean: every registry signature is checked, not only those by
// keys the log happens to name.
func TestAnEmptiedLogDoesNotPass(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	_, err := w.log.Append(ctx, trust.EntryDocumentIssuerKeyChanged, fillerIssuerKey())
	must(t, err)
	emptied := filepath.Join(t.TempDir(), "replaced-signing-log.jsonl")
	r, err := reconcile.NewRunner(w.stack.Pool, w.registry, fileSource{path: emptied}, w.stack.App, w.stack.Platform, nil)
	must(t, err)
	reconcile.SetSettle(r, 0)
	source := fileSource{path: emptied}
	if _, err := source.SigningLog(ctx); err == nil {
		t.Fatal("a missing log file read as a log")
	}
	must(t, os.WriteFile(emptied, nil, 0o600))
	n, err := r.Run(ctx)
	must(t, err)
	if n != 2 || w.mismatches(t) != 2 {
		t.Fatalf("an emptied log: %d findings (%d audited); want both registry entries", n, w.mismatches(t))
	}
}

// T-SIG-15 for an issuer: every credential and status list the registry holds
// in the institution's name must be in its own agent's log, and every
// credential its agent signed must have been logged — or be an orphan the
// institution knows, from an issuance that failed after signing.
func TestAnIssuersSignaturesAreReconciledWithItsReceiptsAndLists(t *testing.T) {
	readAt := time.Now()
	old := readAt.Add(-time.Hour)
	inst, other := uuid.NewString(), uuid.NewString()
	body := func(v any) []byte { b, _ := json.Marshal(v); return b }
	digest := func(s string) []byte { return []byte("object-" + s) }
	registered := trust.Entry{LogSeq: 1, Type: trust.EntryInstitutionRegistered,
		Body: body(trust.InstitutionRegisteredBody{InstitutionID: inst, AdminKeyID: "admin.v1"})}
	logged := func(seq int64, institution, object string) trust.Entry {
		return trust.Entry{LogSeq: seq, Type: trust.EntryCredentialLogged, Body: body(trust.CredentialLoggedBody{
			CredentialDigest: hashOf(digest(object)), IssuerInstitutionID: institution, KeyID: "cred.v1", CredentialSchemaVersion: "1"})}
	}
	anchored := func(seq int64, object string) trust.Entry {
		return trust.Entry{LogSeq: seq, Type: trust.EntryStatusListPublished, Body: body(trust.StatusListPublishedBody{
			IssuerInstitutionID: inst, ListID: "sl-1", ListVersion: seq, ListDigest: hashOf(digest(object)), KeyID: "status.v1"})}
	}
	entries := []trust.Entry{registered,
		logged(2, inst, "signed-and-logged"), logged(3, inst, "logged-never-signed"), logged(4, other, "another-bank's"),
		anchored(5, "list-signed"), anchored(6, "list-never-signed")}
	log := []agent.LogRecord{
		line(1, signing.CtxCredential, "cred.v1", digest("signed-and-logged"), old),
		line(2, signing.CtxCredential, "cred.v1", digest("signed-never-logged"), old),
		line(3, signing.CtxCredential, "cred.v1", digest("known-orphan"), old),
		line(4, signing.CtxStatusList, "status.v1", digest("list-signed"), old),
		line(5, signing.CtxStatusList, "status.v1", digest("list-never-anchored"), old),
		line(6, signing.CtxCredential, "cred.v1", digest("still-committing"), readAt.Add(-time.Second)),
	}
	report, err := reconcile.Institution(reconcile.Snapshot{Entries: entries, RegistryReadAt: readAt, Log: log,
		Settle: reconcile.DefaultSettle, Orphans: []string{hashOf(digest("known-orphan"))}}, inst)
	must(t, err)

	type want struct {
		kind     reconcile.Kind
		severity reconcile.Severity
	}
	got := map[string]want{}
	for _, f := range report.Findings {
		got[f.ObjectHash] = want{f.Kind, f.Severity}
	}
	for object, w := range map[string]want{
		"logged-never-signed": {reconcile.ReceiptWithoutSignature, reconcile.Critical},
		"signed-never-logged": {reconcile.SignatureWithoutReceipt, reconcile.Critical},
		"known-orphan":        {reconcile.SignatureWithoutReceipt, reconcile.Warning},
		"list-never-signed":   {reconcile.ListWithoutSignature, reconcile.Critical},
		"list-never-anchored": {reconcile.SignatureWithoutRecord, reconcile.Warning},
	} {
		if got[hashOf(digest(object))] != w {
			t.Errorf("%s: %+v, want %+v", object, got[hashOf(digest(object))], w)
		}
		delete(got, hashOf(digest(object)))
	}
	if len(got) != 0 {
		t.Errorf("unexpected findings %+v (matched, another bank's and in-flight objects are not findings)", got)
	}
}

// fillerIssuerKey is a valid government-key entry with a fresh key: the entry
// type tests append when they need the log to move on (ADR-027 made the
// registry validate its body).
func fillerIssuerKey() trust.DocumentIssuerKeyChangedBody {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return trust.DocumentIssuerKeyChangedBody{DocumentIssuerID: "filler-issuer", KeyID: "filler-" + uuid.NewString(),
		Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(pub), State: trust.DocumentIssuerKeyActive,
		Environment: "dev", ReasonCode: "FILLER", DecidedBy: "prin_test"}
}
