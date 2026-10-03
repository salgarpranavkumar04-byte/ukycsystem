package onboarding_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/blob"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

const policyTemplate = `policy_version: %s
institution_id: %s
environment: dev
onboarding:
  initial: &context
    gates: [HG-DOC-SIG, HG-DOC-INT, HG-DOC-EXP, HG-LIVE-INIT, HG-IDMATCH, HG-CAPTURE, HG-PROV, HG-FRESH]
    required_checks: [DOCUMENT_SOURCE_SIGNATURE, DOCUMENT_INTEGRITY, DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]
    optional_checks: [DUPLICATE_CHECK, SANCTIONS_SCREENING]
    attempt_caps: { default: 3 }
    insufficient_evidence:
      default: MANUAL_REVIEW
      LOW_QUALITY: %s
    rules:
      duplicate_block_found: MANUAL_REVIEW
      sanctions_hit: MANUAL_REVIEW
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
  cdd_refresh: *context
`

// script decides what the fake providers answer, per check type and subject.
type script struct {
	mu      sync.Mutex
	answers map[string]answer
}

type answer struct {
	result  verification.Result
	reasons []string
	// unavailable makes the provider fail the call instead of answering.
	unavailable bool
}

func (s *script) set(t verification.EvidenceType, subject string, r verification.Result, reasons ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[string(t)+"|"+subject] = answer{result: r, reasons: reasons}
}

func (s *script) unavailable(t verification.EvidenceType) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[string(t)+"|*"] = answer{unavailable: true}
}

func (s *script) get(t verification.EvidenceType, subject string) answer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.answers[string(t)+"|"+subject]; ok {
		return a
	}
	if a, ok := s.answers[string(t)+"|*"]; ok {
		return a
	}
	return answer{result: verification.ResultPass}
}

// fake is a provider that answers from the script.
type fake struct {
	id     string
	typ    verification.EvidenceType
	script *script
	calls  atomic.Int64
}

func (f *fake) ID() string { return f.id }

func (f *fake) Provenance() verification.Provenance {
	p := verification.Provenance{ProviderID: f.id, ProviderVersion: "1", ProviderClass: verification.ClassStandIn, ThresholdsVersion: "t-v0"}
	if f.typ == verification.EvidenceLiveness || f.typ == verification.EvidenceIdentityMatch {
		p.ModelID, p.ModelVersion, p.WeightsDigest = "fake-model", "1", "sha256:fake"
	}
	return p
}

func (f *fake) Evaluate(_ context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	f.calls.Add(1)
	a := f.script.get(f.typ, req.SubjectRef)
	if a.unavailable {
		return verification.Finding{}, fmt.Errorf("fake: %s is unavailable", f.id)
	}
	input := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", req.SubjectRef, req.CheckType, req.AttemptNo)))
	quality := 900
	finding := verification.Finding{
		Result: a.result, ReasonCodes: a.reasons, Provenance: f.Provenance(), InputDigest: input[:],
		ObservedAt: time.Now().Add(-time.Second), ValidFor: 24 * time.Hour, Quality: &quality,
	}
	if parts := strings.Split(req.SubjectRef, ":"); len(parts) == 3 && parts[1] == "capture" {
		if id, err := uuid.Parse(parts[2]); err == nil {
			finding.CaptureID = &id
		}
	}
	return finding, nil
}

type spyEngine struct {
	scoring.Engine
	calls atomic.Int64
	// fault, when set, is how the engine misbehaves. §27.5 says every way an
	// engine can fail becomes an ERRORED result rather than an error, so the
	// ways it can fail have to be reachable from a test.
	fault atomic.Pointer[engineFault]
}

// engineFault is one way a scoring engine can be broken. Exactly one field is
// set.
type engineFault struct {
	err     error           // the engine returns an error
	panics  bool            // the engine panics
	runs    time.Duration   // the engine runs for this long, past its deadline
	returns *scoring.Result // the engine returns a result that breaks its contract
}

func (s *spyEngine) breaks(f engineFault) { s.fault.Store(&f) }
func (s *spyEngine) mends()               { s.fault.Store(nil) }

func (s *spyEngine) Score(ctx context.Context, in scoring.Input) (scoring.Result, error) {
	s.calls.Add(1)
	f := s.fault.Load()
	if f == nil {
		return s.Engine.Score(ctx, in)
	}
	switch {
	case f.panics:
		panic("spyEngine: a deliberate fault")
	case f.runs > 0:
		select {
		case <-time.After(f.runs):
		case <-ctx.Done():
		}
		return s.Engine.Score(ctx, in)
	case f.returns != nil:
		return *f.returns, nil
	default:
		return scoring.Result{}, f.err
	}
}

type env struct {
	pool      *pgxpool.Pool
	tenantID  uuid.UUID
	instID    uuid.UUID
	keys      *keyprovider.LocalKeyringProvider
	digests   *digest.Keyring
	app       *applier.Applier
	records   *ovd.Records
	materials *ovd.Materials
	checks    *verification.Checks
	worker    *verification.CheckWorker
	blocks    *identityblock.Blocks
	decisions *policy.Decisions
	policies  *onboarding.PolicySet
	orch      *onboarding.Orchestrator
	script    *script
	engine    *spyEngine
	issuer    *signing.LocalSigner
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping onboarding test: set APP_DSN")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	e := &env{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), script: &script{answers: map[string]answer{}}}
	exec := func(sql string, args ...any) {
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("exec: %v\n%s", err, sql)
		}
	}
	exec(`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','onboarding test')`, e.tenantID)
	exec(`INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Onboarding Bank','ACTIVE','dev')`, e.instID, e.tenantID, "LEI-"+e.instID.String())

	key := func(p string) []byte { return []byte("onboarding-test-" + p + "-key-0123456789abcdefghijk") }
	e.digests, err = digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: key("event"), digest.PurposeAudit: key("audit"),
		digest.PurposeIndex: key("index"), digest.PurposeScoring: key("scoring"),
	})
	must(t, err)
	e.app, err = applier.New(pool, e.digests, applier.WithOutbox(outbox.Enqueuer{}))
	must(t, err)
	sink, err := custody.NewUnwrapAudit(e.app)
	must(t, err)
	e.keys, err = keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	must(t, err)
	for _, p := range keyprovider.KEKPurposes() {
		_, err := e.keys.GenerateKEK(e.instID.String(), p)
		must(t, err)
	}
	blobs, err := blob.NewFS(t.TempDir())
	must(t, err)
	e.materials, err = ovd.NewMaterials(e.app, pool, e.keys, e.digests, blobs, "svc_ovd")
	must(t, err)
	e.records, err = ovd.NewRecords(e.app, pool, e.keys, e.digests, e.materials, "svc_ovd")
	must(t, err)
	e.checks, err = verification.NewChecks(e.app, pool, e.digests, "svc_orchestrator")
	must(t, err)
	e.blocks, err = identityblock.NewBlocks(e.app, pool, e.keys, e.digests, "svc_orchestrator", identityblock.Options{
		CDDInterval: map[identityblock.RiskCategory]time.Duration{
			identityblock.RiskLow: time.Hour, identityblock.RiskMedium: time.Hour, identityblock.RiskHigh: time.Hour,
		},
	})
	must(t, err)
	e.decisions, err = policy.NewDecisions(e.app)
	must(t, err)
	e.engine = &spyEngine{Engine: scoring.StubV0{}}
	registry, err := scoring.NewRegistry(e.engine)
	must(t, err)
	scorer, err := scoring.NewScorer(e.app, registry, e.digests, "svc_orchestrator", time.Second)
	must(t, err)
	e.policies, err = onboarding.NewPolicySet(e.policy(t, "policy-v1.0.0", "MANUAL_REVIEW"))
	must(t, err)

	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	e.issuer, err = signing.NewLocalSigner("test-doc-issuer", signing.PurposeDocumentIssuer, private)
	must(t, err)

	duplicate, err := onboarding.NewDuplicateProvider(pool, e.records, e.blocks, "svc_orchestrator")
	must(t, err)
	routes := map[verification.EvidenceType]string{}
	providers := []verification.Provider{duplicate}
	for _, typ := range []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity, verification.EvidenceDocumentExpiry,
		verification.EvidenceLiveness, verification.EvidenceIdentityMatch, verification.EvidenceSanctionsScreening,
	} {
		f := &fake{id: "fake-" + strings.ToLower(string(typ)), typ: typ, script: e.script}
		providers = append(providers, f)
		routes[typ] = f.id
	}
	routes[verification.EvidenceDuplicateCheck] = onboarding.DuplicateProviderID
	set, err := verification.NewProviderSet(providers...)
	must(t, err)
	e.worker, err = verification.NewCheckWorker(e.checks, set, e.app, pool, verification.WorkerConfig{
		Name: "worker-" + uuid.NewString()[:8], Timeout: 10 * time.Second, Lease: time.Minute,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	must(t, err)

	e.orch, err = onboarding.New(onboarding.Deps{
		App: e.app, DB: pool, Checks: e.checks, Records: e.records, Materials: e.materials,
		Scorer: scorer, Decisions: e.decisions, Blocks: e.blocks, Policies: e.policies,
	}, onboarding.Config{Env: "dev", ActorID: "svc_orchestrator", Routes: routes})
	must(t, err)
	return e
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func (e *env) policy(t *testing.T, version, lowQuality string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(fmt.Sprintf(policyTemplate, version, e.instID, lowQuality)), "dev")
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	return p
}

func (e *env) create(t *testing.T, subtype string, block *uuid.UUID) onboarding.Created {
	t.Helper()
	c, err := e.orch.CreateSession(context.Background(), onboarding.CreateRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, Subtype: subtype, BlockID: block,
		Principal: "prin_channel", CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return c
}

// person is a fixture customer: a subject token and a document number of their own.
type person struct {
	token  string
	number string
}

func newPerson() person {
	id := strings.ReplaceAll(uuid.NewString(), "-", "")
	return person{token: "fx-" + id[:12], number: "DL" + strings.ToUpper(id[12:24])}
}

func (p person) capture() string { return p.token + ":capture:" + uuid.NewString() }

// receive stores a signed driving licence for the person on the session.
func (e *env) receive(t *testing.T, session uuid.UUID, p person) uuid.UUID {
	t.Helper()
	claims := ovd.Claims{
		DocumentType: "DRIVING_LICENCE", SubjectToken: p.token, DocumentNumber: p.number,
		IssuedOn: time.Now().UTC().AddDate(-2, 0, 0).Format("2006-01-02"), ExpiresOn: time.Now().UTC().AddDate(5, 0, 0).Format("2006-01-02"),
	}
	sig, err := signing.Sign(e.issuer, signing.CtxSourceDocument, signing.Header{Typ: "SourceDocument"}, claims)
	must(t, err)
	id, err := e.records.Receive(context.Background(), ovd.ReceiveRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: session, SourceRef: "src-" + uuid.NewString(),
		SourceProviderClass: verification.ClassStandIn, DocumentIssuerID: "test-issuer",
		Document:  ovd.SourceDocument{DocumentType: claims.DocumentType, SignedBytes: sig.SignedBytes, Signature: sig.Bytes, KeyID: "test-doc-issuer"},
		CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	return id
}

// drive runs outstanding checks and advances the session until it waits for
// something other than checks.
func (e *env) drive(t *testing.T, session uuid.UUID) onboarding.Step {
	t.Helper()
	ctx := context.Background()
	// Bounded by progress, not by a step count: an attempt that neither moved
	// the session nor ran a check is the only kind that counts against the
	// budget. See testenv.DriveErr for why a fixed budget was wrong.
	idle, maxAttempts := 0, 500
	for attempt := 0; idle < 20 && attempt < maxAttempts; attempt++ {
		outstanding, err := verification.OutstandingChecks(ctx, e.pool, e.tenantID, session)
		must(t, err)
		for _, ref := range outstanding {
			if err := e.worker.Run(ctx, ref); err != nil {
				t.Fatalf("worker: %v", err)
			}
		}
		step, err := e.orch.Advance(ctx, e.tenantID, session)
		if err != nil {
			t.Fatalf("Advance: %v", err)
		}
		if !step.Moved() && step.Waiting != onboarding.WaitingForChecks && step.Waiting != onboarding.WaitingRaced {
			return step
		}
		if step.Moved() || len(outstanding) > 0 {
			idle = 0
			continue
		}
		idle++
	}
	t.Fatal("the session made no progress in 20 consecutive attempts")
	return onboarding.Step{}
}

// runOnly runs the outstanding checks of one type.
func (e *env) runOnly(t *testing.T, session uuid.UUID, typ verification.EvidenceType) {
	t.Helper()
	rows, err := e.pool.Query(context.Background(), `
		SELECT check_id FROM verification_checks
		 WHERE session_id = $1 AND check_type = $2 AND state = 'REQUESTED'`, session, string(typ))
	must(t, err)
	var refs []verification.CheckRef
	for rows.Next() {
		var id uuid.UUID
		must(t, rows.Scan(&id))
		refs = append(refs, verification.CheckRef{TenantID: e.tenantID, CheckID: id})
	}
	rows.Close()
	for _, ref := range refs {
		must(t, e.worker.Run(context.Background(), ref))
	}
}

func (e *env) state(t *testing.T, session uuid.UUID) verification.State {
	t.Helper()
	var s string
	must(t, e.pool.QueryRow(context.Background(), `SELECT state FROM verification_sessions WHERE session_id = $1`, session).Scan(&s))
	return verification.State(s)
}

func (e *env) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	must(t, e.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// onboard takes a person from a new session to the capture stage.
func (e *env) toCapture(t *testing.T, p person) onboarding.Created {
	t.Helper()
	c := e.create(t, "INITIAL", nil)
	if step := e.drive(t, c.SessionID); step.Waiting != onboarding.WaitingForDocument {
		t.Fatalf("a new session without a document waits for %q", step.Waiting)
	}
	e.receive(t, c.SessionID, p)
	if step := e.drive(t, c.SessionID); step.Waiting != onboarding.WaitingForCapture {
		t.Fatalf("after the document stage the session waits for %q in %s", step.Waiting, step.To)
	}
	return c
}

func (e *env) submit(t *testing.T, session uuid.UUID, capture string) {
	t.Helper()
	if _, err := e.orch.SubmitCapture(context.Background(), e.tenantID, session, capture); err != nil {
		t.Fatalf("SubmitCapture: %v", err)
	}
}
