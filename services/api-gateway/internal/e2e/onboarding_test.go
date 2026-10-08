//go:build dev

// Package e2e_test drives Phase 1A onboarding end to end with the real stand-in
// providers: session → stand-in evidence → gates → score-stub-v0 → policy →
// decision → identity block (E2E-01, 1A variant; Gate 1A).
package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/blob"
	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/providers/standin"
)

const standinIssuerID = standin.DocumentIssuerID

const policyYAML = `policy_version: policy-v1.0.0
institution_id: %s
environment: dev
onboarding:
  initial:
    gates: [HG-DOC-SIG, HG-DOC-INT, HG-DOC-EXP, HG-LIVE-INIT, HG-IDMATCH, HG-CAPTURE, HG-PROV, HG-FRESH]
    required_checks: [DOCUMENT_SOURCE_SIGNATURE, DOCUMENT_INTEGRITY, DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]
    optional_checks: [BIOMETRIC_AUTH, DUPLICATE_CHECK, SANCTIONS_SCREENING]
    attempt_caps: { default: 3 }
    insufficient_evidence:
      default: MANUAL_REVIEW
      LOW_QUALITY: REJECTED
    rules:
      duplicate_block_found: MANUAL_REVIEW
      sanctions_hit: MANUAL_REVIEW
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
`

type env struct {
	pool     *pgxpool.Pool
	tenantID uuid.UUID
	instID   uuid.UUID
	source   *standin.DocumentSource
	records  *ovd.Records
	consents *consent.Consents
	blocks   *identityblock.Blocks
	worker   *verification.CheckWorker
	orch     *onboarding.Orchestrator
	logs     *bytes.Buffer
}

func connect(t *testing.T, name string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv(name)
	if dsn == "" {
		t.Skipf("Skipping end-to-end test: set %s", name)
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}
	return pool
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// newEnv builds one institution's deployment slice. env is the environment the
// gates are evaluated for; the stand-ins themselves always run as dev.
func newEnv(t *testing.T, gateEnv string) *env {
	t.Helper()
	return newEnvWithPolicy(t, gateEnv, policyYAML)
}

// newEnvWithPolicy is newEnv under another policy (a template taking the
// institution id).
func newEnvWithPolicy(t *testing.T, gateEnv, policyTemplate string) *env {
	t.Helper()
	ctx := context.Background()
	pool := connect(t, "APP_DSN")
	migrator := connect(t, "MIGRATE_DSN")
	e := &env{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()), logs: &bytes.Buffer{}}

	var err error
	e.source, err = standin.NewDocumentSource("dev")
	must(t, err)
	// The trust list is governance, written by the migrator role only.
	key := e.source.IssuerKey()
	_, err = migrator.Exec(ctx, `
		INSERT INTO document_issuer_keys (key_id, document_issuer_id, algorithm, public_key, state, environment)
		VALUES ($1,$2,'Ed25519',$3,'ACTIVE','dev') ON CONFLICT (key_id) DO NOTHING`,
		key.KeyID, standinIssuerID, []byte(key.Public))
	must(t, err)

	for _, stmt := range []string{
		`INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','e2e bank')`,
	} {
		_, err := pool.Exec(ctx, stmt, e.tenantID)
		must(t, err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'E2E Bank','ACTIVE','dev')`, e.instID, e.tenantID, "LEI-"+e.instID.String())
	must(t, err)

	k := func(p string) []byte { return []byte("e2e-" + p + "-key-0123456789abcdefghijklmnopqrstu") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	app, err := applier.New(pool, digests, applier.WithOutbox(outbox.Enqueuer{}))
	must(t, err)
	sink, err := custody.NewUnwrapAudit(app)
	must(t, err)
	keys, err := keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	must(t, err)
	for _, p := range keyprovider.KEKPurposes() {
		_, err := keys.GenerateKEK(e.instID.String(), p)
		must(t, err)
	}
	blobs, err := blob.NewFS(t.TempDir())
	must(t, err)
	materials, err := ovd.NewMaterials(app, pool, keys, digests, blobs, "svc_ovd")
	must(t, err)
	e.records, err = ovd.NewRecords(app, pool, keys, digests, materials, "svc_ovd")
	must(t, err)
	e.consents, err = consent.NewConsents(app, pool, "svc_orchestrator")
	must(t, err)
	checks, err := verification.NewChecks(app, pool, digests, "svc_orchestrator")
	must(t, err)
	e.blocks, err = identityblock.NewBlocks(app, pool, keys, digests, "svc_orchestrator", identityblock.Options{
		CDDInterval: map[identityblock.RiskCategory]time.Duration{
			identityblock.RiskLow: 24 * time.Hour, identityblock.RiskMedium: 24 * time.Hour, identityblock.RiskHigh: 24 * time.Hour,
		},
	})
	must(t, err)
	decisions, err := policy.NewDecisions(app)
	must(t, err)
	registry, err := scoring.NewRegistry(scoring.StubV0{})
	must(t, err)
	scorer, err := scoring.NewScorer(app, registry, digests, "svc_orchestrator", time.Second)
	must(t, err)
	pol, err := policy.Parse([]byte(fmt.Sprintf(policyTemplate, e.instID)), "dev")
	must(t, err)
	policies, err := onboarding.NewPolicySet(pol)
	must(t, err)

	verifier, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(pool), "dev")
	must(t, err)
	signature, err := ovd.NewSignatureProvider(pool, materials, verifier, "svc_checks")
	must(t, err)
	integrity, err := ovd.NewIntegrityProvider(pool, e.records, "svc_checks")
	must(t, err)
	expiry, err := ovd.NewExpiryProvider(pool)
	must(t, err)
	duplicate, err := onboarding.NewDuplicateProvider(pool, e.records, e.blocks, "svc_checks")
	must(t, err)
	standins, err := standin.All("dev", verification.ThresholdsV0)
	must(t, err)
	providers := []verification.Provider{signature, integrity, expiry, duplicate}
	for _, p := range standins {
		providers = append(providers, p)
	}
	set, err := verification.NewProviderSet(providers...)
	must(t, err)
	e.worker, err = verification.NewCheckWorker(checks, set, app, pool, verification.WorkerConfig{
		Name: "e2e-" + uuid.NewString()[:8], Timeout: 5 * time.Second, Lease: time.Minute,
		Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	must(t, err)

	e.orch, err = onboarding.New(onboarding.Deps{
		App: app, DB: pool, Checks: checks, Records: e.records, Materials: materials,
		Scorer: scorer, Decisions: decisions, Blocks: e.blocks, Policies: policies,
	}, onboarding.Config{
		Env: gateEnv, ActorID: "svc_orchestrator",
		Routes: map[verification.EvidenceType]string{
			verification.EvidenceDocumentSourceSignature: ovd.SignatureProviderID,
			verification.EvidenceDocumentIntegrity:       ovd.IntegrityProviderID,
			verification.EvidenceDocumentExpiry:          ovd.ExpiryProviderID,
			verification.EvidenceLiveness:                standin.LivenessID,
			verification.EvidenceIdentityMatch:           standin.MatchID,
			verification.EvidenceBiometricAuth:           standin.BiometricAuthID,
			verification.EvidenceSanctionsScreening:      standin.ScreeningID,
			verification.EvidenceDuplicateCheck:          onboarding.DuplicateProviderID,
		},
	})
	must(t, err)
	return e
}

// result is where one fixture's onboarding ended.
type result struct {
	created  onboarding.Created
	final    onboarding.Step
	decision policy.Stored
	score    scoring.Stored
}

// onboard runs a fixture subject through the whole flow the way an institution
// would: consent, document fetch, session, capture, and the workers.
func (e *env) onboard(t *testing.T, fixture string) result {
	t.Helper()
	ctx := context.Background()
	created, err := e.orch.CreateSession(ctx, onboarding.CreateRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, Subtype: "INITIAL", Principal: "prin_channel", CommandID: uuid.NewString(),
	})
	must(t, err)

	fetchConsent, err := e.consents.Grant(ctx, consent.GrantRequest{
		TenantID: e.tenantID, InstitutionID: e.instID, SessionID: created.SessionID, Type: consent.TypeSourceDocumentFetch,
		TextVersion: "doc-fetch-v1", Principal: "prin_channel", ValidUntil: time.Now().Add(time.Hour), CommandID: uuid.NewString(),
	})
	must(t, err)
	fetchCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	doc, fetchErr := e.source.Fetch(fetchCtx, "consent-"+fetchConsent.String(), fixture, "DRIVING_LICENCE")
	cancel()
	if fetchErr == nil {
		_, err = e.records.Receive(ctx, ovd.ReceiveRequest{
			TenantID: e.tenantID, InstitutionID: e.instID, SessionID: created.SessionID,
			SourceRef: "digilocker-" + uuid.NewString(), SourceProviderClass: verification.ClassStandIn,
			DocumentIssuerID: standinIssuerID, Document: doc, CommandID: uuid.NewString(),
		})
		must(t, err)
		must(t, e.consents.Consume(ctx, e.tenantID, fetchConsent, created.SessionID, uuid.NewString()))
	}

	step := e.drive(t, created.SessionID)
	if step.Waiting == onboarding.WaitingForCapture {
		_, err := e.orch.SubmitCapture(ctx, e.tenantID, created.SessionID, standin.CaptureSubject(fixture, uuid.Must(uuid.NewV7())))
		must(t, err)
		step = e.drive(t, created.SessionID)
	}

	r := result{created: created, final: step}
	if d, err := policy.Current(ctx, e.pool, e.tenantID, created.SessionID); err == nil {
		r.decision = d
	}
	if s, err := scoring.Current(ctx, e.pool, e.tenantID, created.SessionID); err == nil {
		r.score = s
	}
	return r
}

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
			must(t, e.worker.Run(ctx, ref))
		}
		step, err := e.orch.Advance(ctx, e.tenantID, session)
		must(t, err)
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

func (e *env) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	must(t, e.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// E2E-01, Phase 1A variant.
func TestE2E01InitialKYCEndsWithAnActiveEncryptedIdentityBlock(t *testing.T) {
	e := newEnv(t, "dev")
	r := e.onboard(t, "fx-pass-001")
	ctx := context.Background()

	if r.final.To != "VERIFIED" {
		t.Fatalf("fx-pass-001 ended %s waiting for %q", r.final.To, r.final.Waiting)
	}
	block, err := identityblock.Load(ctx, e.pool, e.tenantID, r.created.BlockID)
	must(t, err)
	if block.State != identityblock.StateActive || block.CurrentVersionNo != 1 {
		t.Fatalf("block %s version %d", block.State, block.CurrentVersionNo)
	}

	// Versions and reasons on the record.
	if r.decision.Decision.Outcome != policy.OutcomeVerified || r.decision.Decision.PolicyVersion != "policy-v1.0.0" ||
		!strings.HasPrefix(r.decision.Decision.PolicyDigest, "sha256:") || len(r.decision.Decision.GateResults) != 8 {
		t.Fatalf("decision %+v", r.decision.Decision)
	}
	if r.score.Result.Status != scoring.StatusGenerated || r.score.Result.ModelVersion != scoring.StubModelVersion ||
		r.score.Result.FeatureSchemaVersion != scoring.FeaturesV0.Version || len(r.score.InputHash) != 32 {
		t.Fatalf("score %+v", r.score.Result)
	}

	// Provenance: every finding is labelled as the stand-in it came from.
	if n := e.count(t, `SELECT count(*) FROM evidence WHERE session_id = $1 AND provider_class <> 'STAND_IN'`, r.created.SessionID); n != 0 {
		t.Fatalf("%d evidence records are not labelled STAND_IN", n)
	}
	if n := e.count(t, `SELECT count(DISTINCT evidence_type) FROM evidence WHERE session_id = $1`, r.created.SessionID); n != 8 {
		t.Fatalf("%d evidence types recorded, want all 8 checks", n)
	}
	var captures int
	must(t, e.pool.QueryRow(ctx, `SELECT count(DISTINCT capture_id) FROM evidence
		WHERE session_id = $1 AND evidence_type IN ('LIVENESS', 'IDENTITY_MATCH')`, r.created.SessionID).Scan(&captures))
	if captures != 1 {
		t.Fatalf("liveness and match came from %d captures, want 1", captures)
	}

	// The audit chain verifies, and no fixture identifier reached an event,
	// an audit record or a log line.
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	// fx-lowquality-007 has no match signal, so its identity-match call fails
	// and the worker logs it: the log scan has something to scan.
	e.onboard(t, "fx-lowquality-007")
	if e.logs.Len() == 0 {
		t.Fatal("the worker logged nothing; the log scan below would prove nothing")
	}
	for _, secret := range []string{"fx-pass-001", "DOC-fx-pass-001", "fx-lowquality-007", "DOC-fx-lowquality-007"} {
		if n := e.count(t, `SELECT count(*) FROM domain_events WHERE tenant_id = $1 AND payload::text LIKE '%' || $2 || '%'`, e.tenantID, secret); n != 0 {
			t.Fatalf("%d domain events carry %q", n, secret)
		}
	}
	requireCleanLogs(t, e.logs.String(), 1)
}

// Identical inputs, identical decisions: the determinism the gate asks for,
// across two institutions that share nothing but the fixture.
func TestIdenticalInputsProduceIdenticalDecisions(t *testing.T) {
	for _, fixture := range []string{"fx-pass-001", "fx-mismatch-006", "fx-sanctions-010"} {
		t.Run(fixture, func(t *testing.T) {
			a := newEnv(t, "dev").onboard(t, fixture)
			b := newEnv(t, "dev").onboard(t, fixture)
			if a.final.To != b.final.To {
				t.Fatalf("sessions ended %s and %s", a.final.To, b.final.To)
			}
			da, db := a.decision.Decision, b.decision.Decision
			if da.Outcome != db.Outcome || da.Rule != db.Rule || !slices.Equal(da.ReasonCodes, db.ReasonCodes) ||
				fmt.Sprint(da.GateResults) != fmt.Sprint(db.GateResults) || da.PolicyVersion != db.PolicyVersion {
				t.Fatalf("decisions differ:\n%+v\n%+v", da, db)
			}
			ra, err := canonjson.Marshal(a.score.Result)
			must(t, err)
			rb, err := canonjson.Marshal(b.score.Result)
			must(t, err)
			if !bytes.Equal(ra, rb) {
				t.Fatalf("score results differ:\n%s\n%s", ra, rb)
			}
		})
	}
}

// The fixture catalogue through the whole flow, with the failure tests the gate
// names (T-FR-02, T-FR-03, T-FR-04, T-FR-05).
func TestTheFixtureCatalogueEndToEnd(t *testing.T) {
	e := newEnv(t, "dev")
	cases := []struct {
		fixture string
		ends    string
		reason  string
		rule    policy.Rule
	}{
		{"fx-docsig-fail-002", "REJECTED", "DOC_SIG_INVALID", policy.RuleGateFailed},
		{"fx-doc-expired-003", "REJECTED", "DOC_EXPIRED", policy.RuleGateFailed},
		{"fx-spoof-005", "REJECTED", "LIVENESS_FAILED", policy.RuleGateFailed},
		{"fx-mismatch-006", "REJECTED", "IDENTITY_MISMATCH", policy.RuleGateFailed},
		{"fx-lowquality-007", "REJECTED", "LOW_QUALITY", policy.RuleInsufficientEvidence},
		{"fx-sanctions-010", "MANUAL_REVIEW", "SANCTIONS_HIT", policy.RuleConfigured},
		{"fx-bioauth-fail-011", "MANUAL_REVIEW", "UNHANDLED_EVIDENCE_FAILURE", policy.RuleConfigured},
		{"fx-match-unknown-013", "MANUAL_REVIEW", "INSUFFICIENT_EVIDENCE", policy.RuleInsufficientEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			r := e.onboard(t, tc.fixture)
			if string(r.final.To) != tc.ends || r.decision.Decision.Rule != tc.rule ||
				!slices.Contains(r.decision.Decision.ReasonCodes, tc.reason) {
				t.Fatalf("ended %s by %s with %v; want %s by %s with %s",
					r.final.To, r.decision.Decision.Rule, r.decision.Decision.ReasonCodes, tc.ends, tc.rule, tc.reason)
			}
			if tc.rule == policy.RuleGateFailed && r.score.Result.Status != scoring.StatusNotScored {
				t.Fatalf("a hard-gate failure was scored: %s", r.score.Result.Status)
			}
			block, err := identityblock.Load(context.Background(), e.pool, e.tenantID, r.created.BlockID)
			must(t, err)
			want := identityblock.StateDiscarded
			if tc.ends == "MANUAL_REVIEW" {
				want = identityblock.StateProvisional
			}
			if block.State != want {
				t.Fatalf("block %s, want %s", block.State, want)
			}
		})
	}

	// T-FR-04: low quality is retried up to the cap before it is rejected.
	low := e.onboard(t, "fx-lowquality-007")
	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND check_type = 'LIVENESS'`, low.created.SessionID); n != 3 {
		t.Fatalf("%d liveness attempts for a low-quality capture, want the cap of 3", n)
	}

	// T-FR-03: a failed liveness never reaches identity match.
	spoof := e.onboard(t, "fx-spoof-005")
	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND check_type = 'IDENTITY_MATCH'`, spoof.created.SessionID); n != 0 {
		t.Fatalf("identity match was scheduled after liveness failed (%d checks)", n)
	}
	// T-FR-02: the document checks outstanding when the signature failed were cancelled.
	tampered := e.onboard(t, "fx-docsig-fail-002")
	if n := e.count(t, `SELECT count(*) FROM verification_checks WHERE session_id = $1 AND state NOT IN ('COMPLETED', 'CANCELLED')`, tampered.created.SessionID); n != 0 {
		t.Fatalf("%d checks were left unfinished after the gate failed", n)
	}

	// T-FR-05: the same person twice goes to review, and the second block stays provisional.
	first := e.onboard(t, "fx-duplicate-009")
	if first.final.To != "VERIFIED" {
		t.Fatalf("the first fx-duplicate-009 onboarding ended %s", first.final.To)
	}
	second := e.onboard(t, "fx-duplicate-009")
	if second.final.To != "MANUAL_REVIEW" || !slices.Contains(second.decision.Decision.ReasonCodes, policy.ReasonDuplicateBlockFound) {
		t.Fatalf("a duplicate ended %s with %v", second.final.To, second.decision.Decision.ReasonCodes)
	}

	// A source that never answers leaves the session waiting for a document.
	timeout := e.onboard(t, "fx-provider-unknown-004")
	if timeout.final.Waiting != onboarding.WaitingForDocument {
		t.Fatalf("a document source timeout left the session waiting for %q", timeout.final.Waiting)
	}
	if err := audittest.VerifyTenant(t, e.pool, e.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	// Every failure path above logged through the worker; none of it names a
	// subject or carries a personal-data-shaped value.
	requireCleanLogs(t, e.logs.String(), 1)
}

// The fourth stand-in control: stand-in evidence cannot verify anyone outside
// dev, even if stand-ins were somehow wired in.
func TestStandInEvidenceCannotVerifyOutsideDev(t *testing.T) {
	e := newEnv(t, "test")
	r := e.onboard(t, "fx-pass-001")
	if r.final.To != "REJECTED" || !slices.Contains(r.decision.Decision.ReasonCodes, "PROVIDER_CLASS_NOT_PERMITTED") {
		t.Fatalf("stand-in evidence evaluated for test ended %s with %v", r.final.To, r.decision.Decision.ReasonCodes)
	}
}
