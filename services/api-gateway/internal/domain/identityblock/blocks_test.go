package identityblock_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

// recorder is a dependent that records every cascade it receives.
type recorder struct {
	mu       sync.Mutex
	cascades []identityblock.Cascade
	fail     error
}

func (r *recorder) Name() string { return "recorder" }
func (r *recorder) Locks(context.Context, pgx.Tx, uuid.UUID, uuid.UUID, fsm.Trigger) ([]applier.LockRef, error) {
	return nil, nil
}
func (r *recorder) Apply(_ context.Context, _ *applier.Unit, c identityblock.Cascade) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.cascades = append(r.cascades, c)
	return nil
}

func (r *recorder) last(t *testing.T) identityblock.Cascade {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cascades) == 0 {
		t.Fatal("no cascade was received")
	}
	return r.cascades[len(r.cascades)-1]
}

type fixture struct {
	pool      *pgxpool.Pool
	tenantID  uuid.UUID
	instID    uuid.UUID
	digests   *digest.Keyring
	keys      *keyprovider.LocalKeyringProvider
	app       *applier.Applier
	blocks    *identityblock.Blocks
	dependent *recorder
}

var intervals = map[identityblock.RiskCategory]time.Duration{
	identityblock.RiskLow: 10 * 365 * 24 * time.Hour, identityblock.RiskMedium: 8 * 365 * 24 * time.Hour,
	identityblock.RiskHigh: 2 * 365 * 24 * time.Hour,
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping identity block test: set APP_DSN")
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

	f := &fixture{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7()),
		digests: keyring(t, 1, "blocks-test"), dependent: &recorder{}}
	f.exec(t, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','blocks test')`, f.tenantID)

	f.app, err = applier.New(pool, f.digests, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	sink, err := custody.NewUnwrapAudit(f.app)
	if err != nil {
		t.Fatalf("NewUnwrapAudit: %v", err)
	}
	f.keys, err = keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	f.institution(t, f.instID)
	f.blocks = f.service(t, 0)
	return f
}

func (f *fixture) service(t *testing.T, retention time.Duration) *identityblock.Blocks {
	t.Helper()
	b, err := identityblock.NewBlocks(f.app, f.pool, f.keys, f.digests, "svc_orchestrator",
		identityblock.Options{CDDInterval: intervals, Retention: retention}, f.dependent)
	if err != nil {
		t.Fatalf("NewBlocks: %v", err)
	}
	return b
}

func (f *fixture) institution(t *testing.T, id uuid.UUID) {
	t.Helper()
	f.exec(t, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Block Bank','ACTIVE','dev')`, id, f.tenantID, "LEI-"+id.String())
	for _, p := range keyprovider.KEKPurposes() {
		if _, err := f.keys.GenerateKEK(id.String(), p); err != nil {
			t.Fatalf("GenerateKEK: %v", err)
		}
	}
}

func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

// session inserts an onboarding session.
func (f *fixture) session(t *testing.T, inst uuid.UUID, subtype string, block *uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at, block_id)
		VALUES ($1,$2,$3,'ONBOARDING_FULL',$4,'DECISION_MADE','plan-v1','prin_1', now() + interval '1 day', $5)`,
		id, f.tenantID, inst, subtype, block)
	return id
}

// decision inserts a standing decision with the score result it rests on.
func (f *fixture) decision(t *testing.T, inst, session uuid.UUID, outcome string) uuid.UUID {
	t.Helper()
	score, decision := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO score_results (score_result_id, tenant_id, institution_id, session_id, status, score,
		reason_codes, input_schema, model_version, scoring_config_version, feature_schema_version,
		engine_build_digest, input_hash, input_hash_key_version, state)
		VALUES ($1,$2,$3,$4,'GENERATED',1000,'{STUB_ENGINE}','ukyc.scoring-input.v1','score-stub-v0','none',
		'features-v0','sha256:x', $5, 1, 'GENERATED')`, score, f.tenantID, inst, session, make([]byte, 32))
	f.exec(t, `INSERT INTO decisions (decision_id, tenant_id, institution_id, session_id, decision_type, outcome, rule,
		reason_codes, gate_results, score_result_id, policy_version, policy_digest, basis, decided_by, state)
		VALUES ($1,$2,$3,$4,'ONBOARDING',$5,'R6_OTHERWISE','{}','{"HG-DOC-SIG":"PASS"}',$6,'policy-v1.0.0',
		'sha256:`+strings.Repeat("a", 64)+`','AUTOMATED','svc_orchestrator','FINAL')`, decision, f.tenantID, inst, session, outcome, score)
	return decision
}

func (f *fixture) provision(t *testing.T, inst uuid.UUID) (block, session uuid.UUID) {
	t.Helper()
	session = f.session(t, inst, "INITIAL", nil)
	block, err := f.blocks.Provision(context.Background(), identityblock.ProvisionRequest{
		TenantID: f.tenantID, InstitutionID: inst, SessionID: session, CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return block, session
}

func (f *fixture) versionRequest(inst, block, session, decision uuid.UUID, claims identityblock.Claims, subject identityblock.LookupSubject) identityblock.VersionRequest {
	var ovds []uuid.UUID
	for _, r := range claims.OVDReferences {
		ovds = append(ovds, r.OVDID)
	}
	return identityblock.VersionRequest{
		TenantID: f.tenantID, InstitutionID: inst, BlockID: block, SessionID: session, DecisionID: decision,
		Claims: claims, Lookup: subject, OVDRecordIDs: ovds, EvidenceIDs: []uuid.UUID{uuid.Must(uuid.NewV7())},
		RiskCategory: identityblock.RiskMedium, CommandID: uuid.NewString(),
	}
}

// uniqueSubject gives each test its own person, so blocks from other tests
// never look like duplicates.
func uniqueSubject() (identityblock.Claims, identityblock.LookupSubject) {
	c, s := sampleClaims(), sampleSubject()
	s.PrimaryDocumentNumber = "Z" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	return c, s
}

func (f *fixture) active(t *testing.T) (block, session uuid.UUID, claims identityblock.Claims, subject identityblock.LookupSubject) {
	t.Helper()
	block, session = f.provision(t, f.instID)
	claims, subject = uniqueSubject()
	decision := f.decision(t, f.instID, session, "VERIFIED")
	if err := f.blocks.Activate(context.Background(), f.versionRequest(f.instID, block, session, decision, claims, subject)); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	return block, session, claims, subject
}

func (f *fixture) load(t *testing.T, block uuid.UUID) identityblock.Block {
	t.Helper()
	b, err := identityblock.Load(context.Background(), f.pool, f.tenantID, block)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return b
}

func serviceAuthz(inst, session uuid.UUID) keyprovider.DecryptAuthorization {
	return keyprovider.DecryptAuthorization{
		Principal: "svc_orchestrator", PrincipalKind: keyprovider.KindService, InstitutionID: inst.String(),
		PurposeOfUse: keyprovider.UseVerificationProcessing, BasisRef: session.String(),
	}
}

func TestABlockIsProvisionedOncePerInitialSession(t *testing.T) {
	f := newFixture(t)
	block, session := f.provision(t, f.instID)

	b := f.load(t, block)
	if b.State != identityblock.StateProvisional || b.CurrentVersionNo != 0 || b.CreatedFromSessionID != session ||
		!strings.HasPrefix(b.SubjectReference, "subj_") || b.LookupIndex != nil {
		t.Fatalf("provisioned block %+v", b)
	}
	var attached uuid.UUID
	if err := f.pool.QueryRow(context.Background(), `SELECT block_id FROM verification_sessions WHERE session_id = $1`, session).Scan(&attached); err != nil || attached != block {
		t.Fatalf("session points at %s (%v), want %s", attached, err, block)
	}

	again, err := f.blocks.Provision(context.Background(), identityblock.ProvisionRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: session, CommandID: uuid.NewString(),
	})
	if err != nil || again != block {
		t.Fatalf("a second provision for the session: %s %v, want %s", again, err, block)
	}

	refresh := f.session(t, f.instID, "CDD_REFRESH", nil)
	if _, err := f.blocks.Provision(context.Background(), identityblock.ProvisionRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: refresh, CommandID: uuid.NewString(),
	}); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a CDD refresh session provisioned a block: %v", err)
	}
	if f.load(t, block).SubjectReference == "" {
		t.Fatal("subject reference missing")
	}
	if other, _ := f.provision(t, f.instID); f.load(t, other).SubjectReference == b.SubjectReference {
		t.Fatal("two blocks share a subject reference")
	}
}

func TestActivationNeedsAStandingVerifiedDecision(t *testing.T) {
	f := newFixture(t)
	block, session := f.provision(t, f.instID)
	claims, subject := uniqueSubject()

	missingProvenance := f.versionRequest(f.instID, block, session, uuid.Must(uuid.NewV7()), claims, subject)
	missingProvenance.OVDRecordIDs = missingProvenance.OVDRecordIDs[:1]
	if err := f.blocks.Activate(context.Background(), missingProvenance); !errors.Is(err, identityblock.ErrInvalidClaims) {
		t.Fatalf("claims citing a document not recorded as provenance: %v", err)
	}

	review := f.decision(t, f.instID, session, "MANUAL_REVIEW")
	if err := f.blocks.Activate(context.Background(), f.versionRequest(f.instID, block, session, review, claims, subject)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("activation on a MANUAL_REVIEW decision: %v, want PRECONDITION_FAILED", err)
	}
	if b := f.load(t, block); b.State != identityblock.StateProvisional || b.CurrentVersionNo != 0 {
		t.Fatalf("a refused activation left %+v", b)
	}
	var deks int
	if err := f.pool.QueryRow(context.Background(), `
		SELECT count(*) FROM wrapped_deks WHERE owner_institution_id = $1 AND purpose = 'pii'`, f.instID).Scan(&deks); err != nil || deks != 0 {
		t.Fatalf("a refused activation left %d wrapped keys (%v)", deks, err)
	}
}

// §7.1: a version says what it rests on, and the block's origin says which of
// the two it must be. A block this institution verified rests on its own
// documents; a block onboarded by reuse rests on the evidence of the delivery it
// was given, and holds no document — claiming otherwise would misstate where its
// claims came from, to its own auditors above all.
func TestAVersionRestsOnDocumentsOrOnADelivery(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	block, session := f.provision(t, f.instID)
	claims, subject := uniqueSubject()
	decision := f.decision(t, f.instID, session, "VERIFIED")

	noDocuments := f.versionRequest(f.instID, block, session, decision, claims, subject)
	noDocuments.OVDRecordIDs = nil
	noDocuments.Claims.OVDReferences = nil
	if err := f.blocks.Activate(ctx, noDocuments); err == nil {
		t.Error("a directly onboarded block was activated on no documents")
	}

	withDocuments := f.versionRequest(f.instID, block, session, decision, claims, subject)
	withDocuments.Origin = identityblock.OriginReuse
	if err := f.blocks.Activate(ctx, withDocuments); err == nil {
		t.Error("a block onboarded by reuse was activated on documents of its own")
	}

	byReuse := f.versionRequest(f.instID, block, session, decision, claims, subject)
	byReuse.Origin = identityblock.OriginReuse
	byReuse.OVDRecordIDs = nil
	byReuse.Claims.OVDReferences = nil
	byReuse.EvidenceIDs = nil
	if err := f.blocks.Activate(ctx, byReuse); err == nil {
		t.Error("a block onboarded by reuse was activated on nothing at all")
	}
}

func TestAnActivatedBlockHoldsEncryptedClaimsAndCascades(t *testing.T) {
	f := newFixture(t)
	block, session := f.provision(t, f.instID)
	claims, subject := uniqueSubject()

	otherSession := f.session(t, f.instID, "INITIAL", nil)
	foreignDecision := f.decision(t, f.instID, otherSession, "VERIFIED")
	if err := f.blocks.Activate(context.Background(), f.versionRequest(f.instID, block, session, foreignDecision, claims, subject)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("activation on another session's decision: %v, want PRECONDITION_FAILED", err)
	}

	decision := f.decision(t, f.instID, session, "VERIFIED")
	req := f.versionRequest(f.instID, block, session, decision, claims, subject)
	if err := f.blocks.Activate(context.Background(), req); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	b := f.load(t, block)
	if b.State != identityblock.StateActive || b.CurrentVersionNo != 1 || len(b.LookupIndex) != 32 ||
		b.CDDRiskCategory == nil || *b.CDDRiskCategory != identityblock.RiskMedium || b.MaterialChange {
		t.Fatalf("active block %+v", b)
	}
	if !slices.Equal(b.ClaimNames, claims.Names()) {
		t.Fatalf("claim names %v", b.ClaimNames)
	}
	var dueInDays float64
	if err := f.pool.QueryRow(context.Background(), `SELECT extract(epoch FROM cdd_due_at - now()) / 86400 FROM identity_blocks WHERE block_id = $1`, block).Scan(&dueInDays); err != nil {
		t.Fatalf("read due date: %v", err)
	}
	if want := intervals[identityblock.RiskMedium].Hours() / 24; dueInDays < want-1 || dueInDays > want+1 {
		t.Fatalf("CDD due in %.1f days, want about %.0f", dueInDays, want)
	}

	read, err := f.blocks.ReadClaims(context.Background(), f.tenantID, block, 1, serviceAuthz(f.instID, session))
	if err != nil {
		t.Fatalf("ReadClaims: %v", err)
	}
	if read.LegalName != claims.LegalName || read.DateOfBirth != claims.DateOfBirth || len(read.OVDReferences) != 2 {
		t.Fatalf("claims read back %+v", read)
	}

	// The stored bytes are ciphertext: no claim value appears in them.
	var ct []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT claims_ct FROM identity_block_versions WHERE block_id = $1`, block).Scan(&ct); err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	for _, value := range []string{claims.LegalName, claims.DateOfBirth, claims.Address} {
		if strings.Contains(string(ct), value) {
			t.Fatalf("the stored version contains %q in the clear", value)
		}
	}

	// A reviewer from another institution cannot open it.
	foreign := serviceAuthz(uuid.Must(uuid.NewV7()), session)
	if _, err := f.blocks.ReadClaims(context.Background(), f.tenantID, block, 1, foreign); !errors.Is(err, keyprovider.ErrUnauthorized) {
		t.Fatalf("another institution read the claims: %v", err)
	}

	c := f.dependent.last(t)
	if c.Trigger != identityblock.TriggerActivate || c.From != identityblock.StateProvisional || c.To != identityblock.StateActive ||
		c.BlockID != block || c.InstitutionID != f.instID {
		t.Fatalf("activation cascade %+v", c)
	}

	// Replaying the session's activation writes nothing new.
	if err := f.blocks.Activate(context.Background(), req); err != nil {
		t.Fatalf("replayed activation: %v", err)
	}
	if f.load(t, block).CurrentVersionNo != 1 {
		t.Fatal("a replay appended a version")
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestAnInstitutionHoldsOneBlockPerPerson(t *testing.T) {
	f := newFixture(t)
	first, _, claims, subject := f.active(t)

	second, session := f.provision(t, f.instID)
	decision := f.decision(t, f.instID, session, "VERIFIED")
	err := f.blocks.Activate(context.Background(), f.versionRequest(f.instID, second, session, decision, claims, subject))
	if !errors.Is(err, identityblock.ErrDuplicateBlock) || !fsm.IsCode(err, fsm.CodeConflict) {
		t.Fatalf("a second block for the same person: %v, want a duplicate CONFLICT", err)
	}
	if b := f.load(t, second); b.State != identityblock.StateProvisional || b.CurrentVersionNo != 0 {
		t.Fatalf("the refused activation left %+v", b)
	}
	found, ok, err := f.blocks.FindDuplicate(context.Background(), f.instID, subject)
	if err != nil || !ok || found != first {
		t.Fatalf("FindDuplicate: %s %v %v, want %s", found, ok, err, first)
	}

	// Another institution onboarding the same person is not a duplicate: it
	// cannot even see that the first institution exists.
	g := newFixture(t)
	block, otherSession := g.provision(t, g.instID)
	otherDecision := g.decision(t, g.instID, otherSession, "VERIFIED")
	if err := g.blocks.Activate(context.Background(), g.versionRequest(g.instID, block, otherSession, otherDecision, claims, subject)); err != nil {
		t.Fatalf("another institution's block for the same person: %v", err)
	}
	if found, ok, _ := g.blocks.FindDuplicate(context.Background(), g.instID, subject); !ok || found != block {
		t.Fatal("the other institution cannot find its own block")
	}
	a, b := f.load(t, first), g.load(t, block)
	if string(a.LookupIndex) == string(b.LookupIndex) {
		t.Fatal("two institutions stored the same lookup index for one person")
	}
}

func TestARefreshAppendsAVersionAndTheBlockStaysActive(t *testing.T) {
	f := newFixture(t)
	block, initial, claims, subject := f.active(t)

	refresh := func(mutate func(*identityblock.Claims)) (int, bool, identityblock.VersionRequest, error) {
		session := f.session(t, f.instID, "CDD_REFRESH", &block)
		decision := f.decision(t, f.instID, session, "VERIFIED")
		c := claims
		c.OVDReferences = append([]identityblock.OVDReference{}, claims.OVDReferences...)
		mutate(&c)
		req := f.versionRequest(f.instID, block, session, decision, c, subject)
		n, material, err := f.blocks.AppendVersion(context.Background(), req)
		return n, material, req, err
	}

	n, material, req, err := refresh(func(c *identityblock.Claims) { c.Address = "3 Hill Street" })
	if err != nil || n != 2 || material {
		t.Fatalf("address refresh: version %d material %v err %v", n, material, err)
	}
	b := f.load(t, block)
	if b.State != identityblock.StateActive || b.CurrentVersionNo != 2 || !slices.Equal(b.ChangedClaimNames, []string{"address"}) {
		t.Fatalf("after refresh %+v", b)
	}
	if c := f.dependent.last(t); c.Trigger != identityblock.TriggerAppendVersion || c.MaterialChange {
		t.Fatalf("refresh cascade %+v", c)
	}
	if again, _, err := f.blocks.AppendVersion(context.Background(), req); err != nil || again != 2 {
		t.Fatalf("replayed refresh: %d %v", again, err)
	}

	n, material, _, err = refresh(func(c *identityblock.Claims) { c.DateOfBirth = "1991-04-12" })
	if err != nil || n != 3 || !material {
		t.Fatalf("birth date refresh: version %d material %v err %v", n, material, err)
	}
	if c := f.dependent.last(t); !c.MaterialChange {
		t.Fatal("a material change did not reach the dependents")
	}

	// Earlier versions are untouched and still readable.
	v1, err := f.blocks.ReadClaims(context.Background(), f.tenantID, block, 1, serviceAuthz(f.instID, initial))
	if err != nil || v1.DateOfBirth != claims.DateOfBirth || v1.Address != claims.Address {
		t.Fatalf("version 1 after refreshes: %+v %v", v1, err)
	}

	// An INITIAL session cannot refresh a block.
	stray := f.session(t, f.instID, "INITIAL", nil)
	strayDecision := f.decision(t, f.instID, stray, "VERIFIED")
	if _, _, err := f.blocks.AppendVersion(context.Background(), f.versionRequest(f.instID, block, stray, strayDecision, claims, subject)); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("an INITIAL session appended a version: %v", err)
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestLifecycleChangesCascadeAndReinstateReversesItsOwnSuspension(t *testing.T) {
	f := newFixture(t)
	block, _, _, _ := f.active(t)
	req := func(reason string) identityblock.LifecycleRequest {
		return identityblock.LifecycleRequest{TenantID: f.tenantID, InstitutionID: f.instID, BlockID: block,
			Principal: "prin_compliance", ReasonCode: reason, CommandID: uuid.NewString()}
	}

	if err := f.blocks.Suspend(context.Background(), req("")); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("a suspension without a reason: %v", err)
	}
	if err := f.blocks.Suspend(context.Background(), req("FRAUD_INVESTIGATION")); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	suspended := f.dependent.last(t)
	if suspended.Trigger != identityblock.TriggerSuspend || suspended.SuspensionID == nil || suspended.Actor.Kind != fsm.ActorInstitution {
		t.Fatalf("suspension cascade %+v", suspended)
	}
	if b := f.load(t, block); b.State != identityblock.StateSuspended || b.SuspensionID == nil || *b.SuspensionID != *suspended.SuspensionID {
		t.Fatalf("suspended block %+v", b)
	}

	if err := f.blocks.Reinstate(context.Background(), req("INVESTIGATION_CLEARED")); err != nil {
		t.Fatalf("Reinstate: %v", err)
	}
	reinstated := f.dependent.last(t)
	if reinstated.Trigger != identityblock.TriggerReinstate || reinstated.SuspensionID == nil || *reinstated.SuspensionID != *suspended.SuspensionID {
		t.Fatalf("reinstatement names suspension %v, want %v", reinstated.SuspensionID, *suspended.SuspensionID)
	}
	if b := f.load(t, block); b.State != identityblock.StateActive || b.SuspensionID != nil {
		t.Fatalf("reinstated block %+v", b)
	}

	if err := f.blocks.Suspend(context.Background(), req("FRAUD_INVESTIGATION")); err != nil {
		t.Fatalf("second Suspend: %v", err)
	}
	second := f.dependent.last(t)
	if *second.SuspensionID == *suspended.SuspensionID {
		t.Fatal("two suspensions share an id; a reinstatement could reverse the wrong one")
	}
	if err := f.blocks.Revoke(context.Background(), req("IDENTITY_FRAUD")); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	revoked := f.dependent.last(t)
	if revoked.Trigger != identityblock.TriggerRevoke || revoked.From != identityblock.StateSuspended ||
		revoked.SuspensionID == nil || *revoked.SuspensionID != *second.SuspensionID {
		t.Fatalf("revocation cascade %+v", revoked)
	}
	b := f.load(t, block)
	if b.State != identityblock.StateRevoked || b.SuspensionID != nil || b.RetentionUntil == nil || *b.LifecycleReason != "IDENTITY_FRAUD" {
		t.Fatalf("revoked block %+v", b)
	}
	if err := f.blocks.Reinstate(context.Background(), req("MISTAKE")); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("reinstating a revoked block: %v", err)
	}

	var actorType string
	if err := f.pool.QueryRow(context.Background(), `
		SELECT a.actor_type FROM audit_records a JOIN domain_events e ON e.event_id = a.event_id
		 WHERE e.aggregate_id = $1 AND a.audit_type = 'IDENTITY_BLOCK_REVOKED'`, block).Scan(&actorType); err != nil || actorType != "INSTITUTION" {
		t.Fatalf("revocation audited as %q (%v)", actorType, err)
	}
}

func TestAFailedCascadeLeavesTheBlockUnchanged(t *testing.T) {
	f := newFixture(t)
	block, _, _, _ := f.active(t)
	f.dependent.fail = errors.New("reference store unavailable")
	err := f.blocks.Suspend(context.Background(), identityblock.LifecycleRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, BlockID: block, Principal: "prin_compliance",
		ReasonCode: "FRAUD_INVESTIGATION", CommandID: uuid.NewString(),
	})
	if err == nil {
		t.Fatal("the suspension succeeded although its cascade failed")
	}
	if b := f.load(t, block); b.State != identityblock.StateActive {
		t.Fatalf("the block moved to %s without its dependents", b.State)
	}
}

func TestAProvisionalBlockIsDiscarded(t *testing.T) {
	f := newFixture(t)
	block, session := f.provision(t, f.instID)
	if err := f.blocks.Discard(context.Background(), f.tenantID, block, uuid.NewString()); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if c := f.dependent.last(t); c.Trigger != identityblock.TriggerDiscard || c.To != identityblock.StateDiscarded || c.InstitutionID != f.instID {
		t.Fatalf("discard cascade %+v", c)
	}
	claims, subject := uniqueSubject()
	decision := f.decision(t, f.instID, session, "VERIFIED")
	if err := f.blocks.Activate(context.Background(), f.versionRequest(f.instID, block, session, decision, claims, subject)); !fsm.IsCode(err, fsm.CodeIllegalTransition) {
		t.Fatalf("activating a discarded block: %v", err)
	}
}

func TestPurgeShredsTheClaimsAfterRetention(t *testing.T) {
	f := newFixture(t)
	block, session, _, subject := f.active(t)
	material := f.materialFor(t, session, "RETAINED")

	closeReq := identityblock.LifecycleRequest{TenantID: f.tenantID, InstitutionID: f.instID, BlockID: block,
		Principal: "prin_ops", ReasonCode: "RELATIONSHIP_ENDED", CommandID: uuid.NewString()}
	if err := f.blocks.Close(context.Background(), closeReq); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := f.blocks.Archive(context.Background(), f.tenantID, block, uuid.NewString()); err != nil {
		t.Fatalf("Archive: %v", err)
	}

	patient := f.service(t, time.Hour)
	blockWithRetention, s2, _, _ := f.active(t)
	if err := patient.Close(context.Background(), identityblock.LifecycleRequest{TenantID: f.tenantID, InstitutionID: f.instID,
		BlockID: blockWithRetention, Principal: "prin_ops", ReasonCode: "RELATIONSHIP_ENDED", CommandID: uuid.NewString()}); err != nil {
		t.Fatalf("Close with retention: %v", err)
	}
	_ = s2
	if err := patient.Archive(context.Background(), f.tenantID, blockWithRetention, uuid.NewString()); err != nil {
		t.Fatalf("Archive with retention: %v", err)
	}
	if err := patient.Purge(context.Background(), f.tenantID, blockWithRetention, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) ||
		!strings.Contains(err.Error(), identityblock.ReasonRetentionNotElapsed) {
		t.Fatalf("purge inside retention: %v", err)
	}

	hold := f.materialFor(t, session, "LEGAL_HOLD")
	if err := f.blocks.Purge(context.Background(), f.tenantID, block, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) ||
		!strings.Contains(err.Error(), identityblock.ReasonLegalHold) {
		t.Fatalf("purge under legal hold: %v", err)
	}
	f.exec(t, `UPDATE raw_document_materials SET state = 'RETAINED', legal_hold_ref = NULL WHERE material_id = $1`, hold)

	if err := f.blocks.Purge(context.Background(), f.tenantID, block, uuid.NewString()); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	b := f.load(t, block)
	if b.State != identityblock.StatePurged || b.LookupIndex != nil {
		t.Fatalf("purged block %+v", b)
	}
	if _, err := f.blocks.ReadClaims(context.Background(), f.tenantID, block, 1, serviceAuthz(f.instID, session)); err == nil {
		t.Fatal("claims were readable after purge")
	}
	for _, m := range []uuid.UUID{material, hold} {
		var state string
		if err := f.pool.QueryRow(context.Background(), `SELECT state FROM raw_document_materials WHERE material_id = $1`, m).Scan(&state); err != nil || state != "PURGE_PENDING" {
			t.Fatalf("material %s is %s (%v), want PURGE_PENDING", m, state, err)
		}
	}
	if _, found, _ := f.blocks.FindDuplicate(context.Background(), f.instID, subject); found {
		t.Fatal("a purged block still answers a duplicate lookup")
	}
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func (f *fixture) materialFor(t *testing.T, session uuid.UUID, state string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	dek := "dek_" + uuid.NewString()
	f.exec(t, `INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
		VALUES ($1,$2,'document','kek',1,'\x00','\x00')`, dek, f.instID)
	var hold *string
	if state == "LEGAL_HOLD" {
		ref := "HOLD-1"
		hold = &ref
	}
	f.exec(t, `INSERT INTO raw_document_materials (material_id, tenant_id, institution_id, session_id, blob_ref, dek_id,
		ciphertext_bytes, content_type, material_digest_hmac, state, legal_hold_ref)
		VALUES ($1,$2,$3,$4,'blob_x',$5,10,'application/pdf',$6,$7,$8)`,
		id, f.tenantID, f.instID, session, dek, []byte(id.String()[:32]), state, hold)
	return id
}

// The database holds the block invariants itself.
func TestTheDatabaseRefusesInadmissibleBlockWrites(t *testing.T) {
	f := newFixture(t)
	block, session, _, _ := f.active(t)
	review := f.session(t, f.instID, "CDD_REFRESH", &block)
	reviewDecision := f.decision(t, f.instID, review, "MANUAL_REVIEW")

	insertVersion := func(versionNo int, decision, source uuid.UUID) string {
		return `INSERT INTO identity_block_versions (block_id, version_no, tenant_id, institution_id, claims_ct, claims_dek_id,
			claim_names, claim_schema_version, claim_fingerprints, fingerprint_key_version, source_session_id,
			source_decision_id, ovd_record_ids, evidence_ids, material_change, changed_claim_names)
			SELECT block_id, ` + strconv.Itoa(versionNo) + `, tenant_id, institution_id, claims_ct, claims_dek_id, claim_names,
			       claim_schema_version, claim_fingerprints, fingerprint_key_version, '` + source.String() + `',
			       '` + decision.String() + `', ovd_record_ids, evidence_ids, false, '{}'
			  FROM identity_block_versions WHERE block_id = '` + block.String() + `' AND version_no = 1`
	}

	cases := []struct {
		name       string
		sql        string
		code       string
		constraint string
	}{
		{"a version resting on a MANUAL_REVIEW decision", `BEGIN; UPDATE identity_blocks SET current_version_no = 2 WHERE block_id = '` + block.String() + `'; ` +
			insertVersion(2, reviewDecision, review) + `; COMMIT;`, "23514", "identity_block_versions_verified_decision"},
		{"a version that is not the block's current one", insertVersion(5, f.decision(t, f.instID, f.session(t, f.instID, "CDD_REFRESH", &block), "VERIFIED"), session),
			"23514", "identity_block_versions_is_current"},
		{"a version pointer with no version behind it", `UPDATE identity_blocks SET current_version_no = 2 WHERE block_id = '` + block.String() + `'`,
			"23503", "identity_blocks_current_version_exists"},
		{"a version pointer that skips", `UPDATE identity_blocks SET current_version_no = 3 WHERE block_id = '` + block.String() + `'`,
			"42501", ""},
		{"a block moved to another institution", `UPDATE identity_blocks SET institution_id = gen_random_uuid() WHERE block_id = '` + block.String() + `'`,
			"42501", ""},
		{"an edited version", `UPDATE identity_block_versions SET material_change = true WHERE block_id = '` + block.String() + `'`,
			"42501", ""},
		{"a deleted block", `DELETE FROM identity_blocks WHERE block_id = '` + block.String() + `'`, "42501", ""},
		{"an operational block without an index", `UPDATE identity_blocks SET lookup_index = NULL, lookup_index_key_version = NULL WHERE block_id = '` + block.String() + `'`,
			"23514", "identity_blocks_operational_is_indexed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := f.pool.Acquire(context.Background())
			if err != nil {
				t.Fatalf("acquire: %v", err)
			}
			defer conn.Release()
			_, err = conn.Exec(context.Background(), tc.sql)
			_, _ = conn.Exec(context.Background(), `ROLLBACK`)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) {
				t.Fatalf("the database allowed it (%v)", err)
			}
			if pgErr.Code != tc.code || (tc.constraint != "" && pgErr.ConstraintName != tc.constraint) {
				t.Fatalf("refused with %s %q (%s), want %s %q", pgErr.Code, pgErr.ConstraintName, pgErr.Message, tc.code, tc.constraint)
			}
		})
	}
	if b := f.load(t, block); b.CurrentVersionNo != 1 || b.State != identityblock.StateActive {
		t.Fatalf("the block changed: %+v", b)
	}
}
