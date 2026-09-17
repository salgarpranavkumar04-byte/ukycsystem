package biometricref

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit/audittest"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/kernel/outbox"
)

type fixture struct {
	pool       *pgxpool.Pool
	tenantID   uuid.UUID
	instID     uuid.UUID
	keys       *keyprovider.LocalKeyringProvider
	blocks     *identityblock.Blocks
	consents   *consent.Consents
	references *References
}

const maxAge = 365 * 24 * time.Hour

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping biometric reference test: set APP_DSN")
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
	key := func(p string) []byte { return []byte("bioref-test-" + p + "-key-0123456789abcdefghijklmn") }
	digests, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: key("event"), digest.PurposeAudit: key("audit"),
		digest.PurposeIndex: key("index"), digest.PurposeScoring: key("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	app, err := applier.New(pool, digests, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		t.Fatalf("applier.New: %v", err)
	}
	sink, err := custody.NewUnwrapAudit(app)
	if err != nil {
		t.Fatalf("NewUnwrapAudit: %v", err)
	}
	f := &fixture{pool: pool, tenantID: uuid.Must(uuid.NewV7()), instID: uuid.Must(uuid.NewV7())}
	f.keys, err = keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	if err != nil {
		t.Fatalf("NewLocalKeyring: %v", err)
	}
	f.exec(t, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','bioref test')`, f.tenantID)
	f.exec(t, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Bio Bank','ACTIVE','dev')`, f.instID, f.tenantID, "LEI-"+f.instID.String())
	for _, p := range keyprovider.KEKPurposes() {
		if _, err := f.keys.GenerateKEK(f.instID.String(), p); err != nil {
			t.Fatalf("GenerateKEK: %v", err)
		}
	}

	f.references, err = NewReferences(app, pool, f.keys, "svc_orchestrator", Options{MaxAge: maxAge, MinQualityPPM: 600_000})
	if err != nil {
		t.Fatalf("NewReferences: %v", err)
	}
	f.blocks, err = identityblock.NewBlocks(app, pool, f.keys, digests, "svc_orchestrator", identityblock.Options{
		CDDInterval: map[identityblock.RiskCategory]time.Duration{
			identityblock.RiskLow: maxAge, identityblock.RiskMedium: maxAge, identityblock.RiskHigh: maxAge,
		},
	}, f.references.BlockDependent())
	if err != nil {
		t.Fatalf("NewBlocks: %v", err)
	}
	f.consents, err = consent.NewConsents(app, pool, "svc_orchestrator", f.references.ConsentDependent())
	if err != nil {
		t.Fatalf("NewConsents: %v", err)
	}
	return f
}

func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("exec: %v\n%s", err, sql)
	}
}

// onboarding is one INITIAL session mid-flight: a provisional block, an
// enrollment consent, and liveness and match evidence on one capture.
type onboarding struct {
	session, block, consent, capture, liveness, match uuid.UUID
}

func (f *fixture) onboarding(t *testing.T, consentFor time.Duration) onboarding {
	t.Helper()
	return f.onboardingWith(t, consentFor, "PASS")
}

func (f *fixture) onboardingWith(t *testing.T, consentFor time.Duration, liveness string) onboarding {
	t.Helper()
	o := onboarding{session: uuid.Must(uuid.NewV7()), capture: uuid.Must(uuid.NewV7())}
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype,
		state, check_plan_version, created_by, expires_at)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','INITIAL','IDENTITY_PENDING','plan-v1','prin_1', now() + interval '1 day')`,
		o.session, f.tenantID, f.instID)
	var err error
	o.block, err = f.blocks.Provision(context.Background(), identityblock.ProvisionRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: o.session, CommandID: uuid.NewString()})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	o.consent, err = f.consents.Grant(context.Background(), consent.GrantRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: o.session, Type: consent.TypeBiometricReuseEnrollment,
		TextVersion: "reuse-consent-v1", Principal: "prin_channel", ValidUntil: time.Now().Add(consentFor), CommandID: uuid.NewString()})
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	o.liveness = f.evidence(t, o.session, "LIVENESS", liveness, o.capture)
	o.match = f.evidence(t, o.session, "IDENTITY_MATCH", "PASS", o.capture)
	return o
}

func (f *fixture) evidence(t *testing.T, session uuid.UUID, typ, result string, capture uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO evidence (evidence_id, tenant_id, institution_id, session_id, evidence_type, context, result,
		provider_id, provider_version, provider_class, model_id, model_version, weights_digest, thresholds_version,
		input_digest, input_digest_key_version, capture_id, observed_at, valid_until, state)
		VALUES ($1,$2,$3,$4,$5,'INITIAL_KYC',$6,'standin-face','1','STAND_IN','standin-model','1','sha256:w','t-v0',
		$7,1,$8, now() - interval '1 minute', now() + interval '1 hour','ACTIVE')`,
		id, f.tenantID, f.instID, session, typ, result, make([]byte, 32), capture)
	return id
}

func template() []byte { return []byte("standin-template:0123456789abcdef0123456789abcdef") }

func (f *fixture) enrollRequest(o onboarding) EnrollRequest {
	return EnrollRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, SessionID: o.session, ConsentID: o.consent,
		CaptureID: o.capture, LivenessEvidenceID: o.liveness, MatchEvidenceID: o.match,
		Source: SourceLiveCapture, Template: template(), TemplateFormat: "standin-template-v1", QualityPPM: 900_000,
		ExtractorModelID: "standin-face", ExtractorModelVersion: "1", ProviderClass: "STAND_IN", CommandID: uuid.NewString(),
	}
}

func (f *fixture) enroll(t *testing.T, o onboarding) uuid.UUID {
	t.Helper()
	id, err := f.references.Enroll(context.Background(), f.enrollRequest(o))
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	return id
}

func (f *fixture) activateBlock(t *testing.T, o onboarding) {
	t.Helper()
	score, decision := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO score_results (score_result_id, tenant_id, institution_id, session_id, status, score,
		reason_codes, input_schema, model_version, scoring_config_version, feature_schema_version,
		engine_build_digest, input_hash, input_hash_key_version, state)
		VALUES ($1,$2,$3,$4,'GENERATED',1000,'{STUB_ENGINE}','ukyc.scoring-input.v1','score-stub-v0','none',
		'features-v0','sha256:x',$5,1,'GENERATED')`, score, f.tenantID, f.instID, o.session, make([]byte, 32))
	f.exec(t, `INSERT INTO decisions (decision_id, tenant_id, institution_id, session_id, decision_type, outcome, rule,
		reason_codes, gate_results, score_result_id, policy_version, policy_digest, basis, decided_by, state)
		VALUES ($1,$2,$3,$4,'ONBOARDING','VERIFIED','R6_OTHERWISE','{}','{"HG-DOC-SIG":"PASS"}',$5,'policy-v1.0.0',
		'sha256:`+strings.Repeat("b", 64)+`','AUTOMATED','svc_orchestrator','FINAL')`, decision, f.tenantID, f.instID, o.session, score)
	ovd := uuid.Must(uuid.NewV7())
	err := f.blocks.Activate(context.Background(), identityblock.VersionRequest{
		TenantID: f.tenantID, InstitutionID: f.instID, BlockID: o.block, SessionID: o.session, DecisionID: decision,
		Claims: identityblock.Claims{SubjectToken: "fixture-" + o.session.String(), OVDReferences: []identityblock.OVDReference{
			{OVDID: ovd, DocumentType: "PAN", NumberMasked: "12AB", IssuingAuthority: "standin", Primary: true}}},
		Lookup: identityblock.LookupSubject{SubjectToken: "fixture-" + o.session.String(), PrimaryDocumentType: "PAN",
			PrimaryDocumentNumber: "PAN" + o.session.String()},
		OVDRecordIDs: []uuid.UUID{ovd}, RiskCategory: identityblock.RiskLow, CommandID: uuid.NewString(),
	})
	if err != nil {
		t.Fatalf("Activate block: %v", err)
	}
}

type row struct {
	state        State
	expiresAt    *time.Time
	suspensionID *uuid.UUID
	reason       *string
	templateCT   []byte
	dekID        string
}

func (f *fixture) row(t *testing.T, id uuid.UUID) row {
	t.Helper()
	var r row
	var state string
	if err := f.pool.QueryRow(context.Background(), `
		SELECT state, expires_at, suspension_id, revocation_reason, template_ct, template_dek_id
		  FROM holder_biometric_references WHERE reference_id = $1`, id).Scan(
		&state, &r.expiresAt, &r.suspensionID, &r.reason, &r.templateCT, &r.dekID); err != nil {
		t.Fatalf("read reference: %v", err)
	}
	r.state = State(state)
	return r
}

// open decrypts a reference's template the way Phase 1B holder matching will.
func (f *fixture) open(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var (
		ct      []byte
		wrapped keyprovider.WrappedDEK
		purpose string
	)
	if err := f.pool.QueryRow(ctx, `
		SELECT h.template_ct, w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM holder_biometric_references h JOIN wrapped_deks w ON w.dek_id = h.template_dek_id
		 WHERE h.reference_id = $1`, id).Scan(&ct, &wrapped.DEKID, &wrapped.OwnerInstitutionID, &purpose,
		&wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey); err != nil {
		return nil, err
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)
	dek, err := f.keys.UnwrapDEK(ctx, wrapped, keyprovider.DecryptAuthorization{
		TenantID: f.tenantID.String(), Principal: "svc_transfer", PrincipalKind: keyprovider.KindService,
		InstitutionID: f.instID.String(), PurposeOfUse: keyprovider.UseHolderMatch,
		ObjectType: objectType, ObjectID: id.String(), BasisRef: "test",
	})
	if err != nil {
		return nil, err
	}
	sealed, err := envelope.Decode(ct)
	if err != nil {
		return nil, err
	}
	return envelope.Open(dek, templateAAD(f.tenantID, f.instID, id, wrapped.DEKID), sealed)
}

func TestEnrollmentNeedsConsentAndALiveMatchedCapture(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 2*maxAge)

	refused := []struct {
		name   string
		mutate func(*EnrollRequest)
		reason string
	}{
		{"a document image", func(r *EnrollRequest) { r.Source = "AADHAAR_IMAGE" }, ReasonNotLiveCapture},
		{"a template below the quality minimum", func(r *EnrollRequest) { r.QualityPPM = 599_999 }, ReasonQualityBelowMinimum},
		{"another capture's evidence", func(r *EnrollRequest) { r.CaptureID = uuid.Must(uuid.NewV7()) }, ReasonCaptureNotVerified},
		{"match evidence in the liveness slot", func(r *EnrollRequest) { r.LivenessEvidenceID = r.MatchEvidenceID }, ReasonCaptureNotVerified},
		{"a failed liveness", func(r *EnrollRequest) {
			failed := f.onboardingWith(t, 2*maxAge, "FAIL")
			*r = f.enrollRequest(failed)
		}, ReasonCaptureNotVerified},
		{"a consent of another type", func(r *EnrollRequest) {
			id, err := f.consents.Grant(context.Background(), consent.GrantRequest{TenantID: f.tenantID, InstitutionID: f.instID,
				SessionID: o.session, Type: consent.TypeBiometricAuth, TextVersion: "v1", Principal: "prin_channel",
				ValidUntil: time.Now().Add(time.Hour), CommandID: uuid.NewString()})
			if err != nil {
				t.Fatalf("Grant: %v", err)
			}
			r.ConsentID = id
		}, ReasonNoEnrollmentConsent},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			req := f.enrollRequest(o)
			tc.mutate(&req)
			if _, err := f.references.Enroll(context.Background(), req); !fsm.IsCode(err, fsm.CodePreconditionFailed) ||
				!strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want PRECONDITION_FAILED(%s)", err, tc.reason)
			}
		})
	}

	req := f.enrollRequest(o)
	buffer := req.Template
	id, err := f.references.Enroll(context.Background(), req)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !bytes.Equal(buffer, make([]byte, len(buffer))) {
		t.Fatal("the caller's template buffer still holds the template")
	}
	r := f.row(t, id)
	if r.state != StateEnrolled || bytes.Contains(r.templateCT, template()) {
		t.Fatalf("enrolled reference %s, template stored in the clear: %v", r.state, bytes.Contains(r.templateCT, template()))
	}
	var purpose string
	if err := f.pool.QueryRow(context.Background(), `SELECT purpose FROM wrapped_deks WHERE dek_id = $1`, r.dekID).Scan(&purpose); err != nil || purpose != "biometric" {
		t.Fatalf("template key purpose %q (%v), want biometric", purpose, err)
	}
	plain, err := f.open(context.Background(), id)
	if err != nil || !bytes.Equal(plain, template()) {
		t.Fatalf("the sealed template does not open to the original: %v", err)
	}

	if again, err := f.references.Enroll(context.Background(), f.enrollRequest(o)); err != nil || again != id {
		t.Fatalf("a second enrollment for the session: %s %v", again, err)
	}

	// A refresh session enrolls nothing.
	refresh := uuid.Must(uuid.NewV7())
	f.exec(t, `INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
		check_plan_version, created_by, expires_at, block_id)
		VALUES ($1,$2,$3,'ONBOARDING_FULL','CDD_REFRESH','IDENTITY_PENDING','plan-v1','prin_1', now() + interval '1 day',$4)`,
		refresh, f.tenantID, f.instID, o.block)
	cdd := f.enrollRequest(o)
	cdd.SessionID = refresh
	if _, err := f.references.Enroll(context.Background(), cdd); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("enrollment in a CDD refresh: %v", err)
	}
}

func TestTheDatabaseRefusesInadmissibleEnrollment(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 2*maxAge)
	good := f.enroll(t, o)
	other := f.onboarding(t, 2*maxAge)

	dek := "dek_" + uuid.NewString()
	f.exec(t, `INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
		VALUES ($1,$2,'biometric','kek',1,'\x00','\x00')`, dek, f.instID)
	insert := func(session, consentID, capture, liveness, match uuid.UUID, source string) string {
		return `INSERT INTO holder_biometric_references (reference_id, tenant_id, institution_id, block_id, session_id,
			consent_id, capture_id, liveness_evidence_id, match_evidence_id, source, template_ct, template_dek_id,
			template_format, template_quality_ppm, extractor_model_id, extractor_model_version, provider_class, state)
			SELECT '` + uuid.NewString() + `', s.tenant_id, s.institution_id, s.block_id, '` + session.String() + `',
			       '` + consentID.String() + `', '` + capture.String() + `', '` + liveness.String() + `', '` + match.String() + `',
			       '` + source + `', '\x01', '` + dek + `', 'f', 900000, 'm', '1', 'STAND_IN', 'ENROLLED'
			  FROM verification_sessions s JOIN identity_blocks b ON b.block_id = s.block_id
			 WHERE s.session_id = '` + session.String() + `'`
	}
	if err := f.consents.Revoke(context.Background(), consent.RevokeRequest{TenantID: f.tenantID, ConsentID: other.consent,
		Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_channel"}, Reason: consent.ReasonHolderRevoked, CommandID: uuid.NewString()}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	third := f.onboarding(t, 2*maxAge)

	cases := []struct{ name, sql, code, constraint string }{
		{"with a revoked consent", insert(other.session, other.consent, other.capture, other.liveness, other.match, SourceLiveCapture),
			"23514", "holder_biometric_references_consented"},
		{"from another capture", insert(third.session, third.consent, uuid.Must(uuid.NewV7()), third.liveness, third.match, SourceLiveCapture),
			"23514", "holder_biometric_references_live_and_matched"},
		{"from an Aadhaar image", insert(third.session, third.consent, third.capture, third.liveness, third.match, "AADHAAR_IMAGE"),
			"23514", "holder_biometric_references_source_check"},
		{"a replaced template", `UPDATE holder_biometric_references SET template_ct = '\x02' WHERE reference_id = '` + good.String() + `'`, "42501", ""},
		{"a template erased without destruction", `UPDATE holder_biometric_references SET template_ct = '' WHERE reference_id = '` + good.String() + `'`, "42501", ""},
		{"a changed capture", `UPDATE holder_biometric_references SET capture_id = gen_random_uuid() WHERE reference_id = '` + good.String() + `'`, "42501", ""},
		{"a deleted reference", `DELETE FROM holder_biometric_references WHERE reference_id = '` + good.String() + `'`, "42501", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.pool.Exec(context.Background(), tc.sql)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) {
				t.Fatalf("the database allowed it (%v)", err)
			}
			if pgErr.Code != tc.code || (tc.constraint != "" && pgErr.ConstraintName != tc.constraint) {
				t.Fatalf("refused with %s %q (%s), want %s %q", pgErr.Code, pgErr.ConstraintName, pgErr.Message, tc.code, tc.constraint)
			}
		})
	}
}

func TestAReferenceFollowsItsBlock(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 2*maxAge)
	id := f.enroll(t, o)
	f.activateBlock(t, o)

	r := f.row(t, id)
	if r.state != StateActive || r.expiresAt == nil {
		t.Fatalf("after block activation: %+v", r)
	}
	if d := time.Until(*r.expiresAt); d < maxAge-time.Hour || d > maxAge+time.Hour {
		t.Fatalf("expires in %s, want about %s", d, maxAge)
	}

	lifecycle := func(fn func(context.Context, identityblock.LifecycleRequest) error, reason string) {
		t.Helper()
		if err := fn(context.Background(), identityblock.LifecycleRequest{TenantID: f.tenantID, InstitutionID: f.instID,
			BlockID: o.block, Principal: "prin_compliance", ReasonCode: reason, CommandID: uuid.NewString()}); err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
	}

	lifecycle(f.blocks.Suspend, "FRAUD_INVESTIGATION")
	block, _ := identityblock.Load(context.Background(), f.pool, f.tenantID, o.block)
	if r := f.row(t, id); r.state != StateSuspended || r.suspensionID == nil || *r.suspensionID != *block.SuspensionID {
		t.Fatalf("after block suspension: %+v", r)
	}
	lifecycle(f.blocks.Reinstate, "CLEARED")
	if r := f.row(t, id); r.state != StateActive || r.suspensionID != nil {
		t.Fatalf("after reinstatement: %+v", r)
	}

	// A reference suspended by anything but this suspension stays suspended.
	lifecycle(f.blocks.Suspend, "FRAUD_INVESTIGATION")
	f.exec(t, `UPDATE holder_biometric_references SET suspension_id = gen_random_uuid() WHERE reference_id = $1`, id)
	lifecycle(f.blocks.Reinstate, "CLEARED")
	if r := f.row(t, id); r.state != StateSuspended {
		t.Fatalf("a reinstatement restored a reference it had not suspended: %s", r.state)
	}
	f.exec(t, `UPDATE holder_biometric_references SET suspension_id = (SELECT gen_random_uuid()) WHERE reference_id = $1`, id)

	lifecycle(f.blocks.Revoke, "IDENTITY_FRAUD")
	r = f.row(t, id)
	if r.state != StateRevoked || r.reason == nil || *r.reason != ReasonBlockRevoked || r.suspensionID != nil {
		t.Fatalf("after block revocation: %+v", r)
	}

	if err := f.references.Destroy(context.Background(), f.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	f.assertDestroyed(t, id)
	if err := audittest.VerifyTenant(t, f.pool, f.tenantID); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func (f *fixture) assertDestroyed(t *testing.T, id uuid.UUID) {
	t.Helper()
	r := f.row(t, id)
	if r.state != StateDestroyed || len(r.templateCT) != 0 {
		t.Fatalf("destroyed reference %s keeps %d template bytes", r.state, len(r.templateCT))
	}
	var destroyed bool
	if err := f.pool.QueryRow(context.Background(), `SELECT destroyed_at IS NOT NULL AND length(wrapped_key) = 0 FROM wrapped_deks WHERE dek_id = $1`, r.dekID).Scan(&destroyed); err != nil || !destroyed {
		t.Fatalf("the template key survives (%v)", err)
	}
	if _, err := f.open(context.Background(), id); err == nil {
		t.Fatal("a destroyed template could still be opened")
	}
}

// §30.10: the reference never outlives the consent, and a reinstatement past
// expiry expires it rather than restoring it.
func TestExpiryIsBoundedByConsentAndHonouredOnReinstatement(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 2*time.Hour)
	id := f.enroll(t, o)
	f.activateBlock(t, o)
	r := f.row(t, id)
	if d := time.Until(*r.expiresAt); d > 2*time.Hour || d < time.Hour {
		t.Fatalf("expires in %s; a two-hour consent must bound it", d)
	}
	if err := f.references.Expire(context.Background(), f.tenantID, id, uuid.NewString()); !fsm.IsCode(err, fsm.CodePreconditionFailed) {
		t.Fatalf("expiring a current reference: %v", err)
	}

	req := func(reason string) identityblock.LifecycleRequest {
		return identityblock.LifecycleRequest{TenantID: f.tenantID, InstitutionID: f.instID, BlockID: o.block,
			Principal: "prin_compliance", ReasonCode: reason, CommandID: uuid.NewString()}
	}
	if err := f.blocks.Suspend(context.Background(), req("FRAUD_INVESTIGATION")); err != nil {
		t.Fatalf("Suspend: %v", err)
	}
	f.exec(t, `UPDATE holder_biometric_references SET expires_at = now() - interval '1 second' WHERE reference_id = $1`, id)
	if err := f.blocks.Reinstate(context.Background(), req("CLEARED")); err != nil {
		t.Fatalf("Reinstate: %v", err)
	}
	if r := f.row(t, id); r.state != StateExpired {
		t.Fatalf("a reference past its expiry was reinstated as %s", r.state)
	}
	if err := f.references.Destroy(context.Background(), f.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	f.assertDestroyed(t, id)
}

// Backlog P1.5/S4: withdrawing consent destroys the reference.
func TestRevokingEnrollmentConsentEndsTheReference(t *testing.T) {
	f := newFixture(t)
	revoke := func(consentID uuid.UUID) {
		t.Helper()
		if err := f.consents.Revoke(context.Background(), consent.RevokeRequest{TenantID: f.tenantID, ConsentID: consentID,
			Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: "prin_channel"}, Reason: consent.ReasonHolderRevoked,
			CommandID: uuid.NewString()}); err != nil {
			t.Fatalf("Revoke consent: %v", err)
		}
	}

	// Before the session verifies: nothing to keep, destroyed at once.
	pending := f.onboarding(t, 2*maxAge)
	early := f.enroll(t, pending)
	revoke(pending.consent)
	f.assertDestroyed(t, early)

	// After: revoked with the consent, then shredded.
	o := f.onboarding(t, 2*maxAge)
	id := f.enroll(t, o)
	f.activateBlock(t, o)
	revoke(o.consent)
	if r := f.row(t, id); r.state != StateRevoked || *r.reason != ReasonConsentRevoked {
		t.Fatalf("after consent revocation: %+v", r)
	}
	if err := f.references.Destroy(context.Background(), f.tenantID, id, uuid.NewString()); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	f.assertDestroyed(t, id)
}

func TestADiscardedBlockTakesItsEnrolledReference(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 2*maxAge)
	id := f.enroll(t, o)
	if err := f.blocks.Discard(context.Background(), f.tenantID, o.block, uuid.NewString()); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	f.assertDestroyed(t, id)
}

func TestActivationAfterTheConsentLapsedLeavesNoReference(t *testing.T) {
	f := newFixture(t)
	o := f.onboarding(t, 1100*time.Millisecond)
	id := f.enroll(t, o)
	time.Sleep(1200 * time.Millisecond)
	f.activateBlock(t, o)
	f.assertDestroyed(t, id)
	block, _ := identityblock.Load(context.Background(), f.pool, f.tenantID, o.block)
	if block.State != identityblock.StateActive {
		t.Fatalf("the block did not activate without its reference: %s", block.State)
	}
}
