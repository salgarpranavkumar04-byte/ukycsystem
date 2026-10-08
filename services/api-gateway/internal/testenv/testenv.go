// Package testenv builds the whole Phase 1A stack against the development
// database, with scripted providers in place of real ones, for tests that
// exercise the system from its edges: the HTTP API and the BOLA suite.
//
// Test support only. The gateway binary must never depend on it; a lintcheck
// test asserts that.
package testenv

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/institutionclient"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/blob"
	"ukyc/services/api-gateway/internal/config"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/db"
	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/holderdevice"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/reuse"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/idempotency"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/kernel/outbox"
	"ukyc/services/api-gateway/internal/ratelimit"
	"ukyc/services/api-gateway/internal/server"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/webhook"
)

// Stack is the assembled system.
type Stack struct {
	Pool         *pgxpool.Pool
	App          *applier.Applier
	Keys         *keyprovider.LocalKeyringProvider
	Digests      *digest.Keyring
	Records      *ovd.Records
	Materials    *ovd.Materials
	Checks       *verification.Checks
	Blocks       *identityblock.Blocks
	Consents     *consent.Consents
	References   *biometricref.References
	Decisions    *policy.Decisions
	Policies     *onboarding.PolicySet
	Orchestrator *onboarding.Orchestrator
	Checkpoints  *checkpoint.Issuer
	Signer       *signing.LocalSigner
	Worker       *verification.CheckWorker
	Script       *Script
	Source       *Source

	// The trust registry (Phase 1B): its own registry id, bootstrapped with a
	// root certification of Signer by Root, which the stack pins.
	Root     *signing.LocalSigner
	Roots    []trust.Root
	Registry *trust.Log
	// PresentationBinding signs presentation receipts.
	PresentationBinding *signing.LocalSigner
	Governance          *trust.Governance
	Platform            uuid.UUID

	// Credentials (Phase 1B): Statuses always; Issuer and Publisher once
	// Issuing has wired them.
	Statuses  *credential.Statuses
	Issuer    *credential.Issuer
	Publisher *credential.Publisher

	// The credential transfer (Sprint 1.6): the service, the validator that
	// checks a selected credential, and an in-process limiter for the holder
	// channel's code redemptions.
	Transfers *transfer.Service
	Validator *transfer.Validator
	// Deliveries hands a relier what it was authorized to receive.
	Deliveries *transfer.Deliveries
	// Links and Reuse are the reliance graph and what writes to it: a verified
	// reuse session's effects. Router turns an issuer's events into the
	// reliers' notices, and Notices is what a relier reads.
	Links   *reliance.Links
	Reuse   *reuse.Onboarding
	Router  *reliance.Router
	Notices *reliance.Notices
	// ReviewTasks are what a withdrawn finding asks an institution (R-24).
	ReviewTasks *reliance.ReviewTasks
	// Changes is an institution's own KYC changes, and Propagations the
	// platform's half: what the institutions that relied on them are told.
	Changes      *kycchange.Changes
	Propagations *kycchange.Propagations
	// Webhooks is an institution's own endpoints (P2.3). Devices is the
	// holders' own device keys (P2.4); nil unless a test builds one, because
	// WebAuthn needs an origin and a test that does not use it should not
	// have to name one.
	Webhooks *webhook.Endpoints
	Devices  *holderdevice.Keys

	agents *Agents
	// standingConsent makes holders grant the standing update permission too.
	standingConsent bool
	Limiter         *ratelimit.Memory
	// startedAt is when this stack was built: what the database held before it
	// belongs to another test.
	startedAt time.Time
	// Institutions holds new documents, claims and credentials when the stack
	// was built WithInstitutionCustody or WithInstitutionNodes (Phase 2B); nil
	// means platform custody.
	Institutions institution.Store
	// InstitutionMock is Institutions when it is the in-process mock.
	InstitutionMock *institution.Mock
}

// Option configures a stack.
type Option func(*Stack)

// WithInstitutionCustody builds a stack whose institutions hold their own
// documents, claims and credentials (ADR-028).
func WithInstitutionCustody() Option {
	return func(s *Stack) {
		s.InstitutionMock = institution.NewMock(institution.AuthorizationKey{})
		s.Institutions = s.InstitutionMock
	}
}

// WithInstitutionNodes builds a stack whose institutions hold their data in
// their own nodes, reached over mTLS with the core certificate in pkiDir.
func WithInstitutionNodes(t testing.TB, pkiDir string) Option {
	return func(s *Stack) {
		store, err := institutionclient.New(s.Pool, pkiDir)
		must(t, err)
		s.Institutions = store
	}
}

// New builds a stack, or skips the test when no database is configured.
func New(t testing.TB, opts ...Option) *Stack {
	t.Helper()
	dsn := os.Getenv("APP_DSN")
	if dsn == "" {
		t.Skip("Skipping: set APP_DSN")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	must(t, err)
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Skipf("Skipping: %v", err)
	}

	s := &Stack{Pool: pool, Script: &Script{answers: map[string]Answer{}}}
	for _, o := range opts {
		o(s)
	}
	must(t, pool.QueryRow(context.Background(), `SELECT now()`).Scan(&s.startedAt))
	k := func(p string) []byte { return []byte("testenv-" + p + "-key-0123456789abcdefghijklmnopqr") }
	s.Digests, err = digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: k("event"), digest.PurposeAudit: k("audit"), digest.PurposeIndex: k("index"), digest.PurposeScoring: k("scoring"),
	})
	must(t, err)
	s.App, err = applier.New(pool, s.Digests, applier.WithOutbox(outbox.Enqueuer{}))
	must(t, err)
	sink, err := custody.NewUnwrapAudit(s.App)
	must(t, err)
	s.Keys, err = keyprovider.NewLocalKeyring(t.TempDir(), "dev", sink)
	must(t, err)
	blobs, err := blob.NewFS(t.TempDir())
	must(t, err)
	s.Materials, err = ovd.NewMaterials(s.App, pool, s.Keys, s.Digests, blobs, "svc_ovd")
	must(t, err)
	s.Records, err = ovd.NewRecords(s.App, pool, s.Keys, s.Digests, s.Materials, "svc_ovd")
	must(t, err)
	if s.Institutions != nil {
		s.Records = s.Records.WithCustody(s.Institutions)
	}
	s.Checks, err = verification.NewChecks(s.App, pool, s.Digests, "svc_orchestrator")
	must(t, err)
	hour := time.Hour
	// Wired as the gateway wires them: a block's and a consent's changes reach
	// its holder references and its credentials in the same unit.
	s.References, err = biometricref.NewReferences(s.App, pool, s.Keys, "svc_orchestrator", biometricref.Options{
		MaxAge: 365 * 24 * hour, MinQualityPPM: 600_000,
	})
	must(t, err)
	s.Platform, err = trust.PlatformTenant(context.Background(), pool)
	must(t, err)

	// An institution's own webhook endpoints (P2.3). The *sending* side is not
	// built here: a test that wants to watch what was sent supplies its own
	// receiver, and one that does not should not have a worker posting to the
	// internet behind its back.
	webhookStore, err := webhook.NewEndpoints(pool)
	must(t, err)
	s.Webhooks = webhookStore.WithApplier(s.App)
	s.Links, err = reliance.NewLinks(pool, s.Digests, s.Platform, "svc_reuse")
	must(t, err)
	s.Blocks, err = identityblock.NewBlocks(s.App, pool, s.Keys, s.Digests, "svc_orchestrator", identityblock.Options{
		CDDInterval: map[identityblock.RiskCategory]time.Duration{identityblock.RiskLow: hour, identityblock.RiskMedium: hour, identityblock.RiskHigh: hour},
	}, s.References.BlockDependent(), credential.BlockDependent("svc_issuance"), s.Links.BlockDependent())
	must(t, err)
	if s.Institutions != nil {
		s.Blocks = s.Blocks.WithCustody(s.Institutions)
	}
	s.Consents, err = consent.NewConsents(s.App, pool, "svc_orchestrator", s.References.ConsentDependent(),
		credential.ConsentDependent("svc_issuance"))
	must(t, err)
	s.Decisions, err = policy.NewDecisions(s.App)
	must(t, err)
	registry, err := scoring.NewRegistry(scoring.StubV0{})
	must(t, err)
	scorer, err := scoring.NewScorer(s.App, registry, s.Digests, "svc_orchestrator", time.Second)
	must(t, err)
	s.Policies, err = onboarding.NewPolicySet()
	must(t, err)

	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	s.Signer, err = signing.NewLocalSigner("platform/registry_ops/v1", signing.PurposeRegistryOps, private)
	must(t, err)
	s.Checkpoints, err = checkpoint.NewIssuer(s.App, pool, s.Signer, "svc_audit", checkpoint.DefaultPolicy)
	must(t, err)

	_, rootKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	s.Root, err = signing.NewLocalSigner("platform/trust_root/v1", signing.PurposeTrustRoot, rootKey)
	must(t, err)
	s.Roots = []trust.Root{{KeyID: s.Root.KeyID(), Public: s.Root.PublicKey()}}
	registryID := "testenv-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	s.Registry, err = trust.NewLog(s.App, pool, s.Signer, s.Roots, registryID, s.Platform, "svc_trust")
	must(t, err)
	s.Transfers, err = transfer.NewService(s.App, pool, s.Digests, s.Platform, "svc_transfer", transfer.Options{
		Env: "dev", Presence: Presence{}, References: s.References, Evidence: s.Checks})
	must(t, err)
	s.Limiter = ratelimit.NewMemory()
	// The verifier's own pool, as the gateway builds it: it may read the
	// registry and the published lists, and nothing of any institution's.
	verifierPool, err := db.VerifierPool(context.Background(), pool)
	must(t, err)
	t.Cleanup(verifierPool.Close)
	// The platform's presentation_binding key, root-certified like the trust
	// log's: what signs a presentation receipt, and nothing else.
	s.PresentationBinding = LocalKey(t, "platform/presentation_binding/v1", signing.PurposePresentationBinding)
	s.Validator, err = transfer.NewValidator(s.Transfers, verifierPool, registryID, s.Roots, s.Checks, s.Policies,
		transfer.ValidatorOptions{Env: "dev", Name: "testenv-transfer", RetryAfter: 10 * time.Millisecond,
			Receipts: s.PresentationBinding})
	must(t, err)
	s.Deliveries, err = transfer.NewDeliveries(s.Transfers, s.Keys, s.Validator)
	must(t, err)
	cert, err := trust.SignCertification(s.Root, trust.Certification{
		RegistryID: registryID, CertifiedKeyID: s.Signer.KeyID(), Purpose: string(signing.PurposeRegistryOps), Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(s.Signer.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	_, err = s.Registry.Append(context.Background(), trust.EntryRootCertification, cert)
	must(t, err)
	presentationCert, err := trust.SignCertification(s.Root, trust.Certification{
		RegistryID: registryID, CertifiedKeyID: s.PresentationBinding.KeyID(),
		Purpose: string(signing.PurposePresentationBinding), Alg: "Ed25519",
		PublicKey: base64.RawURLEncoding.EncodeToString(s.PresentationBinding.PublicKey()), NotBeforeSeq: 1,
		NotAfter: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
	})
	must(t, err)
	_, err = s.Registry.Append(context.Background(), trust.EntryRootCertification, presentationCert)
	must(t, err)
	s.Governance, err = trust.NewGovernance(s.Registry)
	must(t, err)
	s.Statuses, err = credential.NewStatuses(s.App, pool, "svc_issuance")
	must(t, err)

	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	issuerSigner, err := signing.NewLocalSigner("testenv-document-issuer-"+uuid.NewString()[:8], signing.PurposeDocumentIssuer, issuer)
	must(t, err)
	s.Source = &Source{signer: issuerSigner}

	duplicate, err := onboarding.NewDuplicateProvider(pool, s.Records, s.Blocks, "svc_checks")
	must(t, err)
	// Reuse onboarding's intake: the relier's own check over a delivery,
	// against the same registry snapshot a relier outside would read.
	snapshots, err := trust.NewSnapshotProvider(verifierPool, registryID, s.Roots)
	must(t, err)
	intake, err := reuse.NewIntake(pool, s.Deliveries, snapshots, s.Policies, "dev", "svc_checks")
	must(t, err)
	s.Reuse, err = reuse.NewOnboarding(pool, s.Deliveries, s.Blocks, s.Links)
	must(t, err)
	s.Router, err = reliance.NewRouter(s.App, pool, s.Links, "svc_router")
	must(t, err)
	s.Notices, err = reliance.NewNotices(s.App, pool)
	must(t, err)
	s.ReviewTasks, err = reliance.NewReviewTasks(s.App, pool)
	must(t, err)
	routes := map[verification.EvidenceType]string{
		verification.EvidenceDuplicateCheck:  onboarding.DuplicateProviderID,
		verification.EvidenceCredentialReuse: reuse.IntakeProviderID,
	}
	providers := []verification.Provider{duplicate, intake}
	for _, typ := range []verification.EvidenceType{
		verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity, verification.EvidenceDocumentExpiry,
		verification.EvidenceLiveness, verification.EvidenceIdentityMatch, verification.EvidenceSanctionsScreening,
	} {
		f := &provider{id: "testenv-" + strings.ToLower(string(typ)), typ: typ, script: s.Script}
		providers = append(providers, f)
		routes[typ] = f.id
	}
	set, err := verification.NewProviderSet(providers...)
	must(t, err)
	s.Worker, err = verification.NewCheckWorker(s.Checks, set, s.App, pool, verification.WorkerConfig{
		Name: "testenv-" + uuid.NewString()[:8], Timeout: 10 * time.Second, Lease: time.Minute,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	must(t, err)
	s.Orchestrator, err = onboarding.New(onboarding.Deps{
		App: s.App, DB: pool, Checks: s.Checks, Records: s.Records, Materials: s.Materials,
		Scorer: scorer, Decisions: s.Decisions, Blocks: s.Blocks, Policies: s.Policies,
		References: s.References, Templates: Templates{}, Reuse: s.Reuse,
	}, onboarding.Config{Env: "dev", ActorID: "svc_orchestrator", Routes: routes})
	must(t, err)
	s.Changes, err = kycchange.NewChanges(s.App, pool, s.Policies, s.Orchestrator, "svc_change")
	must(t, err)
	s.Propagations, err = kycchange.NewPropagations(s.App, pool, s.Links, s.Policies, s.Platform, "svc_router")
	must(t, err)
	s.Propagations = s.Propagations.WithUpdater(s.Deliveries)
	return s
}

// Tenant is an institution tenant with its keys and policy loaded.
type Tenant struct {
	ID            uuid.UUID
	InstitutionID uuid.UUID
}

const policyTemplate = `policy_version: policy-v1.0.0
institution_id: %s
environment: dev
onboarding:
  initial: &context
    gates: [HG-DOC-SIG, HG-DOC-INT, HG-DOC-EXP, HG-LIVE-INIT, HG-IDMATCH, HG-CAPTURE, HG-PROV, HG-FRESH]
    required_checks: [DOCUMENT_SOURCE_SIGNATURE, DOCUMENT_INTEGRITY, DOCUMENT_EXPIRY, LIVENESS, IDENTITY_MATCH]
    optional_checks: [DUPLICATE_CHECK, SANCTIONS_SCREENING]
    attempt_caps: { default: 3 }
    insufficient_evidence: { default: MANUAL_REVIEW, LOW_QUALITY: REJECTED }
    rules: { duplicate_block_found: MANUAL_REVIEW, sanctions_hit: MANUAL_REVIEW }
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
  cdd_refresh: *context
reuse_onboarding:
  purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION, INSURANCE_ONBOARDING, LINK_EXISTING_RELATIONSHIP]
  claims:
    gates: [HG-REUSE-INTAKE, HG-PROV, HG-FRESH]
    required_checks: [CREDENTIAL_REUSE]
    optional_checks: [SANCTIONS_SCREENING]
    attempt_caps: { default: 3 }
    insufficient_evidence: { default: MANUAL_REVIEW, TRUST_DATA_STALE: MANUAL_REVIEW }
    rules: { sanctions_hit: MANUAL_REVIEW }
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
  link_only:
    gates: [HG-REUSE-INTAKE, HG-PROV, HG-FRESH]
    required_checks: [CREDENTIAL_REUSE]
    attempt_caps: { default: 3 }
    insufficient_evidence: { default: MANUAL_REVIEW }
    scoring: { model_version: score-stub-v0, use_score: false }
    manual_review: { sla_hours: 72, four_eyes: true }
kyc_change:
  types:
    - { type: ADDRESS_CHANGE, claims: [address] }
    - { type: NAME_CHANGE, claims: [legal_name] }
    - { type: DOCUMENT_CHANGE, claims: [primary_ovd, ovd_references] }
    - { type: CONTACT_CHANGE, claims: [address, subject_token] }
  rate_limit: { changes: 5, days: 30 }
%s`

// relyingDefault is what a test relier accepts: any registered issuer, for any
// catalogued purpose, on evidence a stand-in produced — which is what a
// development deployment has.
const relyingDefault = `relying:
  accepted_issuers:
    ACCOUNT_OPENING: ["*"]
    LOAN_ORIGINATION: ["*"]
    INSURANCE_ONBOARDING: ["*"]
    LINK_EXISTING_RELATIONSHIP: ["*"]
  allowed_provider_classes: [STAND_IN, UNVALIDATED_MODEL, VALIDATED]
  accept_reliance_basis: false
  max_status_age_minutes: 15
`

// StartedAt is when this stack was built, which is what tells its own rows
// from those of other tests in a shared database.
func (s *Stack) StartedAt() time.Time { return s.startedAt }

// Tenant creates an institution tenant: rows, key-encryption keys and policy.
func (s *Stack) Tenant(t testing.TB) Tenant {
	t.Helper()
	ctx := context.Background()
	tn := Tenant{ID: uuid.Must(uuid.NewV7()), InstitutionID: uuid.Must(uuid.NewV7())}
	_, err := s.Pool.Exec(ctx, `INSERT INTO tenants (tenant_id, kind, status, display_name) VALUES ($1,'INSTITUTION','ACTIVE','testenv bank')`, tn.ID)
	must(t, err)
	_, err = s.Pool.Exec(ctx, `INSERT INTO institutions (institution_id, tenant_id, legal_entity_ref, display_name, state, environment)
		VALUES ($1,$2,$3,'Testenv Bank','ACTIVE','dev')`, tn.InstitutionID, tn.ID, "LEI-"+tn.InstitutionID.String())
	must(t, err)
	for _, p := range keyprovider.KEKPurposes() {
		_, err := s.Keys.GenerateKEK(tn.InstitutionID.String(), p)
		must(t, err)
	}
	pol, err := policy.Parse([]byte(fmt.Sprintf(policyTemplate, tn.InstitutionID, relyingDefault)), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
	return tn
}

// Relying replaces a tenant's policy with one whose relying section is the
// YAML given, so a test can say what its relier accepts. The version moves
// with it: a policy file's version names its rules.
func (s *Stack) Relying(t testing.TB, tn Tenant, version, relying string) {
	t.Helper()
	raw := fmt.Sprintf(policyTemplate, tn.InstitutionID, relying)
	raw = strings.Replace(raw, "policy_version: policy-v1.0.0", "policy_version: "+version, 1)
	pol, err := policy.Parse([]byte(raw), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
}

// Route runs the platform's notice router over the outbox, as the service's own
// worker does: an issuer's events become the reliers' notices. The tenants are
// whose events to route — the issuer's, and the platform's for the registry's
// own — which keeps a test to its own rows in a shared database.
func (s *Stack) Route(t testing.TB, tenants ...uuid.UUID) int {
	t.Helper()
	// The platform's tenant is shared by every test in the database, and other
	// tests leave their own unrouted messages in it. Anything queued before this
	// stack existed belongs to a test that has finished, and this worker would
	// otherwise spend its batches on it.
	_, err := s.Pool.Exec(context.Background(), `
		UPDATE outbox SET published_at = now()
		 WHERE published_at IS NULL AND tenant_id = ANY($1) AND created_at < $2`, tenants, s.startedAt)
	must(t, err)
	// Other tests are writing to that shared tenant while this one runs, so the
	// work to do is what was queued by now; a message this worker's own handlers
	// go on to write is not an event of the issuer's to route.
	boundary := time.Now()
	return s.drain(t, "router", s.consumers(), tenants, boundary)
}

// consumers is every handler the service's own worker runs, chained per topic
// exactly as the service chains them. More than one consumer reads an issuer's
// credential events — the notice router, the change and the propagation — and
// a test where one worker stole another's messages would prove nothing about
// the deployment, where they all run in one.
func (s *Stack) consumers() map[string]outbox.Handler {
	all := map[string]outbox.Handler{}
	for _, set := range []map[string]outbox.Handler{
		s.Router.Handlers(), s.Changes.Handlers(), s.Propagations.Handlers(),
	} {
		for topic, h := range set {
			if existing, ok := all[topic]; ok {
				first, second := existing, h
				all[topic] = func(ctx context.Context, m outbox.Message) error {
					if err := first(ctx, m); err != nil {
						return err
					}
					return second(ctx, m)
				}
				continue
			}
			all[topic] = h
		}
	}
	return all
}

// Follow runs the change consumer over the institution's own outbox, as the
// service's worker does: a change waits for its re-verification and for the
// block version it produced, and both arrive as events.
func (s *Stack) Follow(t testing.TB, tenants ...uuid.UUID) int {
	t.Helper()
	return s.drain(t, "changes", s.consumers(), tenants, time.Now())
}

// FollowOnly runs the change consumer and nothing else, leaving the hand-off
// for a caller that wants to propagate it itself. It is deliberately narrower
// than a deployment, where one worker runs every consumer; a test that needs
// the ordinary behaviour uses Follow.
func (s *Stack) FollowOnly(t testing.TB, tenants ...uuid.UUID) int {
	t.Helper()
	return s.drain(t, "changes-only", s.Changes.Handlers(), tenants, time.Now())
}

// Propagate runs the platform's propagation over the issuer's outbox, as the
// service's worker does: the issuer's hand-off and its credentials' status
// events become the dependents' notifications. The tenants are whose events to
// read, which keeps a test to its own rows in a shared database.
func (s *Stack) Propagate(t testing.TB, tenants ...uuid.UUID) int {
	t.Helper()
	// Anything queued before this stack existed belongs to a test that has
	// finished, as in Route.
	_, err := s.Pool.Exec(context.Background(), `
		UPDATE outbox SET published_at = now()
		 WHERE published_at IS NULL AND tenant_id = ANY($1) AND created_at < $2`, tenants, s.startedAt)
	must(t, err)
	return s.drain(t, "propagation", s.consumers(), tenants, time.Now())
}

// drain runs one set of handlers over these tenants' outbox until the work that
// was queued by the boundary is done.
func (s *Stack) drain(t testing.TB, name string, handlers map[string]outbox.Handler, tenants []uuid.UUID,
	boundary time.Time) int {
	t.Helper()
	// A worker logs a handler's failure and carries on, which is right in a
	// deployment and invisible in a test: the log goes to the test, so what
	// failed is in the output next to the assertion that failed because of it.
	worker, err := outbox.NewWorker(s.Pool, outbox.Config{Name: "testenv-" + name + "-" + uuid.NewString()[:8],
		Tenants: tenants, Logger: slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{
			Level: slog.LevelWarn}))}, handlers)
	must(t, err)
	handled := 0
	// Every round here handles at least one message, or the loop returns, so
	// the cap bounds the *volume* of queued work rather than the time taken.
	// It is generous for the same reason DriveErr's is: a batch that is slow
	// is not a batch that is stuck, and the failure says which it was.
	for range maxAttempts {
		n, err := worker.RunOnce(context.Background())
		must(t, err)
		handled += n
		if n == 0 || !s.queued(t, tenants, boundary) {
			s.noHandlerFailed(t, name, handlers, tenants, boundary)
			return handled
		}
	}
	t.Fatalf("testenv: the %s outbox still had work after %d rounds (%d messages handled)",
		name, maxAttempts, handled)
	return handled
}

// noHandlerFailed fails the test when a handler errored. A worker records the
// failure, backs off and carries on — which is right in a deployment and wrong
// in a test, where it looks exactly like work that was never queued.
func (s *Stack) noHandlerFailed(t testing.TB, name string, handlers map[string]outbox.Handler,
	tenants []uuid.UUID, boundary time.Time) {
	t.Helper()
	topics := make([]string, 0, len(handlers))
	for topic := range handlers {
		topics = append(topics, topic)
	}
	// attempts counts claims, not failures: a message is claimed once and
	// attempted once. What says a handler failed is the error it recorded.
	rows, err := s.Pool.Query(context.Background(), `
		SELECT topic, attempts, last_error FROM outbox
		 WHERE tenant_id = ANY($1) AND topic = ANY($2) AND created_at <= $3
		   AND last_error IS NOT NULL AND last_error <> ''
		 ORDER BY outbox_id`, tenants, topics, boundary)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var (
			topic, failure string
			attempts       int
		)
		must(t, rows.Scan(&topic, &attempts, &failure))
		t.Errorf("testenv: the %s consumer failed on a %s message after %d attempts: %s",
			name, topic, attempts, failure)
	}
	must(t, rows.Err())
}

// testWriter sends a worker's log to the test's own output.
type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", p)
	return len(p), nil
}

// queued reports whether any message these tenants had queued by the boundary
// is still unpublished.
func (s *Stack) queued(t testing.TB, tenants []uuid.UUID, boundary time.Time) bool {
	t.Helper()
	var left int
	must(t, s.Pool.QueryRow(context.Background(), `
		SELECT count(*) FROM outbox
		 WHERE published_at IS NULL AND tenant_id = ANY($1) AND created_at <= $2`,
		tenants, boundary).Scan(&left))
	return left > 0
}

// ReusePurposes replaces a tenant's policy with one that onboards by reuse for
// exactly these purposes, so a test can say what its relier will rely for.
func (s *Stack) ReusePurposes(t testing.TB, tn Tenant, version string, purposes ...string) {
	t.Helper()
	raw := fmt.Sprintf(policyTemplate, tn.InstitutionID, relyingDefault)
	raw = strings.Replace(raw, "policy_version: policy-v1.0.0", "policy_version: "+version, 1)
	from := "  purposes: [ACCOUNT_OPENING, LOAN_ORIGINATION, INSURANCE_ONBOARDING, LINK_EXISTING_RELATIONSHIP]"
	if !strings.Contains(raw, from) {
		t.Fatal("testenv: the policy template no longer lists reuse purposes")
	}
	raw = strings.Replace(raw, from, "  purposes: ["+strings.Join(purposes, ", ")+"]", 1)
	pol, err := policy.Parse([]byte(raw), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
}

// NoRefresh replaces a tenant's policy with one that configures no CDD refresh,
// so nothing can re-verify a customer it has already onboarded.
func (s *Stack) NoRefresh(t testing.TB, tn Tenant, version string) {
	t.Helper()
	raw := fmt.Sprintf(policyTemplate, tn.InstitutionID, "")
	raw = strings.Replace(raw, "  cdd_refresh: *context\n", "", 1)
	raw = strings.Replace(raw, "policy_version: policy-v1.0.0", "policy_version: "+version, 1)
	pol, err := policy.Parse([]byte(raw), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
}

// NoReuse replaces a tenant's policy with one that has no reuse configuration
// at all: an institution that does not onboard by reuse.
func (s *Stack) NoReuse(t testing.TB, tn Tenant, version string) {
	t.Helper()
	raw := fmt.Sprintf(policyTemplate, tn.InstitutionID, relyingDefault)
	raw = strings.Replace(raw, "policy_version: policy-v1.0.0", "policy_version: "+version, 1)
	start := strings.Index(raw, "reuse_onboarding:")
	end := strings.Index(raw, "relying:")
	if start < 0 || end < start {
		t.Fatal("testenv: the policy template no longer has a reuse section")
	}
	pol, err := policy.Parse([]byte(raw[:start]+raw[end:]), "dev")
	must(t, err)
	must(t, s.Policies.Add(pol))
}

// Snapshot is the trust registry at its latest checkpoint, as a relier's
// verifier reads it.
func (s *Stack) Snapshot(t testing.TB) snapshot.Snapshot {
	t.Helper()
	provider, err := trust.NewSnapshotProvider(s.Pool, s.Registry.RegistryID(), s.Roots)
	must(t, err)
	snap, err := provider.Latest(context.Background(), snapshot.Checkpoint{})
	must(t, err)
	return snap
}

// Key creates an API principal for a tenant and returns its plaintext key.
func (s *Stack) Key(t testing.TB, tn Tenant, roles ...auth.Role) string {
	t.Helper()
	key, err := auth.GenerateKey("dev")
	must(t, err)
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = string(r)
	}
	_, err = s.Pool.Exec(context.Background(), `
		INSERT INTO api_principals (principal_id, tenant_id, label, key_prefix, key_hash, roles, status)
		VALUES ($1,$2,'testenv key',$3,$4,$5,'ACTIVE')`, uuid.Must(uuid.NewV7()), tn.ID, key.Prefix, key.Hash, names)
	must(t, err)
	return key.Plaintext
}

// PlatformKey creates an API principal in the platform tenant — governance,
// usually — and returns its plaintext key.
func (s *Stack) PlatformKey(t testing.TB, roles ...auth.Role) string {
	t.Helper()
	return s.Key(t, Tenant{ID: s.Platform}, roles...)
}

// Server serves the stack's API.
func (s *Stack) Server(t testing.TB) *httptest.Server {
	t.Helper()
	store, err := auth.NewStore(s.Pool)
	must(t, err)
	idem, err := idempotency.New(s.Pool, 24*time.Hour)
	must(t, err)
	handlers := api.New(api.Deps{
		DB: s.Pool, Orchestrator: s.Orchestrator, Consents: s.Consents, Records: s.Records,
		Blocks: s.Blocks, Checkpoints: s.Checkpoints, Source: s.Source,
		Governance: s.Governance, Registry: s.Registry, Issuer: s.Issuer, Statuses: s.Statuses, Transfers: s.Transfers,
		Deliveries: s.Deliveries, Notices: s.Notices, Links: s.Links, App: s.App, Changes: s.Changes,
		Propagations: s.Propagations, Devices: s.Devices, Webhooks: s.Webhooks,
		Evidence: s.Checks, ReviewTasks: s.ReviewTasks, Reuse: s.reuseService(t), HolderFrozen: s.Institutions != nil,
	})
	// Env "dev": the stack's server serves the development holder page, as a
	// developer's own does.
	srv := server.NewServer(&config.Config{Port: "0", Env: "dev"}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil,
		server.Options{API: handlers, Authenticator: store, Idempotency: idem, Holders: s.Transfers, Limiter: s.Limiter})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// Publish publishes these issuers' status lists and checkpoints the registry,
// so a status change is visible to anything that verifies against them.
func (s *Stack) Publish(t testing.TB, issuerTenants ...uuid.UUID) error {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Publisher.PublishDue(ctx, issuerTenants, 10); err != nil {
		return err
	}
	_, _, err := s.Registry.IssueCheckpoint(ctx)
	return err
}

// Validate carries a selected transfer through validation, as the service's
// sweep would: the issuer's status lists are published and the registry
// checkpointed first, so the verifier has everything it needs.
func (s *Stack) Validate(t testing.TB, transferID uuid.UUID, issuerTenants ...uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	_, err := s.Publisher.PublishDue(ctx, issuerTenants, 10)
	must(t, err)
	_, _, err = s.Registry.IssueCheckpoint(ctx)
	must(t, err)
	must(t, s.Validator.Validate(ctx, transferID))
}

// Deliver carries a verified transfer through the steps the platform's own
// timers would take: the relier's policy decides, the transfer is authorized
// and its delivery is made available.
func (s *Stack) Deliver(t testing.TB, transferID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	must(t, s.Validator.PreDisclose(ctx, transferID))
	must(t, s.Validator.Authorize(ctx, transferID))
	must(t, s.Deliveries.MakeAvailable(ctx, transferID))
}

// Settle carries a transfer through the steps the platform's timers would take
// and returns the error they met, if any: for tests of a transfer that does not
// complete.
func (s *Stack) Settle(t testing.TB, transferID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	_ = s.Validator.PreDisclose(ctx, transferID)
	_ = s.Validator.Authorize(ctx, transferID)
	_ = s.Deliveries.MakeAvailable(ctx, transferID)
}

// Drive runs a session's outstanding checks and advances it until it waits
// for something other than checks.
func (s *Stack) Drive(t testing.TB, tn Tenant, sessionID uuid.UUID) onboarding.Step {
	t.Helper()
	step, err := s.DriveErr(t, tn, sessionID)
	must(t, err)
	return step
}

// idleAttempts is how many attempts in a row may make no progress before a
// session is called stuck; maxAttempts stops a genuine livelock from hanging.
const (
	idleAttempts = 20
	maxAttempts  = 500
)

// DriveErr is Drive, returning the error an advance met instead of failing on
// it: for tests of what stops a session.
func (s *Stack) DriveErr(t testing.TB, tn Tenant, sessionID uuid.UUID) (onboarding.Step, error) {
	t.Helper()
	ctx := context.Background()
	// Settling is bounded by *progress*, not by a fixed number of steps.
	//
	// A step budget makes the test depend on how fast the database is: under
	// load an advance can be raced by another worker, or a check can take long
	// enough that the budget runs out before the session settles. That is a
	// failure which says nothing about the code — and it happened, twice, on a
	// development database carrying two million rows of test residue.
	//
	// So only an attempt that neither moved the session nor ran a check counts
	// against the budget. The absolute cap is still there, generously, so a
	// session that genuinely never settles fails instead of hanging.
	idle := 0
	for attempt := 0; idle < idleAttempts && attempt < maxAttempts; attempt++ {
		outstanding, err := verification.OutstandingChecks(ctx, s.Pool, tn.ID, sessionID)
		must(t, err)
		for _, ref := range outstanding {
			must(t, s.Worker.Run(ctx, ref))
		}
		step, err := s.Orchestrator.Advance(ctx, tn.ID, sessionID)
		if err != nil {
			return step, err
		}
		if !step.Moved() && step.Waiting != onboarding.WaitingForChecks && step.Waiting != onboarding.WaitingRaced {
			return step, nil
		}
		if step.Moved() || len(outstanding) > 0 {
			idle = 0
			continue
		}
		idle++
	}
	t.Fatalf("the session made no progress in %d consecutive attempts", idleAttempts)
	return onboarding.Step{}, nil
}

// Answer is what a scripted provider returns.
type Answer struct {
	Result  verification.Result
	Reasons []string
}

// Script decides provider answers per check type and subject ("*" for any).
type Script struct {
	mu      sync.Mutex
	answers map[string]Answer
}

// Set scripts an answer.
func (s *Script) Set(t verification.EvidenceType, subject string, r verification.Result, reasons ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers[string(t)+"|"+subject] = Answer{Result: r, Reasons: reasons}
}

func (s *Script) get(t verification.EvidenceType, subject string) Answer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.answers[string(t)+"|"+subject]; ok {
		return a
	}
	if a, ok := s.answers[string(t)+"|*"]; ok {
		return a
	}
	return Answer{Result: verification.ResultPass}
}

type provider struct {
	id     string
	typ    verification.EvidenceType
	script *Script
}

func (p *provider) ID() string { return p.id }

func (p *provider) Provenance() verification.Provenance {
	prov := verification.Provenance{ProviderID: p.id, ProviderVersion: "1", ProviderClass: verification.ClassStandIn, ThresholdsVersion: "t-v0"}
	if p.typ == verification.EvidenceLiveness || p.typ == verification.EvidenceIdentityMatch {
		prov.ModelID, prov.ModelVersion, prov.WeightsDigest = "testenv-model", "1", "sha256:testenv"
	}
	return prov
}

func (p *provider) Evaluate(_ context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	a := p.script.get(p.typ, req.SubjectRef)
	input := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", req.SubjectRef, req.CheckType, req.AttemptNo)))
	quality := 900
	f := verification.Finding{
		Result: a.Result, ReasonCodes: a.Reasons, Provenance: p.Provenance(), InputDigest: input[:],
		ObservedAt: time.Now().Add(-time.Second), ValidFor: 24 * time.Hour, Quality: &quality,
	}
	if parts := strings.Split(req.SubjectRef, ":"); len(parts) == 3 && parts[1] == "capture" {
		if id, err := uuid.Parse(parts[2]); err == nil {
			f.CaptureID = &id
		}
	}
	return f, nil
}

// Source is a signed-document source. A subject reference is the fixture
// person; the document number is derived from it, so one person always has
// the same document.
type Source struct {
	signer *signing.LocalSigner
}

// Fetch implements api.DocumentSource.
func (s *Source) Fetch(_ context.Context, consentCode, subjectRef, documentType string) (ovd.SourceDocument, error) {
	if consentCode == "" {
		return ovd.SourceDocument{}, fmt.Errorf("testenv: a fetch needs a consent code")
	}
	number := sha256.Sum256([]byte(subjectRef + "|" + documentType))
	claims := ovd.Claims{
		DocumentType: documentType, SubjectToken: subjectRef, DocumentNumber: fmt.Sprintf("DOC%X", number[:6]),
		IssuedOn: time.Now().UTC().AddDate(-2, 0, 0).Format("2006-01-02"), ExpiresOn: time.Now().UTC().AddDate(5, 0, 0).Format("2006-01-02"),
	}
	sig, err := signing.Sign(s.signer, signing.CtxSourceDocument, signing.Header{Typ: "SourceDocument"}, claims)
	if err != nil {
		return ovd.SourceDocument{}, err
	}
	return ovd.SourceDocument{DocumentType: documentType, SignedBytes: sig.SignedBytes, Signature: sig.Bytes, KeyID: s.signer.KeyID()}, nil
}

// IssuerKey is the government key that signs this source's documents, for
// registering it in the trust registry (ADR-027).
func (s *Source) IssuerKey() (string, ed25519.PublicKey) {
	return s.signer.KeyID(), s.signer.PublicKey()
}

// IssuerID implements api.DocumentSource.
func (s *Source) IssuerID() string { return "testenv-issuer" }

// ProviderClass implements api.DocumentSource.
func (s *Source) ProviderClass() verification.ProviderClass { return verification.ClassStandIn }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("testenv: %v", err)
	}
}

// reuseService is institution-driven reuse over the stack's institutions — its
// own mock when the stack keeps platform custody, so the routes exist either
// way — with a presence check that passes, for API tests that are about
// routing and ownership rather than presence.
func (s *Stack) reuseService(t testing.TB) *institutionreuse.Service {
	t.Helper()
	store := s.Institutions
	if store == nil {
		store = institution.NewMock(institution.AuthorizationKey{})
	}
	intake, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(s.Pool), "dev")
	must(t, err)
	svc, err := institutionreuse.New(s.Pool, s.Digests, intake, store, s.PresentationBinding, passingPresence{})
	must(t, err)
	return svc
}

type passingPresence struct{}

func (passingPresence) Check(context.Context, institutionreuse.PresenceInput) (institutionreuse.PresenceResult, error) {
	return institutionreuse.PresenceResult{Liveness: verification.ResultPass, FaceMatch: verification.ResultPass,
		ProviderClass: verification.ClassStandIn}, nil
}
