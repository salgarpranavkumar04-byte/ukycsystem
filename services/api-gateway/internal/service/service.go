// Package service assembles the Phase 1A system for a running gateway: the key
// provider, the domain services, the API handlers, the outbox consumer and the
// timer jobs. Both the gateway and the development entry point build it; only
// the development entry point adds stand-in providers.
package service

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"ukyc/services/api-gateway/internal/domain/custodymigration"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/institution"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/api"
	"ukyc/services/api-gateway/internal/auth"
	"ukyc/services/api-gateway/internal/blob"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/db"
	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/custody"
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
	"ukyc/services/api-gateway/internal/reconcile"
	"ukyc/services/api-gateway/internal/tracing"
)

// Settings configure a service.
type Settings struct {
	// Env is the deployment environment; gates judge provider classes by it.
	Env string
	// SecretsPath is the local keyring root: KEKs, digest keys, the platform key.
	SecretsPath string
	// BlobPath holds encrypted raw documents.
	BlobPath string
	// PolicyPath is a directory of institution policy files (*.yaml).
	PolicyPath string
	// Name identifies this instance on leases and as the outbox consumer.
	Name string

	// BaoAddress, when set, moves key-encryption keys into OpenBao Transit
	// (P2.1): the key is never read, and wrapping is something OpenBao does.
	// Empty means the development keyring of files, which refuses ENV=prod.
	BaoAddress string
	// BaoToken authenticates the gateway to OpenBao.
	BaoToken string
	// BaoMount and BaoPrefix locate this deployment's keys inside the mount;
	// "transit" and "ukyc" when empty.
	BaoMount  string
	BaoPrefix string

	// HolderRPID and HolderOrigins are the holder page's WebAuthn relying
	// party: the registrable domain, and the origins allowed to use a passkey.
	// Both empty turns device keys off — there is no sensible default, because
	// a passkey registered against a guessed origin is one no browser will use.
	HolderRPID    string
	HolderOrigins []string

	// Providers and Routes add verification providers beyond the core document
	// and duplicate checks. The gateway adds none until real adapters exist;
	// the development entry point adds the stand-ins.
	Providers []verification.Provider
	Routes    map[verification.EvidenceType]string
	// Source is the signed-document source behind the ovd-sources route.
	Source api.DocumentSource
	// Limiter counts code redemptions per source. Nil fails closed: no code
	// is redeemed while nothing can count them.
	Limiter ratelimit.Limiter
	// Templates extracts enrollment templates from initial-KYC captures. Nil
	// means no holder reference is enrolled: until the liveness engine's
	// adapter (P1.12), only the development stand-in provides one.
	Templates biometricref.TemplateExtractor
	// Presence evaluates transfer-time captures: liveness, and the 1:1 match
	// against the issuer's reference. Nil means the holder channel cannot
	// verify a holder and says so; the liveness engine's adapter is P1.12, and
	// until then only the development stand-in answers.
	Presence transfer.PresentationProvider

	// Tenants restricts every piece of background work — the outbox relay and
	// the sweeps — to these tenants. Empty means all of them, which is what a
	// deployment runs; see outbox.Config.Tenants for why it exists.
	Tenants []uuid.UUID

	// TrustAgent, when its URL is set, signs with the platform's registry_ops key
	// in its own process; the gateway then loads no platform key. Without it the
	// key comes from SECRETS_PATH, as in Phase 1A.
	TrustAgent TrustAgent

	// RegistryID and Roots serve the trust registry (Phase 1B): the
	// deployment's trust domain and the root keys it pins. With a registry the
	// trust agent is required — a registry signed with a key the gateway holds
	// would be the platform vouching for itself.
	RegistryID string
	Roots      []trust.Root
	// RegistryCheckpoint is the registry's checkpoint cadence; zero means
	// §21.3's every 100 entries or 60 seconds.
	RegistryCheckpoint trust.CheckpointPolicy
	// InstitutionAgents routes each institution to its own signing agent,
	// reached with the trust agent's mTLS material. Issuing needs the registry
	// that receipts it.
	InstitutionAgents []agentclient.Route

	// JobInterval scales every timer job; zero means the defaults.
	JobInterval time.Duration

	// Institutions, when set, is where new documents, claims and credentials
	// go: institution custody (Phase 2B, ADR-028). Nil keeps platform custody.
	Institutions institution.Store
	// InstitutionNodes means Institutions are real nodes: registering an
	// institution starts its provisioning, and approval waits for its node.
	InstitutionNodes bool
	// ReusePresence is the fresh presence check at a relying institution
	// (liveness, and a match to the government document photo). Without one,
	// reuse is not offered: it is never run without a presence check.
	ReusePresence institutionreuse.Presence

	// KEKEpoch is how long one KEK version is current, and BackupWindow how
	// long the longest-kept backup or WAL archive lives (R-18). Zero means a
	// 30-day epoch and a 35-day window. A KEK version is destroyed only once it
	// is drained and BackupWindow has passed.
	KEKEpoch     time.Duration
	BackupWindow time.Duration

	// ReviewerReadQuota and ReviewerReadWindow bound how many customers one
	// reviewer may look at (TH-21). The defaults are a ceiling a working day
	// does not reach and a bulk read does: 200 customers in 24 hours. An
	// institution that needs more says so; one that is reading more than that
	// is doing something its customers would want asked about.
	ReviewerReadQuota  int
	ReviewerReadWindow time.Duration
	// Checkpoint is the audit checkpoint cadence (§30.20); zero means the
	// design's default of every 1000 records or five minutes.
	Checkpoint checkpoint.Policy
	Logger     *slog.Logger
}

// TrustAgent locates the trust-mode signing agent and the mTLS material to
// reach it.
type TrustAgent struct {
	URL      string
	CAFile   string
	CertFile string
	KeyFile  string
}

// Service is an assembled system.
type Service struct {
	// verifierPool is closed with the service.
	verifierPool  *pgxpool.Pool
	API           *api.Handlers
	Authenticator *auth.Store
	Idempotency   *idempotency.Store
	Orchestrator  *onboarding.Orchestrator
	Checkpoints   *checkpoint.Issuer
	// Agents reaches each institution's own signing agent.
	Agents *agentclient.Directory
	// Receipts logs issued credentials and signs their receipts with the
	// trust agent's trust_log key; nil unless institutions issue.
	Receipts *trust.Receipts
	// Issuer runs issuance jobs; nil unless institutions issue.
	Issuer *credential.Issuer
	// Transfers runs credential transfers and the holder channel; nil without
	// a trust registry. Limiter counts code redemptions.
	Transfers *transfer.Service
	Limiter   ratelimit.Limiter
	// Statuses changes credentials' status.
	Statuses *credential.Statuses
	// Publisher signs and anchors status lists; nil unless institutions issue.
	Publisher *credential.Publisher

	pool   *pgxpool.Pool
	worker *outbox.Worker
	jobs   []Job
	logger *slog.Logger
}

// ErrNotConfigured means the settings name no keyring; the gateway then serves
// its health check and refuses API routes.
var ErrNotConfigured = errors.New("service: no SECRETS_PATH; the onboarding API is disabled")

// Build assembles a service. Every missing piece of trust material is a refusal
// to start, with the command that creates it: a gateway that comes up without
// its keys would fail every request instead.
func Build(ctx context.Context, pool *pgxpool.Pool, s Settings) (*Service, error) {
	if strings.TrimSpace(s.SecretsPath) == "" {
		return nil, ErrNotConfigured
	}
	if s.Env == "" || s.BlobPath == "" || s.PolicyPath == "" {
		return nil, errors.New("service: ENV, BLOB_PATH and POLICY_PATH are required with SECRETS_PATH")
	}
	if s.Name == "" {
		host, _ := os.Hostname()
		s.Name = "gateway-" + host
	}
	if s.Logger == nil {
		s.Logger = slog.Default()
	}

	// The bootstrap provider reads the digest keyring and the platform's own
	// keys, which stay on disk under SECRETS_PATH in both configurations:
	// OpenBao holds the *data* key-encryption keys, which is where a
	// customer's claims live.
	bootstrap, err := keyprovider.NewLocalKeyring(s.SecretsPath, s.Env, refuse{})
	if err != nil {
		return nil, err
	}
	digests, err := bootstrap.DigestKeyring()
	if err != nil {
		return nil, fmt.Errorf("%w (create them with: trustctl keyring digest)", err)
	}
	signer, trustAgent, err := registrySigner(ctx, s, bootstrap)
	if err != nil {
		return nil, err
	}

	app, err := applier.New(pool, digests, applier.WithOutbox(outbox.Enqueuer{}))
	if err != nil {
		return nil, err
	}
	sink, err := custody.NewUnwrapAudit(app)
	if err != nil {
		return nil, err
	}
	// A reviewer's allowance of customers (TH-21). Counted from the audit chain
	// the unwrap sink above writes to, so there is one record of a read and not
	// two that can disagree.
	quotaPer, quotaWindow := s.ReviewerReadQuota, s.ReviewerReadWindow
	if quotaPer <= 0 {
		quotaPer = 200
	}
	if quotaWindow <= 0 {
		quotaWindow = 24 * time.Hour
	}
	readQuota, err := custody.NewReadQuota(pool, quotaPer, quotaWindow)
	if err != nil {
		return nil, err
	}
	// TH-19: an issuer that revokes far more than it usually does leaves a
	// record a human acts on. Ten in an hour, or four times its own previous
	// hour, whichever is the higher bar.
	revocations, err := credential.NewRevocationWatch(app, pool, time.Hour, 10, 4, s.Logger)
	if err != nil {
		return nil, err
	}
	keys, err := s.keyProvider(sink, readQuota)
	if err != nil {
		return nil, err
	}
	// Epoch KEKs (R-18): both providers support them, so a gateway whose
	// provider does not is a wiring fault and refuses to start.
	epochs, err := custody.NewEpochs(pool, keys, s.KEKEpoch, s.BackupWindow)
	if err != nil {
		return nil, err
	}
	blobs, err := blob.NewFS(s.BlobPath)
	if err != nil {
		return nil, err
	}
	const actor = "svc_gateway"

	materials, err := ovd.NewMaterials(app, pool, keys, digests, blobs, actor)
	if err != nil {
		return nil, err
	}
	records, err := ovd.NewRecords(app, pool, keys, digests, materials, actor)
	if err != nil {
		return nil, err
	}
	if s.Institutions != nil {
		records = records.WithCustody(s.Institutions)
	}
	checks, err := verification.NewChecks(app, pool, digests, actor)
	if err != nil {
		return nil, err
	}
	references, err := biometricref.NewReferences(app, pool, keys, actor, biometricref.Options{
		MaxAge: 365 * 24 * time.Hour, MinQualityPPM: 600_000,
	})
	if err != nil {
		return nil, err
	}
	year := 365 * 24 * time.Hour
	// The reliance graph is built before the blocks, because a block that is
	// closed or revoked ends the reliance recorded about it, in the same unit.
	platformTenant, err := trust.PlatformTenant(ctx, pool)
	if err != nil {
		return nil, err
	}
	// Webhooks (P2.3). The signing key comes from the trust agent, as the
	// presentation-binding key does: a notification an institution cannot
	// authenticate is one it should ignore, so an unsigned one is worse than
	// none. Without the key the endpoints store is still built — an
	// institution can register where it *would* be told — and the send job is
	// simply not scheduled.
	var webhookSigner signing.Signer
	if trustAgent != nil {
		signer, err := trustAgent.Signer(ctx, signing.PurposeWebhookSigning)
		if err != nil && !errors.Is(err, agentclient.ErrNoSuchKey) {
			return nil, fmt.Errorf("%w (webhook notifications are signed by the trust agent's "+
				"webhook_signing key: trustctl keyring platform --purpose webhook_signing, then "+
				"trustctl root certify --purpose webhook_signing)", err)
		}
		if err == nil {
			webhookSigner = signer
		}
	}
	webhookEndpoints, webhookDeliveries, err := s.webhooks(app, pool, webhookSigner)
	if err != nil {
		return nil, err
	}

	links, err := reliance.NewLinks(pool, digests, platformTenant, actor)
	if err != nil {
		return nil, err
	}
	links.WithRetention(5 * year)
	// The institution's own retention period (§41.7), read from its current
	// policy when a block ends. The set is loaded below; the closure reads it
	// only at run time.
	var policySet *onboarding.PolicySet
	retentionFor := func(institutionID uuid.UUID) time.Duration {
		if policySet == nil {
			return 0
		}
		p, err := policySet.Current(institutionID)
		if err != nil {
			return 0
		}
		return p.Retention().Period
	}
	blocks, err := identityblock.NewBlocks(app, pool, keys, digests, actor, identityblock.Options{
		// Institution policy that requires legal review (Phase 6); development defaults.
		CDDInterval: map[identityblock.RiskCategory]time.Duration{
			identityblock.RiskLow: 10 * year, identityblock.RiskMedium: 8 * year, identityblock.RiskHigh: 2 * year,
		},
		Retention:    5 * year,
		RetentionFor: retentionFor,
	}, references.BlockDependent(), credential.BlockDependent(issuanceActor), links.BlockDependent())
	if err != nil {
		return nil, err
	}
	if s.Institutions != nil {
		blocks = blocks.WithCustody(s.Institutions)
	}
	consents, err := consent.NewConsents(app, pool, actor, references.ConsentDependent(), credential.ConsentDependent(issuanceActor))
	if err != nil {
		return nil, err
	}
	decisions, err := policy.NewDecisions(app)
	if err != nil {
		return nil, err
	}
	registry, err := scoring.NewRegistry(scoring.StubV0{})
	if err != nil {
		return nil, err
	}
	scorer, err := scoring.NewScorer(app, registry, digests, actor, scoring.DefaultTimeout)
	if err != nil {
		return nil, err
	}
	policies, err := LoadPolicies(s.PolicyPath, s.Env)
	if err != nil {
		return nil, err
	}
	policySet = policies
	var reuseService *institutionreuse.Service
	// Legacy records move into institutions' nodes on request (Phase 2B step
	// 12); only the core holds the keys that open them.
	var custodyMigrator *custodymigration.Migrator
	if s.InstitutionNodes && s.Institutions != nil {
		if custodyMigrator, err = custodymigration.New(pool, s.Institutions, records, materials, blocks,
			"svc_custody_migration"); err != nil {
			return nil, err
		}
	}

	verifier, err := ovd.NewSourceDocumentVerifier(ovd.NewPGTrustList(pool), s.Env)
	if err != nil {
		return nil, err
	}
	signature, err := ovd.NewSignatureProvider(pool, materials, verifier, actor)
	if err != nil {
		return nil, err
	}
	if s.Institutions != nil {
		signature = signature.WithCustody(s.Institutions)
	}
	integrity, err := ovd.NewIntegrityProvider(pool, records, actor)
	if err != nil {
		return nil, err
	}
	expiry, err := ovd.NewExpiryProvider(pool)
	if err != nil {
		return nil, err
	}
	duplicate, err := onboarding.NewDuplicateProvider(pool, records, blocks, actor)
	if err != nil {
		return nil, err
	}
	cadence := s.Checkpoint
	if cadence.Every <= 0 || cadence.Interval <= 0 {
		cadence = checkpoint.DefaultPolicy
	}
	checkpoints, err := checkpoint.NewIssuer(app, pool, signer, actor, cadence)
	if err != nil {
		return nil, err
	}
	var (
		trustLog     *trust.Log
		gov          *trust.Governance
		reconciler   *reconcile.Runner
		transfers    *transfer.Service
		validator    *transfer.Validator
		deliveries   *transfer.Deliveries
		pushes       *transfer.Pushes
		verifierPool *pgxpool.Pool
		reuseEffects *reuse.Onboarding
		router       *reliance.Router
	)
	if s.RegistryID != "" {
		if s.TrustAgent.URL == "" {
			return nil, errors.New("service: a trust registry signs through the trust agent; set TRUST_AGENT_URL")
		}
		platform, err := trust.PlatformTenant(ctx, pool)
		if err != nil {
			return nil, err
		}
		if trustLog, err = trust.NewLog(app, pool, signer, s.Roots, s.RegistryID, platform, "svc_trust"); err != nil {
			return nil, err
		}
		if gov, err = trust.NewGovernance(trustLog); err != nil {
			return nil, err
		}
		if s.InstitutionNodes {
			gov = gov.WithInstitutionNodes()
		}
		if transfers, err = transfer.NewService(app, pool, digests, platform, "svc_transfer", transfer.Options{
			Env: s.Env, Presence: s.Presence, References: references, Evidence: checks}); err != nil {
			return nil, err
		}
		if verifierPool, err = db.VerifierPool(ctx, pool); err != nil {
			return nil, err
		}
		// Presentation receipts are signed by the trust agent's
		// presentation_binding key. Without it a transfer is validated,
		// verified and decided, and authorizes nothing.
		var presentation transfer.ReceiptSigner
		if trustAgent != nil {
			signer, err := trustAgent.Signer(ctx, signing.PurposePresentationBinding)
			if err != nil && !errors.Is(err, agentclient.ErrNoSuchKey) {
				return nil, fmt.Errorf("%w (presentation receipts are signed by the trust agent's presentation_binding "+
					"key: trustctl keyring platform --purpose presentation_binding, then trustctl root certify "+
					"--purpose presentation_binding)", err)
			}
			if err == nil {
				presentation = signer
			}
		}
		// Institution-driven reuse (Phase 2B, ADR-030): its release
		// authorizations and receipts are signed by the same key.
		// The in-process mock institutions trust the platform's
		// presentation_binding key for release authorizations; a real
		// institution configures that key itself, from the registry.
		if mock, ok := s.Institutions.(*institution.Mock); ok && presentation != nil {
			if k, ok := presentation.(interface{ PublicKey() ed25519.PublicKey }); ok {
				mock.TrustAuthorizations(institution.AuthorizationKey{KeyID: presentation.KeyID(), Public: k.PublicKey()})
			}
		}
		if s.Institutions != nil && presentation != nil && s.ReusePresence != nil {
			if reuseService, err = institutionreuse.New(pool, digests, verifier, s.Institutions, presentation,
				s.ReusePresence); err != nil {
				return nil, err
			}
		}
		if validator, err = transfer.NewValidator(transfers, verifierPool, s.RegistryID, s.Roots, checks, policies,
			transfer.ValidatorOptions{Env: s.Env, Name: "svc_transfer-" + uuid.NewString()[:8],
				Receipts: presentation}); err != nil {
			return nil, err
		}
		if deliveries, err = transfer.NewDeliveries(transfers, keys, validator); err != nil {
			return nil, err
		}
		// Push delivery. The queue is built wherever transfers are; whether
		// anything is ever pushed is an institution's own choice, made by
		// registering an endpoint and an encryption key.
		if pushes, err = transfer.NewPushes(deliveries, transfer.HTTPPushSender{}, s.RegistryID); err != nil {
			return nil, err
		}
		if reconciler, err = reconcile.NewRunner(pool, s.RegistryID, trustAgent, app, platform, s.Logger); err != nil {
			return nil, err
		}
	}
	providers := append([]verification.Provider{signature, integrity, expiry, duplicate}, s.Providers...)
	routes := map[verification.EvidenceType]string{
		verification.EvidenceDocumentSourceSignature: ovd.SignatureProviderID,
		verification.EvidenceDocumentIntegrity:       ovd.IntegrityProviderID,
		verification.EvidenceDocumentExpiry:          ovd.ExpiryProviderID,
		verification.EvidenceDuplicateCheck:          onboarding.DuplicateProviderID,
	}
	// Reuse onboarding's intake verifies a delivery, so it exists only where
	// transfers do: without a registry there is nothing to verify against, and
	// a policy that requires the check finds no route for it.
	if deliveries != nil {
		snapshots, err := trust.NewSnapshotProvider(verifierPool, s.RegistryID, s.Roots)
		if err != nil {
			return nil, err
		}
		intake, err := reuse.NewIntake(pool, deliveries, snapshots, policies, s.Env, actor)
		if err != nil {
			return nil, err
		}
		providers = append(providers, intake)
		routes[verification.EvidenceCredentialReuse] = reuse.IntakeProviderID

		if reuseEffects, err = reuse.NewOnboarding(pool, deliveries, blocks, links); err != nil {
			return nil, err
		}
		// Routing runs as the platform's own consumer of the issuer's outbox, so
		// the issuer's transaction never reads a link or learns a count (§8.4).
		if router, err = reliance.NewRouter(app, pool, links, actor); err != nil {
			return nil, err
		}
		// A notice the router writes also announces itself, where the
		// institution asked to be told (P2.3). The announcement says a notice
		// is waiting and nothing about it: §8.4's coarseness would be undone
		// by a webhook that said more than the notice does.
		if webhookDeliveries != nil {
			router = router.WithAnnouncer(webhookDeliveries)
		}
	}
	notices, err := reliance.NewNotices(app, pool)
	if err != nil {
		return nil, err
	}
	reviewTasks, err := reliance.NewReviewTasks(app, pool)
	if err != nil {
		return nil, err
	}
	for t, id := range s.Routes {
		routes[t] = id
	}
	set, err := verification.NewProviderSet(providers...)
	if err != nil {
		return nil, err
	}

	orch, err := onboarding.New(onboarding.Deps{
		App: app, DB: pool, Checks: checks, Records: records, Materials: materials,
		Scorer: scorer, Decisions: decisions, Blocks: blocks, Policies: policies,
		References: references, Templates: s.Templates, Reuse: reuseEffects,
	}, onboarding.Config{Env: s.Env, ActorID: actor, Routes: routes})
	if err != nil {
		return nil, err
	}

	// A change re-verifies through an ordinary CDD refresh session, so it is
	// built on the orchestrator it opens one with.
	changes, err := kycchange.NewChanges(app, pool, policies, orch, actor)
	if err != nil {
		return nil, err
	}
	// The platform's half of a change exists where the reliance graph does:
	// without it there is nothing to resolve a lineage against.
	var propagations *kycchange.Propagations
	if router != nil {
		platform, err := trust.PlatformTenant(ctx, pool)
		if err != nil {
			return nil, err
		}
		if propagations, err = kycchange.NewPropagations(app, pool, links, policies, platform, actor); err != nil {
			return nil, err
		}
		// Delivering a successor under the holder's standing permission is the
		// transfer deliveries' job: the custody machinery is theirs.
		propagations = propagations.WithUpdater(deliveries)
	}

	if len(s.InstitutionAgents) > 0 && trustLog == nil {
		return nil, errors.New("service: institution agents sign credentials the trust registry receipts; set TRUST_REGISTRY_ID")
	}
	agents, err := agentclient.NewDirectory(s.InstitutionAgents, agentclient.TLS{
		CAFile: s.TrustAgent.CAFile, CertFile: s.TrustAgent.CertFile, KeyFile: s.TrustAgent.KeyFile,
	}, actor)
	if err != nil {
		return nil, err
	}
	var receipts *trust.Receipts
	if len(s.InstitutionAgents) > 0 {
		trustLogSigner, err := trustAgent.Signer(ctx, signing.PurposeTrustLog)
		if err != nil {
			return nil, fmt.Errorf("%w (issuance receipts are signed by the trust agent's trust_log key: "+
				"trustctl keyring platform --purpose trust_log, then trustctl root certify --purpose trust_log)", err)
		}
		if receipts, err = trust.NewReceipts(trustLog, trustLogSigner); err != nil {
			return nil, err
		}
	}
	statuses, err := credential.NewStatuses(app, pool, issuanceActor)
	if err != nil {
		return nil, err
	}
	var (
		issuer    *credential.Issuer
		publisher *credential.Publisher
	)
	if receipts != nil {
		if issuer, err = credential.NewIssuer(app, pool, keys, blocks, policies, agentSigners{agents: agents}, receipts, credential.Options{
			Env: s.Env, RegistryID: s.RegistryID, ActorID: issuanceActor, Name: s.Name,
		}); err != nil {
			return nil, err
		}
		if s.Institutions != nil {
			issuer = issuer.WithCustody(s.Institutions)
		}
		if publisher, err = credential.NewPublisher(app, pool, agentSigners{agents: agents}, trustLog, credential.PublisherOptions{
			RegistryID: s.RegistryID,
		}); err != nil {
			return nil, err
		}
		// A change re-issues what this institution signed, through the same
		// issuer that signed it.
		changes = changes.WithReissuer(issuer)
	}
	authn, err := auth.NewStore(pool)
	if err != nil {
		return nil, err
	}
	idem, err := idempotency.New(pool, 24*time.Hour)
	if err != nil {
		return nil, err
	}

	checkWorker, err := verification.NewCheckWorker(checks, set, app, pool, verification.WorkerConfig{
		Name: s.Name, Timeout: 30 * time.Second, Lease: 2 * time.Minute, Logger: s.Logger,
	})
	if err != nil {
		return nil, err
	}
	handlers := map[string]outbox.Handler{
		verification.CheckTopic: checkHandler(pool, checkWorker, orch),
	}
	if router != nil {
		// The issuer's own events, routed to the reliers that rely on them.
		subscribe(handlers, router.Handlers())
	}
	// A change follows its own re-verification, the block version it produced
	// and the successor that was issued, all of which arrive as the
	// institution's own events.
	subscribe(handlers, changes.Handlers())
	if propagations != nil {
		// And the platform carries the change on to the institutions that
		// relied on it, which the issuer never sees.
		subscribe(handlers, propagations.Handlers())
	}
	worker, err := outbox.NewWorker(pool, outbox.Config{
		Name: "check-worker", Logger: s.Logger, Tenants: s.Tenants,
	}, handlers)
	if err != nil {
		return nil, err
	}
	sweeper, err := verification.NewLeaseSweeper(checks, set, pool, 100)
	if err != nil {
		return nil, err
	}

	limiter := s.Limiter
	if limiter == nil {
		limiter = ratelimit.NewValkey(nil) // counts nothing, so redeems nothing
	}
	// The holder's device keys (P2.4). Built only when the holder page's origin
	// is configured: WebAuthn is bound to an origin, and guessing one would
	// produce passkeys no browser would ever use.
	devices, err := s.deviceKeys(app, pool, platformTenant)
	if err != nil {
		return nil, err
	}

	svc := &Service{
		API: api.New(api.Deps{
			DB: pool, Orchestrator: orch, Consents: consents, Records: records,
			Blocks: blocks, Checkpoints: checkpoints, Source: s.Source,
			Governance: gov, Registry: trustLog, Issuer: issuer, Statuses: statuses, Transfers: transfers,
			Deliveries: deliveries, Notices: notices, Links: links, App: app, Changes: changes,
			Propagations: propagations, Devices: devices, Webhooks: webhookEndpoints,
			Evidence: checks, ReviewTasks: reviewTasks, Reuse: reuseService, HolderFrozen: s.Institutions != nil,
		}),
		Authenticator: authn, Idempotency: idem, Orchestrator: orch, Checkpoints: checkpoints,
		Agents: agents, Receipts: receipts, Issuer: issuer, Statuses: statuses, Publisher: publisher,
		Transfers: transfers, Limiter: limiter, verifierPool: verifierPool,
		pool: pool, worker: worker, logger: s.Logger,
	}
	svc.jobs = jobs(s.JobInterval, sweeps{
		pool: pool, tenants: s.Tenants, orch: orch, consents: consents, references: references, blocks: blocks,
		materials: materials, checkpoints: checkpoints, idempotency: idem, leases: sweeper, registry: trustLog,
		webhooks:        webhookDeliveries,
		registryCadence: s.RegistryCheckpoint, governance: gov, reconciler: reconciler, issuer: issuer, policies: policies,
		statuses: statuses, publisher: publisher, transfers: transfers, validator: validator, deliveries: deliveries,
		links: links, app: app, pushes: pushes, revocations: revocations, epochs: epochs,
		propagations: propagations,
		reuse:        reuseService,
		custody:      custodyMigrator,
	})
	return svc, nil
}

// Run consumes the outbox and runs the timer jobs until ctx ends.
func (s *Service) Run(ctx context.Context) {
	// Tracing is opt-in and is never a reason not to serve: a collector that
	// cannot be reached is logged and the gateway carries on. Observability is
	// not a dependency of correctness.
	if shutdown, err := tracing.FromEnv(ctx, "api-gateway"); err != nil {
		s.logger.ErrorContext(ctx, "tracing not started", "error_class", errorClass(err))
	} else {
		defer func() {
			// A fresh context on purpose. By the time this runs ctx has been
			// cancelled, and flushing on a cancelled context sends nothing —
			// the traces of the shutdown itself, which are the ones an operator
			// wants after an incident, would be the ones thrown away.
			flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := shutdown(flush); err != nil {
				s.logger.Error("tracing did not flush", "error_class", errorClass(err))
			}
		}()
	}
	if s.verifierPool != nil {
		defer s.verifierPool.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.worker.Run(ctx); err != nil && ctx.Err() == nil {
			s.logger.ErrorContext(ctx, "outbox worker stopped", "error_class", errorClass(err))
		}
	}()
	RunJobs(ctx, s.jobs, s.logger)
	<-done
}

// registrySigner is the registry_ops key: through the trust agent when one is
// configured, from the local keyring otherwise.
// registrySigner returns the registry_ops signer and, when it is a trust
// agent, the client that reaches it — for reconciling its signing log.
func registrySigner(ctx context.Context, s Settings, keyring *keyprovider.LocalKeyringProvider) (trust.Signer, *agentclient.Client, error) {
	if s.TrustAgent.URL == "" {
		signer, err := keyring.PlatformSigner(signing.PurposeRegistryOps)
		if err != nil {
			return nil, nil, fmt.Errorf("%w (create it with: trustctl keyring platform --purpose registry_ops, "+
				"or set TRUST_AGENT_URL to sign through a trust agent)", err)
		}
		return signer, nil, nil
	}
	tlsConfig, err := agent.ClientTLS(s.TrustAgent.CAFile, s.TrustAgent.CertFile, s.TrustAgent.KeyFile, agent.ServerName("trust"))
	if err != nil {
		return nil, nil, fmt.Errorf("%w (create the development PKI with: trustctl pki dev)", err)
	}
	client, err := agentclient.New(s.TrustAgent.URL, tlsConfig, "svc_gateway")
	if err != nil {
		return nil, nil, err
	}
	signer, err := client.Signer(ctx, signing.PurposeRegistryOps)
	return signer, client, err
}

// LoadPolicies reads every *.yaml policy in a directory. A file that does not
// validate stops the service: running with a policy half-loaded would judge some
// institutions and silently refuse others.
func LoadPolicies(dir, env string) (*onboarding.PolicySet, error) {
	set, err := onboarding.NewPolicySet()
	if err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, fmt.Errorf("service: list policies: %w", err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // an operator-configured directory
		if err != nil {
			return nil, fmt.Errorf("service: read policy %s: %w", filepath.Base(path), err)
		}
		p, err := policy.Parse(raw, env)
		if err != nil {
			return nil, fmt.Errorf("service: policy %s: %w", filepath.Base(path), err)
		}
		if err := set.Add(p); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// checkHandler runs requested checks and moves the session on when one ends.
// subscribe adds a consumer's handlers to the set. More than one consumer may
// read a topic — the notice router and the KYC change both read an issuer's
// credential events — so a handler added second is run after the first rather
// than quietly replacing it.
//
// Every handler must be idempotent, which they are by command dedupe: if the
// first fails, the message is retried and the first runs again before the
// second ever does.
func subscribe(handlers map[string]outbox.Handler, add map[string]outbox.Handler) {
	for topic, h := range add {
		if existing, ok := handlers[topic]; ok {
			handlers[topic] = both(existing, h)
			continue
		}
		handlers[topic] = h
	}
}

// both runs two handlers for one message, in order.
func both(first, second outbox.Handler) outbox.Handler {
	return func(ctx context.Context, m outbox.Message) error {
		if err := first(ctx, m); err != nil {
			return err
		}
		return second(ctx, m)
	}
}

func checkHandler(pool *pgxpool.Pool, worker *verification.CheckWorker, orch *onboarding.Orchestrator) outbox.Handler {
	return func(ctx context.Context, m outbox.Message) error {
		var (
			eventType string
			checkID   uuid.UUID
		)
		if err := pool.QueryRow(ctx, `SELECT event_type, aggregate_id FROM domain_events WHERE event_id = $1 AND tenant_id = $2`,
			m.EventID, m.TenantID).Scan(&eventType, &checkID); err != nil {
			return fmt.Errorf("service: read check event: %w", err)
		}
		switch eventType {
		case "VerificationCheckRequested":
			return worker.Handle(ctx, m.TenantID, m.EventID)
		case "VerificationCheckCompleted", "VerificationCheckErrored", "VerificationCheckTimedOut":
			var session uuid.UUID
			if err := pool.QueryRow(ctx, `SELECT session_id FROM verification_checks WHERE check_id = $1`, checkID).Scan(&session); err != nil {
				return fmt.Errorf("service: read check session: %w", err)
			}
			return advance(ctx, orch, m.TenantID, session)
		}
		return nil
	}
}

// advance carries a session as far as it goes without new input.
func advance(ctx context.Context, orch *onboarding.Orchestrator, tenantID, sessionID uuid.UUID) error {
	for range 12 {
		step, err := orch.Advance(ctx, tenantID, sessionID)
		if err != nil {
			return err
		}
		if !step.Moved() {
			return nil
		}
	}
	return nil
}

// refuse is the audit sink for reading bootstrap material, which never unwraps.
type refuse struct{}

func (refuse) RecordUnwrap(context.Context, keyprovider.UnwrapRecord) error {
	return errors.New("service: the bootstrap keyring must not unwrap")
}
