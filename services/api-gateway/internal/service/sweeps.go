package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/custody"
	"ukyc/services/api-gateway/internal/domain/custodymigration"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/institutionreuse"
	"ukyc/services/api-gateway/internal/domain/kycchange"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/reliance"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/idempotency"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/checkpoint"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/reconcile"
	"ukyc/services/api-gateway/internal/webhook"
)

type sweeps struct {
	pool        *pgxpool.Pool
	tenants     []uuid.UUID
	orch        *onboarding.Orchestrator
	consents    *consent.Consents
	references  *biometricref.References
	blocks      *identityblock.Blocks
	materials   *ovd.Materials
	checkpoints *checkpoint.Issuer
	idempotency *idempotency.Store
	leases      *verification.LeaseSweeper
	registry    *trust.Log
	// registryCadence is the registry checkpoint policy; zero means the default.
	registryCadence trust.CheckpointPolicy
	// revocations notices an issuer revoking far more than it usually does.
	revocations *credential.RevocationWatch
	epochs      *custody.Epochs
	// governance retires keys whose grace window has passed.
	governance *trust.Governance
	// propagations dispatches change notifications and closes their windows.
	propagations *kycchange.Propagations
	// reuse tells reliers in institution custody that what they relied on
	// changed (Phase 2B step 10).
	reuse *institutionreuse.Service
	// custody moves legacy records into institutions' nodes on request
	// (Phase 2B step 12).
	custody *custodymigration.Migrator
	// webhooks offers the notifications an institution asked to be told about.
	// Nil where none are configured, and the job is then not scheduled.
	webhooks *webhook.Deliveries
	// pushes seals and sends a delivery to a relier that asked for one (P2.2).
	// Nil where transfers are not configured, and the job is then not
	// scheduled — pull is always there.
	pushes *transfer.Pushes
	// reconciler compares the trust agent's signing log with the registry.
	reconciler *reconcile.Runner
	// issuer requests and advances issuance jobs, when institutions issue.
	issuer   *credential.Issuer
	policies *onboarding.PolicySet
	// statuses records credential expiry; publisher publishes status lists.
	statuses  *credential.Statuses
	publisher *credential.Publisher
	// transfers ends transfers and codes whose time ran out; validator checks
	// the credential a holder selected.
	transfers  *transfer.Service
	validator  *transfer.Validator
	deliveries *transfer.Deliveries
	// links expires reliance past its validity and closes it past its
	// retention; app applies those moves.
	links *reliance.Links
	app   *applier.Applier
}

const (
	// batch is how many due items one page reads.
	batch = 100
	// maxPages bounds one run, so a large backlog cannot hold a job's
	// goroutine for an unbounded time.
	maxPages = 20
)

// jobs are the timer-driven transitions of §30 ("SYS:sweeper", "TIMER").
func jobs(unit time.Duration, s sweeps) []Job {
	if unit <= 0 {
		unit = 5 * time.Second
	}
	all := []Job{
		{Name: "session-driver", Every: unit, Run: s.driveSessions},
		{Name: "check-leases", Every: unit, Run: s.leases.Sweep},
		{Name: "session-expiry", Every: 2 * unit, Run: s.expireSessions},
		{Name: "consent-expiry", Every: 12 * unit, Run: s.expireConsents},
		{Name: "reference-expiry", Every: 12 * unit, Run: s.expireReferences},
		{Name: "reference-destruction", Every: 12 * unit, Run: s.destroyReferences},
		{Name: "block-archive", Every: 12 * unit, Run: s.archiveBlocks},
		{Name: "block-purge", Every: 60 * unit, Run: s.purgeBlocks},
		{Name: "material-purge", Every: 12 * unit, Run: s.purgeMaterials},
		{Name: "material-retention-rejected", Every: 12 * unit, Run: s.settleRejectedMaterials},
		{Name: "material-retention-elapsed", Every: 60 * unit, Run: s.expireRetainedMaterials},
		{Name: "audit-checkpoints", Every: 6 * unit, Run: s.issueCheckpoints},
		{Name: "idempotency-sweep", Every: 60 * unit, Run: func(ctx context.Context) (int, error) {
			n, err := s.idempotency.Sweep(ctx, 1000)
			return int(n), err
		}},
	}
	if s.registry != nil {
		all = append(all, Job{Name: "registry-checkpoints", Every: 2 * unit, Run: func(ctx context.Context) (int, error) {
			cadence := s.registryCadence
			if cadence.Every <= 0 || cadence.Interval <= 0 {
				cadence = trust.DefaultCheckpointPolicy
			}
			_, did, err := s.registry.IssueCheckpointIfDue(ctx, cadence)
			if did {
				return 1, err
			}
			return 0, err
		}})
	}
	if s.transfers != nil {
		all = append(all,
			Job{Name: "transfer-expiry", Every: 2 * unit, Run: s.expireTransfers},
			Job{Name: "code-expiry", Every: 6 * unit, Run: s.expireCodes})
	}
	if s.validator != nil {
		all = append(all,
			Job{Name: "transfer-validation", Every: unit, Run: s.validateTransfers},
			Job{Name: "transfer-pre-disclosure", Every: unit, Run: s.decideTransfers},
			Job{Name: "transfer-authorization", Every: unit, Run: s.authorizeTransfers})
	}
	if s.deliveries != nil {
		all = append(all,
			Job{Name: "transfer-delivery", Every: unit, Run: s.makeDeliveriesAvailable},
			Job{Name: "delivery-expiry", Every: 6 * unit, Run: s.expireDeliveries},
			Job{Name: "delivery-invalidation", Every: 2 * unit, Run: s.invalidateDeliveries})
	}
	if s.links != nil && s.app != nil {
		all = append(all,
			Job{Name: "link-expiry", Every: 6 * unit, Run: func(ctx context.Context) (int, error) {
				return s.links.ExpireDue(ctx, s.app, s.tenants, batch)
			}},
			Job{Name: "link-closure", Every: 60 * unit, Run: func(ctx context.Context) (int, error) {
				return s.links.CloseDue(ctx, s.app, s.tenants, batch)
			}})
	}
	if s.custody != nil {
		all = append(all, Job{Name: "custody-migration", Every: 60 * unit, Run: s.custody.Sweep})
	}
	if s.reuse != nil {
		all = append(all, Job{Name: "institution-change-propagation", Every: 2 * unit, Run: s.reuse.Propagate})
	}
	if s.propagations != nil {
		// 18 §E and §F: the news is written where reliers read it, and the
		// acknowledgement window closes on its own.
		all = append(all,
			Job{Name: "change-dispatch", Every: unit, Run: func(ctx context.Context) (int, error) {
				return s.propagations.DispatchDue(ctx, s.tenants, batch)
			}},
			Job{Name: "change-ack-window", Every: 6 * unit, Run: func(ctx context.Context) (int, error) {
				return s.propagations.CloseWindows(ctx, s.tenants, batch)
			}})
	}
	if s.webhooks != nil {
		// P2.3: a webhook is sent from here and never from the transaction
		// that caused it, so an endpoint that is down can never be the reason
		// a state change rolls back. The institution can always pull.
		all = append(all, Job{Name: "webhook-send", Every: unit, Run: func(ctx context.Context) (int, error) {
			return s.webhooks.SendDue(ctx, s.tenants, batch)
		}})
	}
	if s.pushes != nil {
		// P2.2: queue what is eligible, then send what is due. Both run here
		// and never in the transaction that made a delivery available, for the
		// reason a webhook does: a relier's endpoint being down must not be why
		// a state change rolls back. A push that never lands changes nothing —
		// the delivery stays AVAILABLE and the relier pulls.
		all = append(all,
			Job{Name: "delivery-push-queue", Every: unit, Run: func(ctx context.Context) (int, error) {
				return s.pushes.QueueDue(ctx, s.tenants, batch)
			}},
			Job{Name: "delivery-push", Every: unit, Run: func(ctx context.Context) (int, error) {
				return s.pushes.PushDue(ctx, s.tenants, batch)
			}})
	}
	if s.revocations != nil {
		// TH-19. Hourly: a spike worth acting on is still worth acting on an
		// hour later, and a detector that runs every minute is a detector
		// whose records nobody reads.
		all = append(all, Job{Name: "revocation-watch", Every: 60 * unit, Run: func(ctx context.Context) (int, error) {
			return s.revocations.Check(ctx, s.tenants)
		}})
	}
	if s.epochs != nil {
		// R-18. Turning an epoch is monthly; the job runs often enough that a
		// rewrap backlog drains in hours, not days.
		all = append(all, Job{Name: "kek-epochs", Every: 120 * unit, Run: s.epochs.Run})
	}
	if s.governance != nil {
		// RETIRING keys become RETIRED once their grace window has passed
		// (§30.2); each is a registry entry.
		all = append(all, Job{Name: "registry-key-retirement", Every: 30 * unit, Run: func(ctx context.Context) (int, error) {
			return s.governance.RetireDue(ctx, trust.DefaultRetireGrace, 100)
		}})
	}
	if s.issuer != nil {
		// 04 §14.7: a VERIFIED session under an issuing policy gets its job,
		// and due jobs move through assembly, signing and receipt.
		all = append(all,
			Job{Name: "issuance-requests", Every: unit, Run: s.requestIssuance},
			Job{Name: "issuance-worker", Every: unit, Run: func(ctx context.Context) (int, error) {
				return s.issuer.RunDue(ctx, s.tenants, batch)
			}})
	}
	if s.statuses != nil {
		// §30.13: time enforces expiry; the event records it.
		all = append(all, Job{Name: "credential-expiry", Every: 12 * unit, Run: func(ctx context.Context) (int, error) {
			return s.statuses.ExpireDue(ctx, s.tenants, batch)
		}})
	}
	if s.publisher != nil {
		// 08 §25.2: within minutes of a change, and at least every heartbeat.
		all = append(all, Job{Name: "status-list-publication", Every: unit, Run: func(ctx context.Context) (int, error) {
			return s.publisher.PublishDue(ctx, s.tenants, batch)
		}})
	}
	if s.reconciler != nil {
		// T-SIG-15: every registry signature the trust agent's key made must be
		// in its signing log, and every logged signature in the registry.
		all = append(all, Job{Name: "signing-log-reconciliation", Every: 60 * unit, Run: s.reconciler.Run})
	}
	return all
}

func (s sweeps) requestIssuance(ctx context.Context) (int, error) {
	return s.issuer.RequestDue(ctx, autoIssuing(s.policies.All()), s.tenants, batch)
}

// autoIssuing are the policy versions under which a VERIFIED onboarding issues
// on its own. A policy that issues only on request is not among them.
func autoIssuing(policies []*policy.Policy) []credential.IssuingPolicy {
	var out []credential.IssuingPolicy
	for _, p := range policies {
		if iss, ok := p.Issuance(); ok && iss.IssueCredential {
			out = append(out, credential.IssuingPolicy{InstitutionID: p.InstitutionID(), Version: p.Version()})
		}
	}
	return out
}

type item struct{ tenant, id uuid.UUID }

// sweep pages through the due items of a query and applies fn to each.
//
// The query selects (tenant_id, id) and takes three arguments: the tenant
// filter, the page size, and a cursor to read past. Paging by id rather than by
// due time is what keeps one item that always fails from starving the rest: the
// cursor moves past it either way, and the next run tries it again from the
// start.
//
// A single item's failure is likewise not the batch's failure. Losing a race to
// another instance is ordinary, and anything else is reported once the page is
// done rather than stopping the sweep, because the items behind it are
// unrelated records with their own deadlines.
func (s sweeps) sweep(ctx context.Context, sql string, fn func(item) error) (int, error) {
	var (
		moved  int
		cursor = uuid.Nil
		failed error
	)
	for range maxPages {
		rows, err := s.pool.Query(ctx, sql, s.tenantFilter(), batch, cursor)
		if err != nil {
			return moved, fmt.Errorf("service: find due items: %w", err)
		}
		var page []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.tenant, &it.id); err != nil {
				rows.Close()
				return moved, err
			}
			page = append(page, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return moved, fmt.Errorf("service: read due items: %w", err)
		}

		for _, it := range page {
			cursor = it.id
			switch err := fn(it); {
			case err == nil:
				moved++
			case raced(err):
			case failed == nil:
				failed = err
			}
		}
		if len(page) < batch {
			break
		}
	}
	return moved, failed
}

// raced reports whether an error is another instance having got there first, or
// a guard that will hold again next time — a legal hold, a review not yet
// resolved. Neither is a fault.
func raced(err error) bool {
	if errors.Is(err, identityblock.ErrDuplicateBlock) {
		// A person held by another block is not a race another instance won:
		// it will fail the same way every time, and has to be seen.
		return false
	}
	return fsm.IsCode(err, fsm.CodeConflict) ||
		fsm.IsCode(err, fsm.CodeIllegalTransition) ||
		fsm.IsCode(err, fsm.CodePreconditionFailed) ||
		fsm.IsCode(err, fsm.CodeNotFound)
}

// tenantFilter is nil for every tenant, which is what a deployment runs.
func (s sweeps) tenantFilter() []uuid.UUID {
	if len(s.tenants) == 0 {
		return nil
	}
	return s.tenants
}

// scoped is the tenant filter and cursor every due query carries.
const scoped = `($1::uuid[] IS NULL OR %s.tenant_id = ANY($1))`

// driveSessions advances sessions that can move without new input. The outbox
// handler normally does this the moment a check ends; this is the safety net
// for a message lost, a crash mid-way, or a decision whose effects failed.
func (s sweeps) driveSessions(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT s.tenant_id, s.session_id FROM verification_sessions s
		 WHERE `+fmt.Sprintf(scoped, "s")+` AND s.session_id > $3
		   AND (s.state IN ('DOCUMENT_PENDING', 'LIVENESS_PENDING', 'IDENTITY_PENDING', 'LIVENESS_VERIFIED',
		                    'IDENTITY_VERIFIED', 'REUSE_EVIDENCE_PENDING', 'REUSE_EVIDENCE_VERIFIED', 'SCORING',
		                    'DECISION_MADE')
		    -- A full onboarding waits for its first document; a reuse session
		    -- names the delivery it decides on from the moment it exists.
		    OR (s.state = 'CREATED' AND (s.session_type = 'ONBOARDING_REUSE'
		         OR EXISTS (SELECT 1 FROM ovd_records o WHERE o.session_id = s.session_id)))
		    OR (s.state = 'MANUAL_REVIEW' AND EXISTS (
		          SELECT 1 FROM decisions d
		           WHERE d.session_id = s.session_id AND d.state = 'FINAL'
		             AND d.decision_type = 'MANUAL_REVIEW_RESOLUTION')))
		 ORDER BY s.session_id LIMIT $2`,
		func(it item) error { return advance(ctx, s.orch, it.tenant, it.id) })
}

func (s sweeps) expireSessions(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, session_id FROM verification_sessions s
		 WHERE `+fmt.Sprintf(scoped, "s")+` AND s.session_id > $3
		   AND ((state IN ('CREATED', 'DOCUMENT_PENDING', 'DOCUMENT_VERIFIED', 'LIVENESS_PENDING', 'LIVENESS_VERIFIED',
		                   'IDENTITY_PENDING', 'IDENTITY_VERIFIED', 'REUSE_EVIDENCE_PENDING',
		                   'REUSE_EVIDENCE_VERIFIED') AND expires_at < now())
		    OR (state = 'MANUAL_REVIEW' AND review_due_at < now()))
		 ORDER BY s.session_id LIMIT $2`,
		func(it item) error {
			_, err := s.orch.Expire(ctx, it.tenant, it.id)
			return err
		})
}

func (s sweeps) expireConsents(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, consent_id FROM consents c
		 WHERE `+fmt.Sprintf(scoped, "c")+` AND c.consent_id > $3
		   AND state = 'GRANTED' AND valid_until < now()
		 ORDER BY c.consent_id LIMIT $2`,
		func(it item) error { return s.consents.Expire(ctx, it.tenant, it.id, "sweep:expire:"+it.id.String()) })
}

func (s sweeps) expireReferences(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, reference_id FROM holder_biometric_references r
		 WHERE `+fmt.Sprintf(scoped, "r")+` AND r.reference_id > $3
		   AND state IN ('ACTIVE', 'SUSPENDED') AND expires_at <= now()
		 ORDER BY r.reference_id LIMIT $2`,
		func(it item) error { return s.references.Expire(ctx, it.tenant, it.id, "sweep:expire:"+it.id.String()) })
}

func (s sweeps) destroyReferences(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, reference_id FROM holder_biometric_references r
		 WHERE `+fmt.Sprintf(scoped, "r")+` AND r.reference_id > $3
		   AND state IN ('EXPIRED', 'REVOKED')
		 ORDER BY r.reference_id LIMIT $2`,
		func(it item) error {
			return s.references.Destroy(ctx, it.tenant, it.id, "sweep:destroy:"+it.id.String())
		})
}

// archiveBlocks retires ended blocks. Phase 1A has no credentials to outlive
// them, so an ended block is archived at the next sweep; Phase 1B waits for the
// last credential to end first.
func (s sweeps) archiveBlocks(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, block_id FROM identity_blocks b
		 WHERE `+fmt.Sprintf(scoped, "b")+` AND b.block_id > $3
		   AND state IN ('CLOSED', 'REVOKED')
		 ORDER BY b.block_id LIMIT $2`,
		func(it item) error { return s.blocks.Archive(ctx, it.tenant, it.id, "sweep:archive:"+it.id.String()) })
}

// purgeBlocks crypto-shreds blocks whose retention has elapsed. A block whose
// documents are under legal hold refuses and is tried again next sweep.
func (s sweeps) purgeBlocks(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, block_id FROM identity_blocks b
		 WHERE `+fmt.Sprintf(scoped, "b")+` AND b.block_id > $3
		   AND state = 'ARCHIVED' AND retention_until <= now()
		 ORDER BY b.block_id LIMIT $2`,
		func(it item) error { return s.blocks.Purge(ctx, it.tenant, it.id, "sweep:purge:"+it.id.String()) })
}

func (s sweeps) purgeMaterials(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT tenant_id, material_id FROM raw_document_materials m
		 WHERE `+fmt.Sprintf(scoped, "m")+` AND m.material_id > $3
		   AND state = 'PURGE_PENDING'
		 ORDER BY m.material_id LIMIT $2`,
		func(it item) error { return s.materials.Purge(ctx, it.tenant, it.id, "sweep:purge:"+it.id.String()) })
}

// issueCheckpoints signs a checkpoint for every chain that is due one (§30.20).
func (s sweeps) issueCheckpoints(ctx context.Context) (int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tenant_id FROM audit_chain_heads h
		 WHERE ($1::uuid[] IS NULL OR h.tenant_id = ANY($1)) ORDER BY tenant_id`, s.tenantFilter())
	if err != nil {
		return 0, fmt.Errorf("service: list audit chains: %w", err)
	}
	var tenants []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		tenants = append(tenants, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("service: read audit chains: %w", err)
	}

	var (
		issued int
		failed error
	)
	for _, tenant := range tenants {
		switch _, did, err := s.checkpoints.IssueIfDue(ctx, tenant); {
		case err != nil && failed == nil && !raced(err):
			failed = err
		case did:
			issued++
		}
	}
	return issued, failed
}

// expireTransfers ends open transfers whose time ran out (§30.14). A transfer
// is the platform's, so the tenant scope is its relier's.
func (s sweeps) expireTransfers(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, t.transfer_session_id FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND t.transfer_session_id > $3
		   AND t.expires_at <= now()
		   AND t.state IN ('REQUESTED', 'HOLDER_ENGAGED', 'CREDENTIAL_SELECTED', 'ISSUER_SIGNATURE_VERIFIED', 'CREDENTIAL_VALIDATED',
		                   'CONSENT_CAPTURED', 'HOLDER_VERIFICATION_PENDING', 'HOLDER_VERIFIED', 'PRE_DISCLOSURE_ACCEPTED')
		 ORDER BY t.transfer_session_id LIMIT $2`,
		func(it item) error { return s.transfers.Expire(ctx, it.id) })
}

// expireCodes ends codes whose time ran out (§30.21): share codes, and request
// codes whose transfer is still open.
func (s sweeps) expireCodes(ctx context.Context) (int, error) {
	shares, err := s.sweep(ctx, `
		SELECT c.tenant_id, c.code_id FROM share_codes c
		 WHERE `+fmt.Sprintf(scoped, "c")+` AND c.code_id > $3 AND c.state = 'ISSUED' AND c.expires_at <= now()
		 ORDER BY c.code_id LIMIT $2`,
		func(it item) error { return s.transfers.ExpireCode(ctx, "share_codes", it.id, it.tenant) })
	if err != nil {
		return shares, err
	}
	requests, err := s.sweep(ctx, `
		SELECT c.tenant_id, c.code_id FROM request_codes c
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = c.transfer_session_id
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND c.code_id > $3 AND c.state = 'ISSUED' AND c.expires_at <= now()
		 ORDER BY c.code_id LIMIT $2`,
		func(it item) error { return s.transfers.ExpireCode(ctx, "request_codes", it.id, it.tenant) })
	return shares + requests, err
}

// decideTransfers applies each relier's own policy to a transfer whose holder
// has been verified (§30.14 rows 20-21).
func (s sweeps) decideTransfers(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, t.transfer_session_id FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND t.transfer_session_id > $3
		   AND t.state = 'HOLDER_VERIFIED'
		   AND t.next_attempt_at <= now() AND (t.leased_until IS NULL OR t.leased_until < now())
		 ORDER BY t.transfer_session_id LIMIT $2`,
		func(it item) error { return s.validator.PreDiscloseDue(ctx, it.id) })
}

// makeDeliveriesAvailable creates the delivery an authorized transfer waits
// for (§30.17 row 1).
func (s sweeps) makeDeliveriesAvailable(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, t.transfer_session_id FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND t.transfer_session_id > $3 AND t.state = 'AUTHORIZED'
		 ORDER BY t.transfer_session_id LIMIT $2`,
		func(it item) error { return s.deliveries.MakeAvailable(ctx, it.id) })
}

// expireDeliveries ends what a relier did not retrieve in time (§30.17 row 3).
func (s sweeps) expireDeliveries(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, d.transfer_session_id FROM deliveries d
		  JOIN authorizations a ON a.authorization_id = d.authorization_id
		  JOIN institutions i ON i.institution_id = a.audience_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND d.transfer_session_id > $3
		   AND d.state = 'AVAILABLE' AND a.expires_at <= now()
		 ORDER BY d.transfer_session_id LIMIT $2`,
		func(it item) error { return s.deliveries.Expire(ctx, it.id) })
}

// invalidateDeliveries ends open deliveries whose credential or institutions
// no longer stand behind them (§30.16 row 4). It looks at what changed rather
// than waiting for a relier to ask.
func (s sweeps) invalidateDeliveries(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, d.transfer_session_id FROM deliveries d
		  JOIN authorizations a ON a.authorization_id = d.authorization_id
		  JOIN institutions i ON i.institution_id = a.audience_institution_id
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = d.transfer_session_id
		  JOIN credentials c ON c.credential_id = t.credential_id
		  JOIN institutions iss ON iss.institution_id = c.institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND d.transfer_session_id > $3 AND d.state = 'AVAILABLE'
		   AND (c.state <> 'ACTIVE' OR iss.state <> 'ACTIVE' OR NOT iss.can_issue
		        OR i.state <> 'ACTIVE' OR NOT i.can_rely)
		 ORDER BY d.transfer_session_id LIMIT $2`,
		func(it item) error { return s.deliveries.InvalidateDue(ctx, it.id) })
}

// authorizeTransfers re-checks an accepted transfer and authorizes it
// (§30.14 row 24, §15.7).
func (s sweeps) authorizeTransfers(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, t.transfer_session_id FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND t.transfer_session_id > $3
		   AND t.state = 'PRE_DISCLOSURE_ACCEPTED'
		   AND t.next_attempt_at <= now() AND (t.leased_until IS NULL OR t.leased_until < now())
		 ORDER BY t.transfer_session_id LIMIT $2`,
		func(it item) error { return s.validator.AuthorizeDue(ctx, it.id) })
}

// validateTransfers checks the credentials holders have selected (§30.14).
func (s sweeps) validateTransfers(ctx context.Context) (int, error) {
	return s.sweep(ctx, `
		SELECT i.tenant_id, t.transfer_session_id FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		 WHERE `+fmt.Sprintf(scoped, "i")+` AND t.transfer_session_id > $3
		   AND t.state IN ('CREDENTIAL_SELECTED', 'ISSUER_SIGNATURE_VERIFIED')
		   AND t.next_attempt_at <= now() AND (t.leased_until IS NULL OR t.leased_until < now())
		 ORDER BY t.transfer_session_id LIMIT $2`,
		func(it item) error { return s.validator.ValidateDue(ctx, it.id) })
}
