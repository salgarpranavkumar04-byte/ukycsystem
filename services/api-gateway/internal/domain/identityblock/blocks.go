package identityblock

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"ukyc/services/api-gateway/internal/domain/anchor"
	"ukyc/services/api-gateway/internal/institution"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what the service reads with outside a unit.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// RiskCategory is the institution-internal CDD risk category.
type RiskCategory string

const (
	RiskLow    RiskCategory = "LOW"
	RiskMedium RiskCategory = "MEDIUM"
	RiskHigh   RiskCategory = "HIGH"
)

// Options are the institution's retention and refresh periods.
//
// Both are policy, and both **require legal review (Phase 6)** before any real
// deployment; the service takes them as given rather than choosing them.
type Options struct {
	// CDDInterval is how long a block may go without a refresh, per risk category.
	CDDInterval map[RiskCategory]time.Duration
	// Retention is how long a closed or revoked block is kept before it may be purged.
	Retention time.Duration
	// RetentionFor is the institution's own period, from its policy (P2.9).
	// Optional; zero or absent falls back to Retention.
	RetentionFor func(institutionID uuid.UUID) time.Duration
}

// retentionFor is the period a block of this institution is kept.
func (o Options) retentionFor(institutionID uuid.UUID) time.Duration {
	if o.RetentionFor != nil {
		if d := o.RetentionFor(institutionID); d > 0 {
			return d
		}
	}
	return o.Retention
}

// How a block came to exist (§7.1).
const (
	// OriginDirect is a block this institution verified itself.
	OriginDirect = "DIRECT_ONBOARDING"
	// OriginReuse is a block onboarded on another institution's verification.
	OriginReuse = "ONBOARDING_REUSE"
)

// Reason codes.
const (
	ReasonDuplicateBlock        = "DUPLICATE_BLOCK_FOUND"
	ReasonDecisionNotVerified   = "DECISION_NOT_VERIFIED"
	ReasonWrongSession          = "SESSION_DOES_NOT_OWN_BLOCK"
	ReasonVersionMoved          = "BLOCK_VERSION_MOVED"
	ReasonRetentionNotElapsed   = "RETENTION_NOT_ELAPSED"
	ReasonLegalHold             = "LEGAL_HOLD_PRESENT"
	ReasonLifecycleReasonNeeded = "LIFECYCLE_REASON_REQUIRED"
)

// ErrDuplicateBlock means the institution already holds a block for this
// person. The session goes to manual review rather than creating a second.
var ErrDuplicateBlock = errors.New("identityblock: the institution already holds a block for this subject")

// objectType names block versions in AADs and unwrap authorizations.
const objectType = "identity_block_version"

// Blocks manages identity blocks.
type Blocks struct {
	app        *applier.Applier
	db         DB
	keys       keyprovider.KeyProvider
	digests    *digest.Keyring
	actorID    string
	opts       Options
	dependents []Dependent
	// custody, when set, is where new versions' claims go (Phase 2B, ADR-029).
	custody institution.Store
}

// NewBlocks builds the service.
func NewBlocks(app *applier.Applier, db DB, keys keyprovider.KeyProvider, digests *digest.Keyring, actorID string, opts Options, dependents ...Dependent) (*Blocks, error) {
	if app == nil || db == nil || keys == nil || digests == nil {
		return nil, errors.New("identityblock: blocks need an applier, a database, a key provider and a keyring")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("identityblock: blocks need a service identity")
	}
	for _, r := range []RiskCategory{RiskLow, RiskMedium, RiskHigh} {
		if opts.CDDInterval[r] <= 0 {
			return nil, fmt.Errorf("identityblock: no CDD refresh interval for %s risk", r)
		}
	}
	if opts.Retention < 0 {
		return nil, errors.New("identityblock: retention cannot be negative")
	}
	return &Blocks{app: app, db: db, keys: keys, digests: digests, actorID: actorID, opts: opts, dependents: dependents}, nil
}

func (b *Blocks) service() applier.Actor { return applier.Actor{Kind: fsm.ActorService, ID: b.actorID} }

// ProvisionRequest creates a block alongside an onboarding session.
type ProvisionRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	CommandID     string
}

// Provision creates a PROVISIONAL block for an INITIAL onboarding session and
// points the session at it. One block per session: a second call for the same
// session returns the first block.
func (b *Blocks) Provision(ctx context.Context, req ProvisionRequest) (uuid.UUID, error) {
	if req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.SessionID == uuid.Nil || req.CommandID == "" {
		return uuid.Nil, errors.New("identityblock: provisioning needs a tenant, institution, session and command")
	}
	if existing, err := b.blockForSession(ctx, req.TenantID, req.SessionID); err != nil || existing != uuid.Nil {
		return existing, err
	}

	var created uuid.UUID
	err := b.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		var err error
		created, err = b.ProvisionIn(ctx, u, req)
		return err
	})
	if err != nil {
		if existing, lookupErr := b.blockForSession(ctx, req.TenantID, req.SessionID); lookupErr == nil && existing != uuid.Nil &&
			isUnique(err, "identity_blocks_session_unique") {
			return existing, nil
		}
		return uuid.Nil, err
	}
	return created, nil
}

// ProvisionIn creates the session's block inside a caller's unit — the unit
// that creates the session, so a session never exists without its block.
func (b *Blocks) ProvisionIn(ctx context.Context, u *applier.Unit, req ProvisionRequest) (uuid.UUID, error) {
	id := uuid.Must(uuid.NewV7())
	subject, err := newSubjectReference()
	if err != nil {
		return uuid.Nil, err
	}
	// The origin is read from the session rather than passed in, so what a
	// block says it came from cannot disagree with what made it (§7.1).
	var origin string
	res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
		Machine: Machine, Table: "identity_blocks", IDColumn: "block_id",
		ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
		Command: applier.Command{
			Trigger: TriggerProvision, Actor: b.service(), CommandID: req.CommandID,
			Payload: map[string]any{"session_id": req.SessionID.String()},
		},
		Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
			var sessionType, subtype string
			var institution uuid.UUID
			err := tx.QueryRow(ctx, `
				SELECT session_type, subtype, institution_id FROM verification_sessions
				 WHERE session_id = $1 AND tenant_id = $2 FOR UPDATE`, req.SessionID, req.TenantID).
				Scan(&sessionType, &subtype, &institution)
			if errors.Is(err, pgx.ErrNoRows) {
				return fsm.NotFound("session %s does not exist", req.SessionID)
			}
			if err != nil {
				return fmt.Errorf("identityblock: read session: %w", err)
			}
			switch {
			case sessionType == "ONBOARDING_FULL" && subtype == "INITIAL":
				origin = OriginDirect
			case sessionType == "ONBOARDING_REUSE" && subtype == "CLAIMS":
				origin = OriginReuse
			}
			if origin == "" || institution != req.InstitutionID {
				return fsm.PreconditionFailed(ReasonWrongSession,
					"a block is provisioned by its own institution's INITIAL onboarding or CLAIMS reuse session; this one is %s/%s",
					sessionType, subtype)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO identity_blocks (block_id, tenant_id, institution_id, subject_reference, origin,
					created_from_session_id, state)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				id, req.TenantID, req.InstitutionID, subject, origin, req.SessionID, string(state)); err != nil {
				return fmt.Errorf("identityblock: insert block: %w", err)
			}
			tag, err := tx.Exec(ctx, `
				UPDATE verification_sessions SET block_id = $1
				 WHERE session_id = $2 AND tenant_id = $3 AND block_id IS NULL`, id, req.SessionID, req.TenantID)
			if err != nil {
				return fmt.Errorf("identityblock: attach block to session: %w", err)
			}
			if tag.RowsAffected() != 1 {
				return fsm.Conflict("session %s already has a block", req.SessionID)
			}
			return nil
		},
	})
	if err != nil {
		return uuid.Nil, err
	}
	return res.AggregateID, nil
}

// VersionRequest carries a verified claim set into a block.
type VersionRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	// Origin is how the block came to exist: OriginDirect, whose claims rest on
	// this institution's own verified documents, or OriginReuse, whose claims
	// were disclosed to it by the holder and rest on the delivery its link
	// records. It defaults to OriginDirect.
	Origin string
	// SessionID and DecisionID are the session that verified these claims and
	// its standing VERIFIED decision.
	SessionID    uuid.UUID
	DecisionID   uuid.UUID
	Claims       Claims
	Lookup       LookupSubject
	OVDRecordIDs []uuid.UUID
	EvidenceIDs  []uuid.UUID
	RiskCategory RiskCategory
	CommandID    string
}

// Activate makes a provisional block operational with its first version.
//
// If the institution already holds a block for this subject the error wraps
// ErrDuplicateBlock, and nothing is written.
func (b *Blocks) Activate(ctx context.Context, req VersionRequest) error {
	_, _, err := b.writeVersion(ctx, req, TriggerActivate)
	return err
}

// AppendVersion records a CDD refresh as the next version of an ACTIVE block,
// and reports the version number and whether the change was material.
func (b *Blocks) AppendVersion(ctx context.Context, req VersionRequest) (versionNo int, material bool, err error) {
	return b.writeVersion(ctx, req, TriggerAppendVersion)
}

func (b *Blocks) writeVersion(ctx context.Context, req VersionRequest, trigger fsm.Trigger) (int, bool, error) {
	if err := validateVersionRequest(req, b.opts); err != nil {
		return 0, false, err
	}

	// A session writes a block at most one version (§30.9 NAT).
	if n, material, found, err := b.versionForSession(ctx, req.TenantID, req.BlockID, req.SessionID); err != nil || found {
		return n, material, err
	}

	current, previous, err := b.currentVersion(ctx, req.TenantID, req.BlockID)
	if err != nil {
		return 0, false, err
	}
	versionNo := current + 1

	claims := req.Claims.Normalised()
	index, indexVersion, err := LookupIndex(b.digests, req.InstitutionID, req.Lookup)
	if err != nil {
		return 0, false, err
	}
	fingerprints, err := Fingerprint(b.digests, req.InstitutionID, claims)
	if err != nil {
		return 0, false, err
	}
	changed, material := []string{}, false
	if trigger == TriggerAppendVersion {
		changed, material = Diff(previous, fingerprints)
	}
	fingerprintJSON, err := json.Marshal(fingerprints.Values)
	if err != nil {
		return 0, false, fmt.Errorf("identityblock: encode fingerprints: %w", err)
	}

	var (
		sealed  []byte
		wrapped keyprovider.WrappedDEK
	)
	if b.custody != nil {
		if err := b.putClaims(ctx, req, claims, versionNo); err != nil {
			return 0, false, err
		}
	} else if sealed, wrapped, err = b.seal(ctx, req, claims, versionNo); err != nil {
		return 0, false, err
	}

	interval := b.opts.CDDInterval[req.RiskCategory]
	err = b.inUnit(ctx, req.TenantID, req.BlockID, trigger, func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error {
		res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "identity_blocks", IDColumn: "block_id",
			ID: req.BlockID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Columns: map[string]any{
				"current_version_no":       versionNo,
				"lookup_index":             index,
				"lookup_index_key_version": indexVersion,
				"cdd_risk_category":        string(req.RiskCategory),
				// Satisfies the operational CHECK in this UPDATE; Effects sets
				// the real due date from the database clock below.
				"cdd_due_at": applier.Now,
			},
			Guard: b.versionGuard(req, trigger, current),
			Command: applier.Command{
				Trigger: trigger, Actor: b.service(), CommandID: req.CommandID,
				Payload: map[string]any{
					"session_id": req.SessionID.String(), "decision_id": req.DecisionID.String(),
					"version_no": versionNo, "material_change": material,
					"changed_claim_names": changed, "claim_names": claims.Names(),
				},
			},
			Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
				if _, err := tx.Exec(ctx, `
					UPDATE identity_blocks SET cdd_due_at = now() + make_interval(secs => $1)
					 WHERE block_id = $2`, interval.Seconds(), req.BlockID); err != nil {
					return fmt.Errorf("identityblock: set CDD due date: %w", err)
				}
				if b.custody != nil {
					digest, docs, err := versionDigest(ctx, tx, req, versionNo, claims, fingerprints)
					if err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, `
						INSERT INTO identity_block_versions (block_id, version_no, tenant_id, institution_id,
							claim_names, claim_schema_version, claim_fingerprints, fingerprint_key_version,
							source_session_id, source_decision_id, ovd_record_ids, evidence_ids, material_change,
							changed_claim_names, custody_mode, version_digest, source_document_digests)
						VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
						req.BlockID, versionNo, req.TenantID, req.InstitutionID, claims.Names(), ClaimSchemaV1,
						fingerprintJSON, fingerprints.KeyVersion, req.SessionID, req.DecisionID,
						orEmpty(req.OVDRecordIDs), orEmpty(req.EvidenceIDs), material, changed, CustodyInstitution,
						digest, docs); err != nil {
						return fmt.Errorf("identityblock: insert anchor version: %w", err)
					}
					// Recognise the person across institutions (ADR-029), by
					// the government source's subject identifier.
					if claims.SubjectToken != "" {
						if _, err := anchor.LinkIn(ctx, tx, b.digests, req.BlockID, claims.SubjectToken); err != nil {
							return err
						}
					}
					return nil
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
					VALUES ($1,$2,$3,$4,$5,$6,$7)`,
					wrapped.DEKID, req.InstitutionID, string(wrapped.Purpose), wrapped.KEKID, wrapped.KEKVersion,
					wrapped.WrapNonce, wrapped.WrappedKey); err != nil {
					return fmt.Errorf("identityblock: record wrapped key: %w", err)
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO identity_block_versions (block_id, version_no, tenant_id, institution_id, claims_ct,
						claims_dek_id, claim_names, claim_schema_version, claim_fingerprints, fingerprint_key_version,
						source_session_id, source_decision_id, ovd_record_ids, evidence_ids, material_change,
						changed_claim_names)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
					req.BlockID, versionNo, req.TenantID, req.InstitutionID, sealed, wrapped.DEKID,
					claims.Names(), ClaimSchemaV1, fingerprintJSON, fingerprints.KeyVersion,
					req.SessionID, req.DecisionID, orEmpty(req.OVDRecordIDs), orEmpty(req.EvidenceIDs), material, changed); err != nil {
					return fmt.Errorf("identityblock: insert version: %w", err)
				}
				return nil
			},
		})
		if err != nil || res.Replayed {
			return err
		}
		return cascade(Cascade{
			TenantID: req.TenantID, InstitutionID: req.InstitutionID, BlockID: req.BlockID,
			Trigger: trigger, From: res.From, To: res.To, MaterialChange: material,
			Actor: b.service(), CommandID: req.CommandID,
		})
	})
	if isUnique(err, "identity_blocks_lookup_unique") {
		return 0, false, fmt.Errorf("%w: %w", ErrDuplicateBlock,
			fsm.Conflict("%s: institution %s already holds a block for this subject", ReasonDuplicateBlock, req.InstitutionID))
	}
	if err != nil {
		return 0, false, err
	}
	return versionNo, material, nil
}

func validateVersionRequest(req VersionRequest, opts Options) error {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.BlockID == uuid.Nil:
		return errors.New("identityblock: a version needs a tenant, institution and block")
	case req.SessionID == uuid.Nil || req.DecisionID == uuid.Nil || req.CommandID == "":
		return errors.New("identityblock: a version needs the verifying session, its decision and a command")
	case req.Origin != OriginReuse && len(req.OVDRecordIDs) == 0:
		return errors.New("identityblock: a version must name the documents it rests on")
	case req.Origin == OriginReuse && (len(req.OVDRecordIDs) > 0 || len(req.Claims.OVDReferences) > 0):
		// A relier that onboarded by reuse verified no document of its own, and
		// a block that claimed otherwise would misstate where its claims came
		// from — to its own auditors above all.
		return errors.New("identityblock: a block onboarded by reuse rests on a delivery, not on documents")
	case req.Origin == OriginReuse && len(req.EvidenceIDs) == 0:
		return errors.New("identityblock: a block onboarded by reuse names the evidence it rests on")
	case opts.CDDInterval[req.RiskCategory] <= 0:
		return fmt.Errorf("identityblock: unknown risk category %q", req.RiskCategory)
	}
	if err := req.Claims.Validate(); err != nil {
		return err
	}
	for _, r := range req.Claims.OVDReferences {
		found := false
		for _, id := range req.OVDRecordIDs {
			found = found || id == r.OVDID
		}
		if !found {
			return fmt.Errorf("%w: document %s is referenced by the claims but not recorded as provenance", ErrInvalidClaims, r.OVDID)
		}
	}
	return nil
}

// versionGuard checks, inside the transaction, that the session may write this
// version: it owns the block, its decision is a standing VERIFIED, and nobody
// appended a version since the claims were sealed.
func (b *Blocks) versionGuard(req VersionRequest, trigger fsm.Trigger, expected int) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var (
			current           int
			createdFrom       uuid.UUID
			sessionBlock      *uuid.UUID
			subtype           string
			outcome, decState string
		)
		if err := tx.QueryRow(ctx, `
			SELECT b.current_version_no, b.created_from_session_id, s.block_id, s.subtype
			  FROM identity_blocks b, verification_sessions s
			 WHERE b.block_id = $1 AND s.session_id = $2 AND s.tenant_id = b.tenant_id`,
			req.BlockID, req.SessionID).Scan(&current, &createdFrom, &sessionBlock, &subtype); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fsm.NotFound("session %s does not exist for this block's tenant", req.SessionID)
			}
			return fmt.Errorf("identityblock: read block and session: %w", err)
		}
		if current != expected {
			return fsm.Conflict("%s: block %s moved to version %d while version %d was prepared", ReasonVersionMoved, req.BlockID, current, expected+1)
		}
		switch trigger {
		case TriggerActivate:
			if createdFrom != req.SessionID {
				return fsm.PreconditionFailed(ReasonWrongSession, "block %s was provisioned by another session", req.BlockID)
			}
		case TriggerAppendVersion:
			if subtype != "CDD_REFRESH" || sessionBlock == nil || *sessionBlock != req.BlockID {
				return fsm.PreconditionFailed(ReasonWrongSession, "a version is appended by a CDD_REFRESH session of this block")
			}
		}

		switch err := tx.QueryRow(ctx, `
			SELECT outcome, state FROM decisions WHERE decision_id = $1 AND session_id = $2`,
			req.DecisionID, req.SessionID).Scan(&outcome, &decState); {
		case errors.Is(err, pgx.ErrNoRows):
			return fsm.PreconditionFailed(ReasonDecisionNotVerified, "decision %s is not this session's", req.DecisionID)
		case err != nil:
			return fmt.Errorf("identityblock: read decision: %w", err)
		}
		if outcome != "VERIFIED" || decState != "FINAL" {
			return fsm.PreconditionFailed(ReasonDecisionNotVerified, "decision %s is %s %s, not a standing VERIFIED", req.DecisionID, decState, outcome)
		}
		return nil
	}
}

func (b *Blocks) seal(ctx context.Context, req VersionRequest, claims Claims, versionNo int) ([]byte, keyprovider.WrappedDEK, error) {
	plaintext, err := canonjson.Marshal(claims)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("identityblock: canonicalise claims: %w", err)
	}
	dek, err := envelope.NewDEK()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	defer zero(dek)

	dekID := "dek_" + uuid.NewString()
	sealed, err := envelope.Seal(dek, claimsAAD(req.TenantID, req.InstitutionID, req.BlockID, versionNo, dekID), plaintext)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("identityblock: encrypt claims: %w", err)
	}
	encoded, err := sealed.Encode()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	wrapped, err := b.keys.WrapDEK(ctx, req.InstitutionID.String(), keyprovider.PurposePII, dekID, dek)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("identityblock: wrap claims key: %w", err)
	}
	return encoded, wrapped, nil
}

// LifecycleRequest is an institution's suspend, reinstate, close or revoke.
type LifecycleRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	// Principal is the institution principal acting.
	Principal  string
	ReasonCode string
	CommandID  string
}

// Suspend puts a block under investigation, and everything that depends on it.
func (b *Blocks) Suspend(ctx context.Context, req LifecycleRequest) error {
	id := uuid.Must(uuid.NewV7())
	return b.lifecycle(ctx, req, TriggerSuspend, map[string]any{"suspension_id": id}, &id)
}

// Reinstate ends a suspension, reversing exactly what it suspended.
func (b *Blocks) Reinstate(ctx context.Context, req LifecycleRequest) error {
	return b.lifecycle(ctx, req, TriggerReinstate, map[string]any{"suspension_id": nil}, nil)
}

// Close ends the relationship normally and starts the retention clock.
func (b *Blocks) Close(ctx context.Context, req LifecycleRequest) error {
	return b.lifecycle(ctx, req, TriggerClose, map[string]any{
		"suspension_id": nil, "closed_at": applier.Now, "retention_until": applier.Now,
	}, nil)
}

// Revoke marks the identity invalid and starts the retention clock.
func (b *Blocks) Revoke(ctx context.Context, req LifecycleRequest) error {
	return b.lifecycle(ctx, req, TriggerRevoke, map[string]any{
		"suspension_id": nil, "revoked_at": applier.Now, "retention_until": applier.Now,
	}, nil)
}

func (b *Blocks) lifecycle(ctx context.Context, req LifecycleRequest, trigger fsm.Trigger, cols map[string]any, newSuspension *uuid.UUID) error {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.BlockID == uuid.Nil || req.CommandID == "":
		return errors.New("identityblock: a lifecycle change needs a tenant, institution, block and command")
	case strings.TrimSpace(req.Principal) == "":
		return errors.New("identityblock: a lifecycle change needs the acting principal")
	case !validReason(req.ReasonCode):
		return fsm.PreconditionFailed(ReasonLifecycleReasonNeeded, "a %s needs an upper-case reason code", trigger)
	}
	cols["lifecycle_reason"] = req.ReasonCode
	actor := applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal}

	return b.inUnit(ctx, req.TenantID, req.BlockID, trigger, func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error {
		// Read under the lock: the suspension being ended is the one in place now.
		var ending *uuid.UUID
		if err := u.Tx().QueryRow(ctx, `SELECT suspension_id FROM identity_blocks WHERE block_id = $1`, req.BlockID).Scan(&ending); err != nil {
			return fmt.Errorf("identityblock: read suspension: %w", err)
		}

		change := applier.Change[State]{
			Machine: Machine, Table: "identity_blocks", IDColumn: "block_id",
			ID: req.BlockID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Columns: cols,
			Command: applier.Command{
				Trigger: trigger, Actor: actor, CommandID: req.CommandID,
				ReasonCodes: []string{req.ReasonCode},
			},
		}
		if trigger == TriggerClose || trigger == TriggerRevoke {
			retention := b.opts.retentionFor(req.InstitutionID)
			change.Effects = func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
				_, err := tx.Exec(ctx, `
					UPDATE identity_blocks SET retention_until = now() + make_interval(secs => $1)
					 WHERE block_id = $2`, retention.Seconds(), req.BlockID)
				return err
			}
		}
		res, err := applier.ApplyIn(ctx, u, change)
		if err != nil || res.Replayed {
			return err
		}

		suspension := ending
		if newSuspension != nil {
			suspension = newSuspension
		}
		return cascade(Cascade{
			TenantID: req.TenantID, InstitutionID: req.InstitutionID, BlockID: req.BlockID,
			Trigger: trigger, From: res.From, To: res.To, SuspensionID: suspension,
			Actor: actor, CommandID: req.CommandID,
		})
	})
}

// Discard ends a provisional block whose session did not verify, and releases
// the subject it reserved, so another session for the same person can proceed.
func (b *Blocks) Discard(ctx context.Context, tenantID, blockID uuid.UUID, commandID string) error {
	return b.inUnit(ctx, tenantID, blockID, TriggerDiscard, func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error {
		res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "identity_blocks", IDColumn: "block_id", ID: blockID, TenantID: tenantID,
			Columns: map[string]any{"lookup_index": nil, "lookup_index_key_version": nil},
			Command: applier.Command{Trigger: TriggerDiscard, Actor: b.service(), CommandID: commandID},
		})
		if err != nil || res.Replayed {
			return err
		}
		return cascade(Cascade{TenantID: tenantID, BlockID: blockID, Trigger: TriggerDiscard, From: res.From, To: res.To,
			Actor: b.service(), CommandID: commandID})
	})
}

// Archive retires a closed or revoked block from operational use. "No active
// credential remains" (§30.9) is the credentials' dependent's to refuse: it
// fails the cascade, and the archive with it.
func (b *Blocks) Archive(ctx context.Context, tenantID, blockID uuid.UUID, commandID string) error {
	return b.inUnit(ctx, tenantID, blockID, TriggerArchive, func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error {
		res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "identity_blocks", IDColumn: "block_id", ID: blockID, TenantID: tenantID,
			Columns: map[string]any{"archived_at": applier.Now},
			Command: applier.Command{Trigger: TriggerArchive, Actor: b.service(), CommandID: commandID},
		})
		if err != nil || res.Replayed {
			return err
		}
		return cascade(Cascade{TenantID: tenantID, BlockID: blockID, Trigger: TriggerArchive, From: res.From, To: res.To,
			Actor: b.service(), CommandID: commandID})
	})
}

// Purge crypto-shreds an archived block once its retention has elapsed.
//
// Every version's claims key is destroyed, the lookup index is dropped, and the
// raw documents of the sessions behind the block are scheduled for purge. A
// legal hold on any of those documents stops the whole purge: a block cannot be
// shredded out from under material that must be kept.
func (b *Blocks) Purge(ctx context.Context, tenantID, blockID uuid.UUID, commandID string) error {
	materials, err := b.materialsOf(ctx, tenantID, blockID)
	if err != nil {
		return err
	}
	return b.inUnitWith(ctx, tenantID, blockID, TriggerPurge, materialLocks(tenantID, materials),
		func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error {
			res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
				Machine: Machine, Table: "identity_blocks", IDColumn: "block_id", ID: blockID, TenantID: tenantID,
				Columns: map[string]any{"lookup_index": nil, "lookup_index_key_version": nil, "purged_at": applier.Now},
				Guard:   purgeGuard(blockID, materials),
				Command: applier.Command{Trigger: TriggerPurge, Actor: b.service(), CommandID: commandID},
				Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
					_, err := tx.Exec(ctx, `
						UPDATE wrapped_deks SET destroyed_at = now(), wrapped_key = ''::bytea
						 WHERE destroyed_at IS NULL
						   AND dek_id IN (SELECT claims_dek_id FROM identity_block_versions WHERE block_id = $1)`, blockID)
					return err
				},
			})
			if err != nil || res.Replayed {
				return err
			}
			for _, m := range materials {
				if m.state == ovd.MaterialPurgePending || m.state == ovd.MaterialPurged {
					continue
				}
				if _, err := applier.ApplyIn(ctx, u, applier.Change[ovd.MaterialState]{
					Machine: ovd.MaterialMachine, Table: "raw_document_materials", IDColumn: "material_id",
					ID: m.id, TenantID: tenantID,
					Command: applier.Command{
						Trigger: ovd.TriggerSchedulePurge, Actor: b.service(),
						CommandID: commandID + ":material:" + m.id.String(),
					},
				}); err != nil {
					return err
				}
			}
			return cascade(Cascade{TenantID: tenantID, BlockID: blockID, Trigger: TriggerPurge, From: res.From, To: res.To,
				Actor: b.service(), CommandID: commandID})
		})
}

type material struct {
	id    uuid.UUID
	state ovd.MaterialState
}

func (b *Blocks) materialsOf(ctx context.Context, tenantID, blockID uuid.UUID) ([]material, error) {
	rows, err := b.db.Query(ctx, `
		SELECT m.material_id, m.state
		  FROM raw_document_materials m
		 WHERE m.tenant_id = $1
		   AND m.session_id IN (
		       SELECT created_from_session_id FROM identity_blocks WHERE block_id = $2
		       UNION
		       SELECT source_session_id FROM identity_block_versions WHERE block_id = $2)
		 ORDER BY m.material_id`, tenantID, blockID)
	if err != nil {
		return nil, fmt.Errorf("identityblock: list materials: %w", err)
	}
	defer rows.Close()
	var out []material
	for rows.Next() {
		var m material
		var state string
		if err := rows.Scan(&m.id, &state); err != nil {
			return nil, fmt.Errorf("identityblock: scan material: %w", err)
		}
		m.state = ovd.MaterialState(state)
		out = append(out, m)
	}
	return out, rows.Err()
}

func materialLocks(tenantID uuid.UUID, materials []material) []applier.LockRef {
	var refs []applier.LockRef
	for _, m := range materials {
		if m.state == ovd.MaterialPurgePending || m.state == ovd.MaterialPurged {
			continue
		}
		refs = append(refs, applier.LockRef{
			Ref:   applier.Ref{TenantID: tenantID, AggregateType: ovd.MaterialMachine.Name(), ID: m.id},
			Table: "raw_document_materials", IDColumn: "material_id",
		})
	}
	return refs
}

func purgeGuard(blockID uuid.UUID, materials []material) applier.Guard[State] {
	return func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var elapsed bool
		if err := tx.QueryRow(ctx, `SELECT now() >= retention_until FROM identity_blocks WHERE block_id = $1`, blockID).Scan(&elapsed); err != nil {
			return fmt.Errorf("identityblock: read retention: %w", err)
		}
		if !elapsed {
			return fsm.PreconditionFailed(ReasonRetentionNotElapsed, "block %s is still inside its retention period", blockID)
		}
		for _, m := range materials {
			var state string
			if err := tx.QueryRow(ctx, `SELECT state FROM raw_document_materials WHERE material_id = $1`, m.id).Scan(&state); err != nil {
				return fmt.Errorf("identityblock: read material: %w", err)
			}
			if ovd.MaterialState(state) == ovd.MaterialLegalHold {
				return fsm.PreconditionFailed(ReasonLegalHold, "material %s is under legal hold", m.id)
			}
		}
		return nil
	}
}

// inUnit runs a block transition in a unit that has locked the block and every
// dependent row the transition will touch, and hands it a cascade function.
func (b *Blocks) inUnit(ctx context.Context, tenantID, blockID uuid.UUID, trigger fsm.Trigger,
	fn func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error) error {
	return b.inUnitWith(ctx, tenantID, blockID, trigger, nil, fn)
}

func (b *Blocks) inUnitWith(ctx context.Context, tenantID, blockID uuid.UUID, trigger fsm.Trigger, extra []applier.LockRef,
	fn func(ctx context.Context, u *applier.Unit, cascade func(Cascade) error) error) error {
	return b.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := append([]applier.LockRef{LockRef(tenantID, blockID)}, extra...)
		for _, d := range b.dependents {
			more, err := d.Locks(ctx, u.Tx(), tenantID, blockID, trigger)
			if err != nil {
				return fmt.Errorf("identityblock: %s locks: %w", d.Name(), err)
			}
			refs = append(refs, more...)
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		var institutionID uuid.UUID
		if err := u.Tx().QueryRow(ctx, `SELECT institution_id FROM identity_blocks WHERE block_id = $1`, blockID).Scan(&institutionID); err != nil {
			return fmt.Errorf("identityblock: read owner: %w", err)
		}
		return fn(ctx, u, func(c Cascade) error {
			c.InstitutionID = institutionID
			for _, d := range b.dependents {
				if err := d.Apply(ctx, u, c); err != nil {
					return fmt.Errorf("identityblock: cascade to %s: %w", d.Name(), err)
				}
			}
			return nil
		})
	})
}

// LockRef names a block for Unit.Lock.
func LockRef(tenantID, blockID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: blockID},
		Table: "identity_blocks", IDColumn: "block_id",
	}
}

func (b *Blocks) blockForSession(ctx context.Context, tenantID, sessionID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := b.db.QueryRow(ctx, `
		SELECT block_id FROM identity_blocks WHERE tenant_id = $1 AND created_from_session_id = $2`,
		tenantID, sessionID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("identityblock: look up session block: %w", err)
	}
	return id, nil
}

func (b *Blocks) versionForSession(ctx context.Context, tenantID, blockID, sessionID uuid.UUID) (int, bool, bool, error) {
	var n int
	var material bool
	err := b.db.QueryRow(ctx, `
		SELECT version_no, material_change FROM identity_block_versions
		 WHERE tenant_id = $1 AND block_id = $2 AND source_session_id = $3`, tenantID, blockID, sessionID).Scan(&n, &material)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, false, nil
	}
	if err != nil {
		return 0, false, false, fmt.Errorf("identityblock: look up session version: %w", err)
	}
	return n, material, true, nil
}

// currentVersion reads a block's version number and that version's fingerprints.
func (b *Blocks) currentVersion(ctx context.Context, tenantID, blockID uuid.UUID) (int, Fingerprints, error) {
	var (
		current    int
		raw        []byte
		keyVersion *int
	)
	err := b.db.QueryRow(ctx, `
		SELECT b.current_version_no, v.claim_fingerprints, v.fingerprint_key_version
		  FROM identity_blocks b
		  LEFT JOIN identity_block_versions v ON v.block_id = b.block_id AND v.version_no = b.current_version_no
		 WHERE b.block_id = $1 AND b.tenant_id = $2`, blockID, tenantID).Scan(&current, &raw, &keyVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, Fingerprints{}, fsm.NotFound("identity block %s does not exist", blockID)
	}
	if err != nil {
		return 0, Fingerprints{}, fmt.Errorf("identityblock: read block: %w", err)
	}
	fp := Fingerprints{Values: map[string]string{}}
	if raw != nil {
		if err := json.Unmarshal(raw, &fp.Values); err != nil {
			return 0, Fingerprints{}, fmt.Errorf("identityblock: decode fingerprints: %w", err)
		}
		fp.KeyVersion = *keyVersion
	}
	return current, fp, nil
}

func claimsAAD(tenantID, institutionID, blockID uuid.UUID, versionNo int, dekID string) envelope.DataAAD {
	return envelope.DataAAD{
		TenantID: tenantID.String(), InstitutionID: institutionID.String(),
		ObjectType: objectType, ObjectID: fmt.Sprintf("%s:%d", blockID, versionNo),
		Field: "claims", SchemaVersion: 1, DEKID: dekID,
	}
}

func newSubjectReference() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("identityblock: generate subject reference: %w", err)
	}
	return "subj_" + hex.EncodeToString(b[:]), nil
}

// reasonCode matches the lifecycle_reason CHECK constraint.
var reasonCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func validReason(s string) bool { return reasonCode.MatchString(s) }

func isUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}

func orEmpty(ids []uuid.UUID) []uuid.UUID {
	if ids == nil {
		return []uuid.UUID{}
	}
	return ids
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
