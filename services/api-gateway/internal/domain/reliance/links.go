package reliance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Link creation (§8.5, §30.11's first three rows).
//
// A link is the relier's own record of what it relied on, and there is no API
// that makes one: the only path is a reuse session reaching VERIFIED, in that
// session's own transaction. A second presentation of the same lineage to the
// same block appends a basis and extends the reliance rather than making a
// second edge — one relationship, however many times it is re-proved.
//
// The router mapping is written in the platform's tenant, because resolving a
// lineage to the links it reaches is the platform's job and no institution's.

// Reason codes.
const (
	// ReasonLinkNotActive is a link that exists in a state a new presentation
	// cannot revive: the relier or governance must clear it first.
	ReasonLinkNotActive = "LINK_NOT_ACTIVE"
	// ReasonValidityNotExtended is a presentation that would shorten what the
	// relier may rely on.
	ReasonValidityNotExtended = "RELIANCE_VALIDITY_NOT_EXTENDED"
)

// DB is what link creation and routing read with.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Links creates and extends reliance links.
type Links struct {
	db        DB
	digests   Digester
	platform  uuid.UUID
	actorID   string
	retention time.Duration
}

// DefaultRetention is how long a link is kept after it stops being relied on,
// when the deployment names no other period. It is the same order as a block's,
// because a link is part of how the relier can account for that block's KYC.
const DefaultRetention = 5 * 365 * 24 * time.Hour

// NewLinks builds the service. platform is the platform tenant, whose chain the
// router mapping is accounted for in.
func NewLinks(db DB, digests Digester, platform uuid.UUID, actorID string) (*Links, error) {
	if db == nil || digests == nil {
		return nil, errors.New("reliance: links need a database and a keyring")
	}
	if platform == uuid.Nil || strings.TrimSpace(actorID) == "" {
		return nil, errors.New("reliance: links need the platform tenant and a service identity")
	}
	return &Links{db: db, digests: digests, platform: platform, actorID: actorID, retention: DefaultRetention}, nil
}

// WithRetention sets how long a link is kept after it stops being relied on.
func (l *Links) WithRetention(d time.Duration) *Links {
	if d > 0 {
		l.retention = d
	}
	return l
}

func (l *Links) service() applier.Actor { return applier.Actor{Kind: fsm.ActorService, ID: l.actorID} }

// Basis is why a link exists: the whole provenance of one presentation, as the
// relier will keep it.
type Basis struct {
	TransferSessionID         uuid.UUID
	ReuseSessionID            uuid.UUID
	DecisionID                uuid.UUID
	ConsentID                 uuid.UUID
	AuthorizationID           uuid.UUID
	AuthenticityEvidenceID    uuid.UUID
	ValidityEvidenceID        uuid.UUID
	LivenessEvidenceID        uuid.UUID
	HolderMatchEvidenceID     uuid.UUID
	ReuseEvidenceID           uuid.UUID
	CredentialDigest          []byte
	PresentationReceiptDigest []byte
	DisclosedClaims           []string
	RelierPolicyVersion       string
}

// CreateRequest is one presentation's worth of reliance.
type CreateRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	// BlockID is the relier's block the reliance is about.
	BlockID uuid.UUID
	// IssuerInstitutionID and LineageID name what is relied on. The lineage is
	// never stored: it becomes the opaque reference.
	IssuerInstitutionID uuid.UUID
	LineageID           uuid.UUID
	LinkType            string
	PurposeCode         string
	// RelianceValidUntil is the credential's own validity (§9.2), extended by a
	// later presentation and never shortened.
	RelianceValidUntil time.Time
	UpstreamAssurance  string
	// HolderVerificationAssurance is the method, provider class and level of the
	// check that put the holder in front of the issuer's reference.
	HolderVerificationAssurance string
	Basis                       Basis
	CommandID                   string
}

// Created reports what happened to the relier's graph.
type Created struct {
	LinkID uuid.UUID
	// Trigger is what the presentation did: created, appended or renewed.
	Trigger fsm.Trigger
	// LineageRef is the opaque reference the link holds.
	LineageRef []byte
}

// CreateIn creates the link, or extends the one that exists, inside the unit
// that verifies the reuse session. The unit must already have moved the session
// to VERIFIED: the database refuses a basis whose session has not (invariant
// I11), which is what makes "no link without a decision" true of the data and
// not only of this code.
func (l *Links) CreateIn(ctx context.Context, u *applier.Unit, req CreateRequest) (Created, error) {
	if err := req.validate(); err != nil {
		return Created{}, err
	}
	ref, err := LineageRef(l.digests, req.IssuerInstitutionID, req.LineageID)
	if err != nil {
		return Created{}, err
	}

	existing, state, until, err := l.existing(ctx, u.Tx(), req.BlockID, ref)
	if err != nil {
		return Created{}, err
	}
	out := Created{LinkID: existing, LineageRef: ref}
	switch {
	case existing == uuid.Nil:
		out.LinkID, err = l.create(ctx, u, req, ref)
		out.Trigger = TriggerCreate
	case state == StateActive:
		out.Trigger = TriggerAppendBasis
		err = l.extend(ctx, u, req, existing, state, until)
	case state == StateExpired:
		out.Trigger = TriggerRenew
		err = l.extend(ctx, u, req, existing, state, until)
	default:
		// SUSPENDED, REVOKED, RETENTION_ONLY or CLOSED. A new presentation is
		// not the relier's decision to rely again: the link is theirs to clear
		// (§30.11), and until they do, this session cannot verify on it.
		return Created{}, fsm.PreconditionFailed(ReasonLinkNotActive,
			"this block already has a %s link to that credential lineage", state)
	}
	if err != nil {
		return Created{}, err
	}
	if err := l.appendBasis(ctx, u, req, out.LinkID); err != nil {
		return Created{}, err
	}
	return out, l.route(ctx, u, req, out.LinkID, ref)
}

func (req CreateRequest) validate() error {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.BlockID == uuid.Nil:
		return errors.New("reliance: a link needs a tenant, institution and block")
	case req.IssuerInstitutionID == uuid.Nil || req.LineageID == uuid.Nil:
		return errors.New("reliance: a link names the issuer and the lineage it relies on")
	case req.LinkType != TypeCredentialReliance && req.LinkType != TypeExistingCustomer:
		return fmt.Errorf("reliance: %q is not a link type", req.LinkType)
	case req.PurposeCode == "" || req.UpstreamAssurance == "" || req.HolderVerificationAssurance == "":
		return errors.New("reliance: a link records its purpose and what it rests on")
	case req.RelianceValidUntil.IsZero():
		return errors.New("reliance: a link records how long it may be relied on")
	case req.CommandID == "":
		return errors.New("reliance: a link needs a command")
	}
	return req.Basis.validate()
}

func (b Basis) validate() error {
	switch {
	case b.TransferSessionID == uuid.Nil || b.ReuseSessionID == uuid.Nil || b.DecisionID == uuid.Nil:
		return errors.New("reliance: a basis names the transfer, the reuse session and the decision")
	case b.ConsentID == uuid.Nil || b.AuthorizationID == uuid.Nil:
		return errors.New("reliance: a basis names the consent and the authorization")
	case b.AuthenticityEvidenceID == uuid.Nil || b.ValidityEvidenceID == uuid.Nil ||
		b.LivenessEvidenceID == uuid.Nil || b.HolderMatchEvidenceID == uuid.Nil || b.ReuseEvidenceID == uuid.Nil:
		return errors.New("reliance: a basis names every record it rests on")
	case len(b.CredentialDigest) != 32 || len(b.PresentationReceiptDigest) != 32:
		return errors.New("reliance: a basis names the credential and the presentation by digest")
	case b.RelierPolicyVersion == "":
		return errors.New("reliance: a basis records the policy the relier accepted under")
	}
	return nil
}

// existing finds this block's link to a lineage.
//
// It takes no lock of its own: the caller's unit has already locked the link it
// knew about (Locks), and a link that appeared since is caught either by the
// version check on the extension or by the unique constraint on the pair — in
// both cases the session stays where it is and the next run extends what now
// exists.
func (l *Links) existing(ctx context.Context, tx pgx.Tx, blockID uuid.UUID, ref []byte) (uuid.UUID, State, time.Time, error) {
	var (
		id    uuid.UUID
		state string
		until time.Time
	)
	err := tx.QueryRow(ctx, `
		SELECT link_id, state, reliance_valid_until FROM reliance_links
		 WHERE relier_block_id = $1 AND issuer_lineage_ref = $2`, blockID, ref).Scan(&id, &state, &until)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", time.Time{}, nil
	}
	if err != nil {
		return uuid.Nil, "", time.Time{}, fmt.Errorf("reliance: look for an existing link: %w", err)
	}
	return id, State(state), until, nil
}

func (l *Links) create(ctx context.Context, u *applier.Unit, req CreateRequest, ref []byte) (uuid.UUID, error) {
	id := uuid.Must(uuid.NewV7())
	res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
		Machine: Machine, Table: "reliance_links", IDColumn: "link_id",
		ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
		Command: applier.Command{
			Trigger: TriggerCreate, Actor: l.service(), CommandID: req.CommandID,
			PolicyVersion: req.Basis.RelierPolicyVersion,
			Payload: map[string]any{
				"link_type": req.LinkType, "purpose_code": req.PurposeCode,
				"issuer_institution_id": req.IssuerInstitutionID.String(),
				"upstream_assurance":    req.UpstreamAssurance,
				"holder_verification":   req.HolderVerificationAssurance,
			},
		},
		Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO reliance_links (link_id, tenant_id, relier_institution_id, relier_block_id,
					issuer_institution_id, issuer_lineage_ref, link_type, purpose_code, reliance_valid_until,
					upstream_assurance, holder_verification_assurance, state)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				id, req.TenantID, req.InstitutionID, req.BlockID, req.IssuerInstitutionID, ref, req.LinkType,
				req.PurposeCode, req.RelianceValidUntil, req.UpstreamAssurance, req.HolderVerificationAssurance,
				string(state))
			if err != nil {
				return fmt.Errorf("reliance: insert link: %w", err)
			}
			return nil
		},
	})
	if err != nil {
		return uuid.Nil, err
	}
	return res.AggregateID, nil
}

// extend is a later presentation of the same lineage: another basis, and a
// longer reliance. It never shortens one — a relier that has been told it may
// rely until March does not get told less because of a credential re-issued
// with a shorter life.
func (l *Links) extend(ctx context.Context, u *applier.Unit, req CreateRequest, linkID uuid.UUID,
	state State, until time.Time) error {
	trigger := TriggerAppendBasis
	if state == StateExpired {
		trigger = TriggerRenew
	}
	validUntil := req.RelianceValidUntil
	if state == StateActive && until.After(validUntil) {
		validUntil = until
	}
	_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "reliance_links", IDColumn: "link_id",
		ID: linkID, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
		// The purpose stays the originating transfer's (§9.2). A later
		// presentation proves the same relationship again; it does not re-file it
		// under whatever the relier asked for the second time.
		Columns: map[string]any{"reliance_valid_until": validUntil},
		Command: applier.Command{
			Trigger: trigger, Actor: l.service(), CommandID: req.CommandID,
			PolicyVersion: req.Basis.RelierPolicyVersion,
			Payload: map[string]any{
				"presented_purpose": req.PurposeCode, "upstream_assurance": req.UpstreamAssurance,
				"holder_verification": req.HolderVerificationAssurance,
			},
		},
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
			_, err := tx.Exec(ctx, `
				UPDATE reliance_links SET upstream_assurance = $1, holder_verification_assurance = $2
				 WHERE link_id = $3`, req.UpstreamAssurance, req.HolderVerificationAssurance, linkID)
			return err
		},
	})
	return err
}

// appendBasis records why the link stands, once per presentation. The database
// refuses it unless it was earned (invariant I11).
func (l *Links) appendBasis(ctx context.Context, u *applier.Unit, req CreateRequest, linkID uuid.UUID) error {
	b := req.Basis
	_, err := u.Tx().Exec(ctx, `
		INSERT INTO reliance_link_basis (link_id, transfer_session_id, reuse_session_id, decision_id, consent_id,
			authorization_id, authenticity_evidence_id, validity_evidence_id, liveness_evidence_id,
			holder_match_evidence_id, reuse_evidence_id, credential_digest, presentation_receipt_digest,
			disclosed_claims, relier_policy_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT (transfer_session_id) DO NOTHING`,
		linkID, b.TransferSessionID, b.ReuseSessionID, b.DecisionID, b.ConsentID, b.AuthorizationID,
		b.AuthenticityEvidenceID, b.ValidityEvidenceID, b.LivenessEvidenceID, b.HolderMatchEvidenceID,
		b.ReuseEvidenceID, b.CredentialDigest, b.PresentationReceiptDigest, orEmpty(b.DisclosedClaims),
		b.RelierPolicyVersion)
	if err != nil {
		return fmt.Errorf("reliance: append the link's basis: %w", err)
	}
	return nil
}

// route writes the platform's own mapping from the lineage to the link it
// reaches, and accounts for it in the platform's chain. The issuer never reads
// it and no API exposes it (§8.4, query G4).
func (l *Links) route(ctx context.Context, u *applier.Unit, req CreateRequest, linkID uuid.UUID, ref []byte) error {
	if _, err := u.Tx().Exec(ctx, `
		INSERT INTO reliance_routes (issuer_lineage_ref, link_id, tenant_id, active)
		VALUES ($1,$2,$3,true)
		ON CONFLICT (issuer_lineage_ref, link_id)
		DO UPDATE SET active = true, updated_at = now()`, ref, linkID, req.TenantID); err != nil {
		return fmt.Errorf("reliance: write the router mapping: %w", err)
	}
	return applier.AuditIn(ctx, u, applier.AuditEntry{
		TenantID: l.platform, AuditType: "RELIANCE_ROUTE_WRITTEN", Actor: l.service(),
		TargetType: "reliance_route", TargetID: linkID.String(), Outcome: audit.OutcomeSuccess,
		Payload: map[string]any{
			"relier_institution_id": req.InstitutionID.String(),
			"issuer_institution_id": req.IssuerInstitutionID.String(),
			"link_type":             req.LinkType,
		},
	})
}

// LockRef names a link for Unit.Lock, so a caller's unit can take it in the
// kernel's order before it writes anything.
func LockRef(tenantID, linkID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: linkID},
		Table: "reliance_links", IDColumn: "link_id",
	}
}

// Of reports the link a relier's block has to an issuer's lineage, and its
// state: query G3 (§8.6), which reuse onboarding uses to know whether it is
// about to create a link or extend one. It answers for one tenant's own block.
func (l *Links) Of(ctx context.Context, blockID uuid.UUID, issuerInstitutionID, lineageID uuid.UUID) (uuid.UUID, State, error) {
	ref, err := LineageRef(l.digests, issuerInstitutionID, lineageID)
	if err != nil {
		return uuid.Nil, "", err
	}
	var (
		id    uuid.UUID
		state string
	)
	err = l.db.QueryRow(ctx, `
		SELECT link_id, state FROM reliance_links WHERE relier_block_id = $1 AND issuer_lineage_ref = $2`,
		blockID, ref).Scan(&id, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", nil
	}
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("reliance: look up the block's link: %w", err)
	}
	return id, State(state), nil
}

func orEmpty(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
