package onboarding

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Reuse onboarding (§30.4's REUSE rows, 02 §8.5).
//
// Bank B has a delivery: claims the holder chose to disclose to it, with the
// issuer's signature over them and the platform's receipt for the presentation.
// That is not an onboarding decision — it is evidence for one. This is the
// session that makes the decision: the platform's intake verifies the delivery
// as a relier must, Bank B's own policy weighs it beside whatever else it
// requires, and Bank B decides. Nothing about the customer is settled until it
// does.

// Reuse reason codes.
const (
	ReasonTransferNotDelivered  = "TRANSFER_NOT_DELIVERED"
	ReasonNotTheAudience        = "NOT_THE_DELIVERY_AUDIENCE"
	ReasonAlreadyOnboarded      = "DELIVERY_ALREADY_ONBOARDED"
	ReasonInstitutionCannotRely = "INSTITUTION_MAY_NOT_RELY"
	ReasonNoReuseConfiguration  = "REUSE_NOT_CONFIGURED"
	// ReasonSubtypeMismatch is a session whose kind does not match what the
	// holder presented.
	ReasonSubtypeMismatch = "DELIVERY_SUBTYPE_MISMATCH"
	// ReasonBlockNotLinkable is a link-only session naming a block that is not
	// this institution's own and ACTIVE.
	ReasonBlockNotLinkable = "BLOCK_NOT_LINKABLE"
)

// Reuse subtypes.
const (
	// SubtypeClaims onboards a new customer on the claims disclosed to it.
	SubtypeClaims = "CLAIMS"
	// SubtypeLinkOnly connects a customer this institution already holds to the
	// credential lineage the holder presented. No claim is delivered, and the
	// block is not changed: what is new is the link.
	SubtypeLinkOnly = "LINK_ONLY"
)

// ReuseRequest opens a reuse onboarding session.
type ReuseRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	// TransferID is the delivered transfer this session onboards on.
	TransferID uuid.UUID
	// Subtype is CLAIMS or LINK_ONLY.
	Subtype string
	// BlockID is the institution's own ACTIVE block a LINK_ONLY session links.
	// A CLAIMS session provisions its own and names none.
	BlockID *uuid.UUID
	// Principal is the institution principal opening the session.
	Principal string
	CommandID string
}

// CreateReuseSession opens an ONBOARDING_REUSE session on a delivery of this
// institution's own, freezing the policy it will be judged under and
// provisioning the block the decision may activate.
//
// The preconditions are §30.4's: the transfer is DELIVERED, this institution is
// the audience, no other session has onboarded on it, and the institution may
// rely at all. Each is checked in the transaction that inserts the session, so
// two requests for one delivery cannot both pass.
func (o *Orchestrator) CreateReuseSession(ctx context.Context, req ReuseRequest) (Created, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.TransferID == uuid.Nil ||
		req.CommandID == "" || strings.TrimSpace(req.Principal) == "":
		return Created{}, errors.New("onboarding: a reuse session needs a tenant, institution, transfer, principal and command")
	case req.Subtype != SubtypeClaims && req.Subtype != SubtypeLinkOnly:
		return Created{}, fsm.PreconditionFailed(ReasonSubtypeUnsupported,
			"reuse onboarding runs %s and %s sessions, not %q", SubtypeClaims, SubtypeLinkOnly, req.Subtype)
	case req.Subtype == SubtypeLinkOnly && req.BlockID == nil:
		return Created{}, errors.New("onboarding: a link-only session names the block it links")
	case req.Subtype == SubtypeClaims && req.BlockID != nil:
		return Created{}, errors.New("onboarding: a claims session provisions its own block")
	}
	pol, err := o.Policies.Current(req.InstitutionID)
	if err != nil {
		return Created{}, err
	}
	if _, err := pol.Context(gates.SessionReuse, req.Subtype); err != nil {
		return Created{}, fsm.PreconditionFailed(ReasonNoReuseConfiguration, "%v", err)
	}

	id := uuid.Must(uuid.NewV7())
	var out Created
	err = o.App.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[verification.State]{
			Machine: verification.Machine, Table: "verification_sessions", IDColumn: "session_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: verification.TriggerCreate, Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal},
				CommandID: req.CommandID, PolicyVersion: pol.Version(),
				Payload: map[string]any{"session_type": gates.SessionReuse, "subtype": req.Subtype,
					"check_plan_version": pol.Version()},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state verification.State) error {
				if err := reuseAllowed(ctx, tx, req); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `
					INSERT INTO verification_sessions (session_id, tenant_id, institution_id, session_type, subtype, state,
						check_plan_version, created_by, expires_at, transfer_session_id, block_id)
					VALUES ($1,$2,$3,'ONBOARDING_REUSE',$4,$5,$6,$7, now() + make_interval(secs => $8), $9, $10)`,
					id, req.TenantID, req.InstitutionID, req.Subtype, string(state), pol.Version(), req.Principal,
					o.cfg.SessionTTL.Seconds(), req.TransferID, req.BlockID)
				if err != nil {
					return reuseInsertError(err)
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
		out.SessionID = res.AggregateID
		if req.BlockID != nil {
			// A link-only session changes nothing about the block: it links the
			// customer this institution already has.
			out.BlockID = *req.BlockID
			return nil
		}
		// The block a reuse decision may activate. It is provisional until the
		// session verifies, exactly as an initial onboarding's is: a delivery
		// received is not a customer onboarded.
		out.BlockID, err = o.Blocks.ProvisionIn(ctx, u, identityblock.ProvisionRequest{
			TenantID: req.TenantID, InstitutionID: req.InstitutionID, SessionID: res.AggregateID,
			CommandID: req.CommandID + ":block",
		})
		return err
	})
	if err != nil {
		return Created{}, err
	}
	return out, nil
}

// reuseAllowed is §30.4's REUSE preconditions, read in the inserting
// transaction. The delivery is locked for share, so a concurrent expiry or
// revocation of it cannot slip between this check and the insert.
func reuseAllowed(ctx context.Context, tx pgx.Tx, req ReuseRequest) error {
	var (
		active, canRely bool
	)
	if err := tx.QueryRow(ctx, `
		SELECT state = 'ACTIVE', can_rely FROM institutions WHERE institution_id = $1 AND tenant_id = $2`,
		req.InstitutionID, req.TenantID).Scan(&active, &canRely); err != nil {
		return fsm.PreconditionFailed(ReasonInstitutionInactive, "institution %s is not active", req.InstitutionID)
	}
	if !active {
		return fsm.PreconditionFailed(ReasonInstitutionInactive, "institution %s is not active", req.InstitutionID)
	}
	if !canRely {
		return fsm.PreconditionFailed(ReasonInstitutionCannotRely, "institution %s may not rely on credentials", req.InstitutionID)
	}

	var (
		transferState string
		audience      uuid.UUID
		linkOnly      bool
	)
	err := tx.QueryRow(ctx, `
		SELECT t.state, t.relying_institution_id, t.link_only FROM credential_transfer_sessions t
		 WHERE t.transfer_session_id = $1 FOR SHARE`, req.TransferID).Scan(&transferState, &audience, &linkOnly)
	if errors.Is(err, pgx.ErrNoRows) {
		return fsm.NotFound("transfer %s does not exist", req.TransferID)
	}
	if err != nil {
		return fmt.Errorf("onboarding: read the transfer: %w", err)
	}
	if audience != req.InstitutionID {
		// Another institution's delivery is not found, not refused: a relier
		// learns nothing about transfers that are not its own.
		return fsm.NotFound("transfer %s does not exist", req.TransferID)
	}
	if transferState != "DELIVERED" {
		return fsm.PreconditionFailed(ReasonTransferNotDelivered,
			"this transfer is %s; reuse onboarding needs a delivery the institution has collected", transferState)
	}
	if (req.Subtype == SubtypeLinkOnly) != linkOnly {
		// A link-only session links what a link-only presentation delivered, and
		// a claims session onboards on claims. Crossing them would either link on
		// claims nobody asked to link, or onboard a customer on a presentation
		// that disclosed nothing.
		return fsm.PreconditionFailed(ReasonSubtypeMismatch,
			"a %s session cannot onboard on that delivery", req.Subtype)
	}
	if req.BlockID == nil {
		return nil
	}
	var blockState string
	if err := tx.QueryRow(ctx, `
		SELECT state FROM identity_blocks WHERE block_id = $1 AND institution_id = $2 FOR SHARE`,
		*req.BlockID, req.InstitutionID).Scan(&blockState); err != nil || blockState != "ACTIVE" {
		return fsm.PreconditionFailed(ReasonBlockNotLinkable,
			"a link-only session links this institution's own ACTIVE block")
	}
	return nil
}

// reuseInsertError turns the database's own guards into refusals a caller can
// act on: one live reuse session per delivery, and a delivery that exists.
func reuseInsertError(err error) error {
	switch {
	case strings.Contains(err.Error(), "verification_sessions_one_reuse_per_transfer"):
		return fsm.PreconditionFailed(ReasonAlreadyOnboarded, "another session has already onboarded on this delivery")
	case strings.Contains(err.Error(), "verification_sessions_transfer_fkey"):
		return fsm.NotFound("that transfer does not exist")
	}
	return fmt.Errorf("onboarding: insert reuse session: %w", err)
}

// reuseChecks are the reuse stage's check types: the intake, and whatever else
// the relier's policy runs on its own account.
var reuseChecks = []verification.EvidenceType{
	verification.EvidenceCredentialReuse, verification.EvidenceSanctionsScreening,
}

// startReuseStage schedules the intake on the session's delivery, and the
// screening the policy asks for beside it.
func (o *Orchestrator) startReuseStage(ctx context.Context, s session) (Step, error) {
	_, pctx, err := o.policyContext(s)
	if err != nil {
		return Step{}, err
	}
	if s.transferID == nil {
		return Step{}, errors.New("onboarding: a reuse session names no delivery")
	}
	for _, t := range reuseChecks {
		if !slices.Contains(pctx.RequiredChecks, t) && !slices.Contains(pctx.OptionalChecks, t) {
			continue
		}
		subject := s.transferID.String()
		if t == verification.EvidenceSanctionsScreening {
			subject = s.id.String()
		}
		if err := o.schedule(ctx, s, pctx, t, subject); err != nil {
			return Step{}, err
		}
	}
	return o.simple(ctx, s, verification.TriggerStartReuse, o.service())
}
