package kycchange

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/domain/onboarding"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The issuer's half of a change (§C, §D): what an institution records about its
// own customer, and how far it gets on its own.
//
// A change is not an edit. Nothing it does rewrites a record: it appends a
// block version, and — from batch 3 — issues a successor credential. What was
// true before stays exactly as it was written, which is what lets an auditor
// read a customer's history years later and see what each decision was made on.

// changeType is the shape a change type has, and the shape the database's own
// CHECK requires.
var changeType = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// changeReason is the shape a refusal's reason code has.
var changeReason = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// The sources a change may come from (§D.2's first row).
const (
	SourceCustomerRequest = "CUSTOMER_REQUEST"
	SourceRefreshDiff     = "CDD_REFRESH_DIFFERENCE"
	SourceSourceRevoked   = "SOURCE_REVOKED"
	SourceReviewerRouted  = "DUPLICATE_ROUTED_BY_REVIEWER"
	SourceUpstreamUpdate  = "UPSTREAM_CREDENTIAL_UPDATE"
)

// Sources lists them in the order the design gives.
var Sources = []string{SourceCustomerRequest, SourceRefreshDiff, SourceSourceRevoked,
	SourceReviewerRouted, SourceUpstreamUpdate}

// DB is what the change reads and writes with outside its own transactions.
// The only rows it writes here are the ones that say what it is replacing,
// which are not a transition of anything.
type DB interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Policies is the institution's current policy, which says what it will change.
type Policies interface {
	Current(institutionID uuid.UUID) (*policy.Policy, error)
}

// Sessions opens the change-scoped CDD refresh. It is the same session an
// institution opens itself: a change re-verifies through ordinary onboarding,
// under the same policy, with the same evidence and the same decision.
type Sessions interface {
	CreateSession(ctx context.Context, req onboarding.CreateRequest) (onboarding.Created, error)
}

// Changes records and drives an institution's KYC changes.
type Changes struct {
	app      *applier.Applier
	db       DB
	policies Policies
	sessions Sessions
	// reissuer requests a successor credential. A gateway that issues none has
	// none, and a change that needs one there ends as a failed re-issuance.
	reissuer Reissuer
	actorID  string
}

// NewChanges builds the service.
func NewChanges(app *applier.Applier, db DB, policies Policies, sessions Sessions, actorID string) (*Changes, error) {
	if app == nil || db == nil || policies == nil || sessions == nil {
		return nil, errors.New("kycchange: changes need an applier, a database, policies and sessions")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("kycchange: changes need a service identity")
	}
	return &Changes{app: app, db: db, policies: policies, sessions: sessions, actorID: actorID}, nil
}

func (c *Changes) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: c.actorID}
}

// LockRef locks a change.
func LockRef(tenantID, changeID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: changeID},
		Table: "kyc_changes", IDColumn: "change_id",
	}
}

// DetectRequest records that a customer's verified information has changed.
type DetectRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	// Source is where the change came from; ChangeType and Claims are what the
	// institution says it is. Claims are names, never values: a change record
	// says "the address changed", and the value lives only in the block.
	Source     string
	ChangeType string
	Claims     []string
	Principal  string
	CommandID  string
}

// Change is a change as the issuer reads it.
type Change struct {
	ChangeID      uuid.UUID
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	BlockID       uuid.UUID
	Seq           int
	Source        string
	ChangeType    string
	Claims        []string
	State         State
	Reason        string
	SessionID     *uuid.UUID
	VersionNo     *int
	ChangedClaims []string
	Material      bool
	Version       int
}

// Detect opens a change on an institution's own block (§D.2's first row). The
// block must be ACTIVE and have no open change: two changes to one customer at
// once would race to append a version, and the second would decide on what the
// first had not yet recorded.
func (c *Changes) Detect(ctx context.Context, req DetectRequest) (Change, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.BlockID == uuid.Nil:
		return Change{}, errors.New("kycchange: a change names its tenant, institution and block")
	case strings.TrimSpace(req.Principal) == "" || req.CommandID == "":
		return Change{}, errors.New("kycchange: a change names who asked for it and its command")
	case !slices.Contains(Sources, req.Source):
		return Change{}, fmt.Errorf("kycchange: %q is not a change source", req.Source)
	case !changeType.MatchString(req.ChangeType):
		return Change{}, fsm.PreconditionFailed(ReasonChangeNotAllowed, "a change names its type")
	case len(req.Claims) == 0:
		return Change{}, fsm.PreconditionFailed(ReasonNoClaimsNamed, "a change names the claims it changes")
	}
	pol, err := c.policies.Current(req.InstitutionID)
	if err != nil {
		return Change{}, err
	}
	claims := slices.Clone(req.Claims)
	slices.Sort(claims)
	claims = slices.Compact(claims)

	id := uuid.Must(uuid.NewV7())
	var seq int
	err = c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		// The block's lock orders the whole change: `change_seq` is read and
		// written under it, so two requests cannot take the same place.
		if err := u.Lock(ctx, identityblock.LockRef(req.TenantID, req.BlockID)); err != nil {
			return err
		}
		res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
			Machine: Machine, Table: "kyc_changes", IDColumn: "change_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: TriggerDetect, Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal},
				CommandID: req.CommandID, PolicyVersion: pol.Version(),
				Payload: map[string]any{"block_id": req.BlockID.String(), "source": req.Source,
					"change_type": req.ChangeType, "requested_claims": claims},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				var blockState string
				err := tx.QueryRow(ctx, `
					SELECT state FROM identity_blocks WHERE block_id = $1 AND tenant_id = $2 AND institution_id = $3`,
					req.BlockID, req.TenantID, req.InstitutionID).Scan(&blockState)
				if errors.Is(err, pgx.ErrNoRows) {
					return fsm.NotFound("identity block %s does not exist", req.BlockID)
				}
				if err != nil {
					return fmt.Errorf("kycchange: read the block: %w", err)
				}
				if blockState != string(identityblock.StateActive) {
					return fsm.PreconditionFailed(ReasonBlockNotActive,
						"a change needs an ACTIVE block; this one is %s", blockState)
				}
				if err := tx.QueryRow(ctx, `
					SELECT coalesce(max(change_seq), 0) + 1 FROM kyc_changes WHERE block_id = $1`,
					req.BlockID).Scan(&seq); err != nil {
					return fmt.Errorf("kycchange: read the block's changes: %w", err)
				}
				_, err = tx.Exec(ctx, `
					INSERT INTO kyc_changes (change_id, tenant_id, institution_id, block_id, change_seq, source,
						change_type, requested_claims, state, created_by)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					id, req.TenantID, req.InstitutionID, req.BlockID, seq, req.Source, req.ChangeType,
					claims, string(state), req.Principal)
				if isUnique(err, "kyc_changes_one_open_per_block") {
					return fsm.ConflictBecause(ReasonChangeInProgress, "this block already has an open change")
				}
				if err != nil {
					return fmt.Errorf("kycchange: insert change: %w", err)
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
		id = res.AggregateID
		return nil
	})
	if err != nil {
		return Change{}, err
	}
	return c.Read(ctx, req.TenantID, id)
}

// Read is a change as its institution sees it: the issuer's states only. What
// the platform does with the hand-off afterwards is not on this record and has
// no route that would show it (§A.2 rule 5).
func (c *Changes) Read(ctx context.Context, tenantID, changeID uuid.UUID) (Change, error) {
	ch, err := read(ctx, c.db, tenantID, changeID)
	if err != nil {
		return Change{}, err
	}
	return ch, nil
}

func read(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, tenantID, changeID uuid.UUID) (Change, error) {
	ch := Change{ChangeID: changeID, TenantID: tenantID}
	var reason *string
	err := q.QueryRow(ctx, `
		SELECT institution_id, block_id, change_seq, source, change_type, requested_claims, state, reason_code,
		       session_id, block_version_no, changed_claims, material_change, version
		  FROM kyc_changes WHERE change_id = $1 AND tenant_id = $2`, changeID, tenantID).
		Scan(&ch.InstitutionID, &ch.BlockID, &ch.Seq, &ch.Source, &ch.ChangeType, &ch.Claims, &ch.State, &reason,
			&ch.SessionID, &ch.VersionNo, &ch.ChangedClaims, &ch.Material, &ch.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Change{}, fsm.NotFound("change %s does not exist", changeID)
	}
	if err != nil {
		return Change{}, fmt.Errorf("kycchange: read change: %w", err)
	}
	if reason != nil {
		ch.Reason = *reason
	}
	return ch, nil
}

func isUnique(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
