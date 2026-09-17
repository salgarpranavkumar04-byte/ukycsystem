package consent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is what the service reads with outside a unit.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Revocation reasons (§30.15).
const (
	ReasonHolderRevoked    = "HOLDER_REVOKED"
	ReasonSessionCancelled = "SESSION_CANCELLED"
	ReasonSessionFailed    = "SESSION_FAILED"
)

// Precondition reason codes.
const (
	ReasonSessionEnded     = "SESSION_ENDED"
	ReasonNotConsumable    = "CONSENT_NOT_CONSUMABLE"
	ReasonConsentExpired   = "CONSENT_EXPIRED"
	ReasonNotYetExpired    = "CONSENT_NOT_YET_EXPIRED"
	ReasonUnknownType      = "CONSENT_TYPE_UNKNOWN"
	ReasonRevocationReason = "REVOCATION_REASON_UNKNOWN"
)

// Change describes a consent transition to what depends on the consent.
type Change struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	ConsentID     uuid.UUID
	Type          Type
	Trigger       fsm.Trigger
	To            State
	Reason        string
	CommandID     string
}

// Dependent is something a consent permits, which must end when it does.
// Phase 1A has one: the holder biometric reference.
type Dependent interface {
	Name() string
	Locks(ctx context.Context, tx pgx.Tx, tenantID, consentID uuid.UUID) ([]applier.LockRef, error)
	Apply(ctx context.Context, u *applier.Unit, c Change) error
}

// Consents records and ends onboarding consents.
type Consents struct {
	app        *applier.Applier
	db         DB
	actorID    string
	dependents []Dependent
}

// NewConsents builds the service.
func NewConsents(app *applier.Applier, db DB, actorID string, dependents ...Dependent) (*Consents, error) {
	if app == nil || db == nil {
		return nil, errors.New("consent: consents need an applier and a database")
	}
	if strings.TrimSpace(actorID) == "" {
		return nil, errors.New("consent: consents need a service identity")
	}
	return &Consents{app: app, db: db, actorID: actorID, dependents: dependents}, nil
}

// GrantRequest records consent the institution collected in its own channel.
type GrantRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	Type          Type
	// TextVersion identifies the consent text the holder was shown.
	TextVersion string
	// Principal is the institution principal recording the consent.
	Principal  string
	ValidUntil time.Time
	CommandID  string
}

// Grant records an onboarding consent. One consent of each type per session; a
// repeat for the same session and type returns the existing consent while it
// still stands.
func (c *Consents) Grant(ctx context.Context, req GrantRequest) (uuid.UUID, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.SessionID == uuid.Nil || req.CommandID == "":
		return uuid.Nil, errors.New("consent: a grant needs a tenant, institution, session and command")
	case !slices.Contains(Types(), req.Type):
		return uuid.Nil, fsm.PreconditionFailed(ReasonUnknownType, "consent type %q is not an onboarding consent", req.Type)
	case strings.TrimSpace(req.TextVersion) == "" || strings.TrimSpace(req.Principal) == "":
		return uuid.Nil, errors.New("consent: a grant names the consent text shown and the principal recording it")
	case req.ValidUntil.IsZero():
		return uuid.Nil, errors.New("consent: a grant needs a validity end")
	}

	if existing, state, err := c.forSession(ctx, req.TenantID, req.SessionID, req.Type); err != nil {
		return uuid.Nil, err
	} else if existing != uuid.Nil {
		if state != StateGranted {
			return uuid.Nil, fsm.Conflict("the session's %s consent is %s; it cannot be granted again", req.Type, state)
		}
		return existing, nil
	}

	id := uuid.Must(uuid.NewV7())
	var created uuid.UUID
	err := c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		res, err := applier.CreateIn(ctx, u, applier.Creation[State]{
			Machine: Machine, Table: "consents", IDColumn: "consent_id",
			ID: id, TenantID: req.TenantID, InstitutionID: &req.InstitutionID,
			Command: applier.Command{
				Trigger: TriggerGrant, Actor: applier.Actor{Kind: fsm.ActorInstitution, ID: req.Principal},
				CommandID: req.CommandID,
				Payload: map[string]any{
					"session_id": req.SessionID.String(), "consent_type": string(req.Type),
					"consent_text_version": req.TextVersion,
				},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state State) error {
				var (
					sessionState string
					institution  uuid.UUID
				)
				err := tx.QueryRow(ctx, `SELECT state, institution_id FROM verification_sessions WHERE session_id = $1 AND tenant_id = $2`,
					req.SessionID, req.TenantID).Scan(&sessionState, &institution)
				if errors.Is(err, pgx.ErrNoRows) || (err == nil && institution != req.InstitutionID) {
					return fsm.NotFound("session %s does not exist for this institution", req.SessionID)
				}
				if err != nil {
					return fmt.Errorf("consent: read session: %w", err)
				}
				if verification.Machine.IsTerminal(verification.State(sessionState)) {
					return fsm.PreconditionFailed(ReasonSessionEnded, "session %s is %s; consent is recorded for a session in progress", req.SessionID, sessionState)
				}
				_, err = tx.Exec(ctx, `
					INSERT INTO consents (consent_id, tenant_id, institution_id, session_id, consent_type,
						consent_text_version, granted_by, valid_until, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					id, req.TenantID, req.InstitutionID, req.SessionID, string(req.Type), req.TextVersion,
					req.Principal, req.ValidUntil, string(state))
				if err != nil {
					return fmt.Errorf("consent: insert: %w", err)
				}
				return nil
			},
		})
		created = res.AggregateID
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "consents_session_type_unique" {
		existing, _, lookupErr := c.forSession(ctx, req.TenantID, req.SessionID, req.Type)
		if lookupErr == nil && existing != uuid.Nil {
			return existing, nil
		}
	}
	if err != nil {
		return uuid.Nil, err
	}
	return created, nil
}

// Consume marks a single-use consent used by the check it permitted.
func (c *Consents) Consume(ctx context.Context, tenantID, consentID, consumer uuid.UUID, commandID string) error {
	_, err := applier.Apply(ctx, c.app, applier.Change[State]{
		Machine: Machine, Table: "consents", IDColumn: "consent_id", ID: consentID, TenantID: tenantID,
		Columns: map[string]any{"consumed_by": consumer, "consumed_at": applier.Now},
		Guard: func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
			var (
				typ  string
				live bool
			)
			if err := tx.QueryRow(ctx, `SELECT consent_type, valid_until >= now() FROM consents WHERE consent_id = $1`, consentID).Scan(&typ, &live); err != nil {
				return fmt.Errorf("consent: read consent: %w", err)
			}
			if !Type(typ).Consumable() {
				return fsm.PreconditionFailed(ReasonNotConsumable, "a %s consent is not used up by a check", typ)
			}
			if !live {
				return fsm.PreconditionFailed(ReasonConsentExpired, "consent %s has passed its validity", consentID)
			}
			return nil
		},
		Command: applier.Command{
			Trigger: TriggerConsume, Actor: applier.Actor{Kind: fsm.ActorService, ID: c.actorID}, CommandID: commandID,
			Payload: map[string]any{"consumed_by": consumer.String()},
		},
	})
	return err
}

// RevokeRequest ends a consent before use.
type RevokeRequest struct {
	TenantID  uuid.UUID
	ConsentID uuid.UUID
	// Actor is the institution principal relaying the holder's revocation, or
	// the orchestrator ending a failed or cancelled session.
	Actor     applier.Actor
	Reason    string
	CommandID string
}

// Revoke ends a consent and everything it permitted, in one unit.
func (c *Consents) Revoke(ctx context.Context, req RevokeRequest) error {
	if !slices.Contains([]string{ReasonHolderRevoked, ReasonSessionCancelled, ReasonSessionFailed}, req.Reason) {
		return fsm.PreconditionFailed(ReasonRevocationReason, "revocation reason %q is not one of the §30.15 reasons", req.Reason)
	}
	return c.end(ctx, req.TenantID, req.ConsentID, TriggerRevoke, req.Actor, req.Reason, req.CommandID,
		map[string]any{"revoked_at": applier.Now, "revocation_reason": req.Reason}, nil)
}

// Expire ends a consent whose validity has passed.
func (c *Consents) Expire(ctx context.Context, tenantID, consentID uuid.UUID, commandID string) error {
	guard := func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[State]) error {
		var elapsed bool
		if err := tx.QueryRow(ctx, `SELECT now() > valid_until FROM consents WHERE consent_id = $1`, consentID).Scan(&elapsed); err != nil {
			return fmt.Errorf("consent: read validity: %w", err)
		}
		if !elapsed {
			return fsm.PreconditionFailed(ReasonNotYetExpired, "consent %s is still valid", consentID)
		}
		return nil
	}
	return c.end(ctx, tenantID, consentID, TriggerExpire, applier.Actor{Kind: fsm.ActorService, ID: c.actorID}, "",
		commandID, map[string]any{"expired_at": applier.Now}, guard)
}

func (c *Consents) end(ctx context.Context, tenantID, consentID uuid.UUID, trigger fsm.Trigger, actor applier.Actor, reason, commandID string,
	cols map[string]any, guard applier.Guard[State]) error {
	if tenantID == uuid.Nil || consentID == uuid.Nil || commandID == "" || strings.TrimSpace(actor.ID) == "" {
		return errors.New("consent: ending a consent needs a tenant, consent, actor and command")
	}
	return c.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{LockRef(tenantID, consentID)}
		for _, d := range c.dependents {
			more, err := d.Locks(ctx, u.Tx(), tenantID, consentID)
			if err != nil {
				return fmt.Errorf("consent: %s locks: %w", d.Name(), err)
			}
			refs = append(refs, more...)
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}

		var (
			institutionID, sessionID uuid.UUID
			typ                      string
		)
		if err := u.Tx().QueryRow(ctx, `SELECT institution_id, session_id, consent_type FROM consents WHERE consent_id = $1`, consentID).
			Scan(&institutionID, &sessionID, &typ); err != nil {
			return fmt.Errorf("consent: read consent: %w", err)
		}

		var reasons []string
		if reason != "" {
			reasons = []string{reason}
		}
		res, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "consents", IDColumn: "consent_id",
			ID: consentID, TenantID: tenantID, InstitutionID: &institutionID,
			Columns: cols, Guard: guard,
			Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: commandID, ReasonCodes: reasons},
		})
		if err != nil || res.Replayed {
			return err
		}
		change := Change{
			TenantID: tenantID, InstitutionID: institutionID, SessionID: sessionID, ConsentID: consentID,
			Type: Type(typ), Trigger: trigger, To: res.To, Reason: reason, CommandID: commandID,
		}
		for _, d := range c.dependents {
			if err := d.Apply(ctx, u, change); err != nil {
				return fmt.Errorf("consent: cascade to %s: %w", d.Name(), err)
			}
		}
		return nil
	})
}

// LockRef names a consent for Unit.Lock.
func LockRef(tenantID, consentID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: Machine.Name(), ID: consentID},
		Table: "consents", IDColumn: "consent_id",
	}
}

func (c *Consents) forSession(ctx context.Context, tenantID, sessionID uuid.UUID, typ Type) (uuid.UUID, State, error) {
	var (
		id    uuid.UUID
		state string
	)
	err := c.db.QueryRow(ctx, `
		SELECT consent_id, state FROM consents WHERE tenant_id = $1 AND session_id = $2 AND consent_type = $3`,
		tenantID, sessionID, string(typ)).Scan(&id, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", nil
	}
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("consent: look up session consent: %w", err)
	}
	return id, State(state), nil
}
