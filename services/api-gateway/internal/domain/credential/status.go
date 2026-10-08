package credential

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/identityblock"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Credential status (08 §25; 10 §30.13). The append-only status events are the
// source of truth; the credentials.state column projects them. Every change is
// an event, the projection and — for what a status list shows — the list
// marked for publication, in one unit.

// Status reasons (08 §25.5).
const (
	ReasonInvestigation          = "INVESTIGATION"
	ReasonHolderRequest          = "HOLDER_REQUEST"
	ReasonBlockSuspended         = "BLOCK_SUSPENDED"
	ReasonBlockReinstated        = "BLOCK_REINSTATED"
	ReasonIssuerRevoked          = "ISSUER_REVOKED"
	ReasonMaterialChange         = "MATERIAL_CHANGE"
	ReasonBlockRevoked           = "BLOCK_REVOKED"
	ReasonKeyCompromiseReissued  = "KEY_COMPROMISE_REISSUED"
	ReasonHolderReferenceRevoked = "HOLDER_REFERENCE_REVOKED"
	ReasonAdministrative         = "ADMINISTRATIVE"
	ReasonValidityElapsed        = "VALIDITY_ELAPSED"
	// ReasonLiveCredentials refuses to archive a block whose credentials are
	// still live.
	ReasonLiveCredentials = "ACTIVE_CREDENTIALS_REMAIN"
	// ReasonInvalidStatusReason refuses a reason the vocabulary does not have
	// for the change asked, or one only a cascade may give.
	ReasonInvalidStatusReason = "STATUS_REASON_INVALID"
)

// What an issuer may give as its own reason; the block's reasons are given by
// the block's cascade alone.
var (
	issuerSuspendReasons = []string{ReasonInvestigation, ReasonHolderRequest}
	issuerRevokeReasons  = []string{ReasonIssuerRevoked, ReasonKeyCompromiseReissued, ReasonHolderReferenceRevoked, ReasonAdministrative}
	reasonCode           = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
)

// Statuses changes credentials' status.
type Statuses struct {
	app     *applier.Applier
	db      DB
	actorID string
}

// NewStatuses builds the status service.
func NewStatuses(app *applier.Applier, db DB, actorID string) (*Statuses, error) {
	if app == nil || db == nil || strings.TrimSpace(actorID) == "" {
		return nil, errors.New("credential: statuses need an applier, a database and a service identity")
	}
	return &Statuses{app: app, db: db, actorID: actorID}, nil
}

// StatusRequest is an issuer changing one of its credentials' status.
type StatusRequest struct {
	TenantID     uuid.UUID
	CredentialID uuid.UUID
	ReasonCode   string
	Actor        applier.Actor
	CommandID    string
}

func (r StatusRequest) validate(allowed []string) error {
	switch {
	case r.TenantID == uuid.Nil || r.CredentialID == uuid.Nil || strings.TrimSpace(r.CommandID) == "" || r.Actor.ID == "":
		return errors.New("credential: a status change names its tenant, credential, actor and command")
	case !reasonCode.MatchString(r.ReasonCode) || (allowed != nil && !slices.Contains(allowed, r.ReasonCode)):
		return fsm.PreconditionFailed(ReasonInvalidStatusReason, "%q is not a reason for this change", r.ReasonCode)
	}
	return nil
}

// Suspend makes an ACTIVE credential temporarily unpresentable.
func (st *Statuses) Suspend(ctx context.Context, req StatusRequest) error {
	if err := req.validate(issuerSuspendReasons); err != nil {
		return err
	}
	return st.inUnit(ctx, req, func(ctx context.Context, u *applier.Unit, c credentialRow) error {
		return changeIn(ctx, u, c, TriggerSuspend, string(StateSuspended), req.ReasonCode, req.Actor, req.CommandID, nil)
	})
}

// Reinstate returns a SUSPENDED credential to ACTIVE, if it is still within
// its validity and its block is ACTIVE; past its validity it becomes EXPIRED
// instead (§30.13). It returns the state the credential is left in.
func (st *Statuses) Reinstate(ctx context.Context, req StatusRequest) (State, error) {
	if err := req.validate(nil); err != nil {
		return "", err
	}
	var to State
	err := st.inUnit(ctx, req, func(ctx context.Context, u *applier.Unit, c credentialRow) error {
		// A credential not SUSPENDED is refused by the machine below.
		if c.state == StateSuspended && c.blockState != string(identityblock.StateActive) {
			return fsm.PreconditionFailed(ReasonBlockNotActive, "the credential's block is %s", c.blockState)
		}
		if c.state == StateSuspended && c.expired {
			// Expiry is time's, recorded by the service, whoever asked.
			to = StateExpired
			return changeIn(ctx, u, c, TriggerExpire, string(StateExpired), ReasonValidityElapsed,
				applier.Actor{Kind: fsm.ActorService, ID: st.actorID}, req.CommandID, map[string]any{"suspension_id": nil})
		}
		to = StateActive
		return changeIn(ctx, u, c, TriggerReinstate, "REINSTATED", req.ReasonCode, req.Actor, req.CommandID,
			map[string]any{"suspension_id": nil})
	})
	return to, err
}

// Revoke makes a credential permanently unpresentable.
func (st *Statuses) Revoke(ctx context.Context, req StatusRequest) error {
	if err := req.validate(issuerRevokeReasons); err != nil {
		return err
	}
	return st.inUnit(ctx, req, func(ctx context.Context, u *applier.Unit, c credentialRow) error {
		return changeIn(ctx, u, c, TriggerRevoke, string(StateRevoked), req.ReasonCode, req.Actor, req.CommandID,
			map[string]any{"suspension_id": nil})
	})
}

// ExpireDue records the expiry of credentials past valid_until. Time already
// enforces it; the event informs, and a status list does not change for it.
func (st *Statuses) ExpireDue(ctx context.Context, tenants []uuid.UUID, limit int) (int, error) {
	var tenantFilter any
	if len(tenants) > 0 {
		tenantFilter = tenants
	}
	rows, err := st.db.Query(ctx, `
		SELECT tenant_id, credential_id FROM credentials
		 WHERE state IN ('ACTIVE', 'SUSPENDED') AND valid_until <= now()
		   AND ($1::uuid[] IS NULL OR tenant_id = ANY($1::uuid[]))
		 ORDER BY valid_until LIMIT $2`, tenantFilter, limit)
	if err != nil {
		return 0, fmt.Errorf("credential: find expired credentials: %w", err)
	}
	type due struct{ tenant, id uuid.UUID }
	var found []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.tenant, &d.id); err != nil {
			rows.Close()
			return 0, err
		}
		found = append(found, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	actor := applier.Actor{Kind: fsm.ActorService, ID: st.actorID}
	n := 0
	var failed error
	for _, d := range found {
		req := StatusRequest{TenantID: d.tenant, CredentialID: d.id, Actor: actor, CommandID: "expire:" + d.id.String()}
		err := st.inUnit(ctx, req, func(ctx context.Context, u *applier.Unit, c credentialRow) error {
			if !c.expired || (c.state != StateActive && c.state != StateSuspended) {
				return nil
			}
			return changeIn(ctx, u, c, TriggerExpire, string(StateExpired), ReasonValidityElapsed, actor, req.CommandID,
				map[string]any{"suspension_id": nil})
		})
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		n++
	}
	return n, failed
}

// credentialRow is what a status change reads under the credential's lock.
type credentialRow struct {
	id, tenant   uuid.UUID
	state        State
	listID       string
	expired      bool
	blockState   string
	suspensionID *uuid.UUID
}

func (st *Statuses) inUnit(ctx context.Context, req StatusRequest, fn func(context.Context, *applier.Unit, credentialRow) error) error {
	return st.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, credentialLock(req.TenantID, req.CredentialID)); err != nil {
			return err
		}
		c, err := readCredentialRow(ctx, u.Tx(), req.TenantID, req.CredentialID)
		if err != nil {
			return err
		}
		return fn(ctx, u, c)
	})
}

func readCredentialRow(ctx context.Context, tx pgx.Tx, tenantID, credentialID uuid.UUID) (credentialRow, error) {
	c := credentialRow{id: credentialID, tenant: tenantID}
	var state string
	err := tx.QueryRow(ctx, `
		SELECT c.state, c.status_list_id, c.valid_until <= now(), b.state, c.suspension_id
		  FROM credentials c JOIN identity_blocks b ON b.block_id = c.block_id
		 WHERE c.credential_id = $1 AND c.tenant_id = $2`, credentialID, tenantID).Scan(&state, &c.listID, &c.expired, &c.blockState, &c.suspensionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return credentialRow{}, fsm.NotFound("credential %s does not exist", credentialID)
	}
	if err != nil {
		return credentialRow{}, fmt.Errorf("credential: read credential: %w", err)
	}
	c.state = State(state)
	return c, nil
}

// changeIn moves a locked credential: its state, its status event and — for
// anything but expiry, which time enforces — its list marked for
// publication.
func changeIn(ctx context.Context, u *applier.Unit, c credentialRow, trigger fsm.Trigger, eventStatus, reason string,
	actor applier.Actor, commandID string, cols map[string]any) error {
	_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "credentials", IDColumn: "credential_id", ID: c.id, TenantID: c.tenant,
		Columns: cols,
		Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: commandID, ReasonCodes: []string{reason}},
		Effects: func(ctx context.Context, tx pgx.Tx, _ applier.Applied[State]) error {
			if err := statusEventIn(ctx, tx, c.tenant, c.id, eventStatus, reason, actor); err != nil {
				return err
			}
			if trigger == TriggerExpire {
				return nil
			}
			_, err := tx.Exec(ctx, `UPDATE status_lists SET dirty = true, publish_after = now() WHERE list_id = $1`, c.listID)
			return err
		},
	})
	return err
}
