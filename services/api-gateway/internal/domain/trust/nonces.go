package trust

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// NonceState is a registry nonce's lifecycle (§30.21).
type NonceState string

// Nonce states.
const (
	NonceIssued   NonceState = "ISSUED"
	NonceRedeemed NonceState = "REDEEMED"
	NonceExpired  NonceState = "EXPIRED"
	NonceRevoked  NonceState = "REVOKED"
)

// Nonce triggers.
const (
	TriggerIssueNonce  fsm.Trigger = "issue_nonce"
	TriggerRedeemNonce fsm.Trigger = "redeem_nonce"
	TriggerExpireNonce fsm.Trigger = "expire_nonce"
	TriggerRevokeNonce fsm.Trigger = "revoke_nonce"
)

// NonceMachine implements docs/phase-1/10-state-machines.md §30.21 for registry
// nonces: a challenge a new key signs once to prove its holder has it.
var NonceMachine = fsm.MustNew(fsm.Definition[NonceState]{
	Name: "registry_nonce",
	Doc:  "docs/phase-1/10-state-machines.md §30.21",
	States: []fsm.StateSpec[NonceState]{
		{State: NonceIssued, Kind: fsm.KindInitial, Doc: "Usable once until expires_at"},
		{State: NonceRedeemed, Kind: fsm.KindTerminal, Doc: "Used by a proof of possession"},
		{State: NonceExpired, Kind: fsm.KindTerminal, Doc: "Not used in time"},
		{State: NonceRevoked, Kind: fsm.KindTerminal, Doc: "Cancelled with its registration"},
	},
	Transitions: []fsm.Transition[NonceState]{
		{Trigger: TriggerIssueNonce, To: NonceIssued, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "TokenIssued", Audit: "TOKEN_ISSUED"},
		{Trigger: TriggerRedeemNonce, From: []NonceState{NonceIssued}, To: NonceRedeemed, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "TokenRedeemed", Audit: "TOKEN_REDEEMED"},
		{Trigger: TriggerExpireNonce, From: []NonceState{NonceIssued}, To: NonceExpired, Actors: []fsm.ActorKind{fsm.ActorService},
			Event: "TokenExpired", Audit: "TOKEN_EXPIRED"},
		{Trigger: TriggerRevokeNonce, From: []NonceState{NonceIssued}, To: NonceRevoked, Actors: []fsm.ActorKind{fsm.ActorService, fsm.ActorGovernance},
			Event: "TokenRevoked", Audit: "TOKEN_REVOKED"},
	},
})

func init() {
	fsm.Register("registry_nonces", "state", NonceMachine)
}

// Nonce purposes.
const (
	NoncePurposeAdminPoP        = "INSTITUTION_ADMIN_POP"
	NoncePurposeKeyRegistration = "KEY_REGISTRATION"
)

// NonceTTL is how long a registry nonce may be used.
const NonceTTL = 24 * time.Hour

// Reason codes for nonce refusals. A used, expired or foreign nonce all look
// the same to the caller.
const ReasonNonceNotUsable = "REGISTRY_NONCE_NOT_USABLE"

func hashNonce(nonce string) []byte {
	sum := sha256.Sum256([]byte(nonce))
	return sum[:]
}

// issueNonceIn creates a nonce inside a unit and returns it, once.
func (l *Log) issueNonceIn(ctx context.Context, u *applier.Unit, institutionID uuid.UUID, purpose, commandID string) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("trust: read entropy for a nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	var expires time.Time
	id := uuid.Must(uuid.NewV7())
	res, err := applier.CreateIn(ctx, u, applier.Creation[NonceState]{
		Machine: NonceMachine, Table: "registry_nonces", IDColumn: "nonce_id",
		ID: id, TenantID: l.tenantID,
		Command: applier.Command{Trigger: TriggerIssueNonce, Actor: l.service(), CommandID: commandID,
			Payload: map[string]any{"institution_id": institutionID.String(), "purpose": purpose}},
		Insert: func(ctx context.Context, tx pgx.Tx, state NonceState) error {
			return tx.QueryRow(ctx, `
				INSERT INTO registry_nonces (nonce_id, tenant_id, registry_id, institution_id, purpose, nonce_hash, state, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7, now() + make_interval(secs => $8))
				RETURNING expires_at`,
				id, l.tenantID, l.registryID, institutionID, purpose, hashNonce(nonce), string(state),
				NonceTTL.Seconds()).Scan(&expires)
		},
	})
	if err != nil {
		return "", time.Time{}, err
	}
	// Only the nonce's hash is stored, so a replayed command cannot be given
	// its nonce again — and must not be handed a fresh one that was never kept.
	if res.Replayed {
		return "", time.Time{}, fsm.PreconditionFailed(ReasonNonceNotUsable, "this command's nonce was already issued, and is returned only once")
	}
	return nonce, expires, nil
}

// findNonce locates an issued nonce for an institution and purpose. Anything
// else — unknown, used, expired, another institution's — is the same refusal.
func findNonce(ctx context.Context, db DB, nonce string, institutionID uuid.UUID, purpose string) (uuid.UUID, error) {
	var (
		id      uuid.UUID
		state   string
		expired bool
		owner   uuid.UUID
		p       string
	)
	err := db.QueryRow(ctx, `
		SELECT nonce_id, state, expires_at <= now(), institution_id, purpose FROM registry_nonces WHERE nonce_hash = $1`,
		hashNonce(nonce)).Scan(&id, &state, &expired, &owner, &p)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (state != string(NonceIssued) || expired || owner != institutionID || p != purpose)) {
		return uuid.Nil, fsm.PreconditionFailed(ReasonNonceNotUsable, "the registry nonce is not usable")
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("trust: read nonce: %w", err)
	}
	return id, nil
}

// nonceLock is the row a redeeming unit locks.
func (l *Log) nonceLock(id uuid.UUID) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{AggregateType: NonceMachine.Name(), TenantID: l.tenantID, ID: id},
		Table: "registry_nonces", IDColumn: "nonce_id"}
}

func (l *Log) redeemNonceIn(ctx context.Context, u *applier.Unit, id uuid.UUID, commandID string) error {
	_, err := applier.ApplyIn(ctx, u, applier.Change[NonceState]{
		Machine: NonceMachine, Table: "registry_nonces", IDColumn: "nonce_id", ID: id, TenantID: l.tenantID,
		Columns: map[string]any{"redeemed_at": applier.Now},
		Guard: func(ctx context.Context, tx pgx.Tx, _ applier.Snapshot[NonceState]) error {
			var expired bool
			if err := tx.QueryRow(ctx, `SELECT expires_at <= now() FROM registry_nonces WHERE nonce_id = $1`, id).Scan(&expired); err != nil {
				return err
			}
			if expired {
				return fsm.PreconditionFailed(ReasonNonceNotUsable, "the registry nonce is not usable")
			}
			return nil
		},
		Command: applier.Command{Trigger: TriggerRedeemNonce, Actor: l.service(), CommandID: commandID},
	})
	return err
}

func (l *Log) service() applier.Actor { return applier.Actor{Kind: fsm.ActorService, ID: l.actorID} }
