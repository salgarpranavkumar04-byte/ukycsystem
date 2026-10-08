// Package holderdevice keeps a holder's device keys and the proofs they give
// (P2.4, ADR-020's DEVICE_KEY method).
//
// It is the storage and sequencing around `internal/devicekey`, which is the
// protocol adapter. The split is deliberate: the adapter can be checked on its
// own against a software authenticator, and this package can be checked
// against a database, and neither has to pretend to be the other.
//
// Everything here lives in the platform's own tenant. The holder channel is
// the platform's, and no institution has business reading which devices a
// person holds — least of all the issuer, which must not learn that a
// presentation happened at all.
package holderdevice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"ukyc/services/api-gateway/internal/devicekey"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// DB is the database this package needs.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Kinds of challenge. A registration challenge must not be answerable as a
// proof of an existing key: enrolling a device would otherwise be a way to
// pass a verification.
const (
	KindRegistration = "REGISTRATION"
	KindAssertion    = "ASSERTION"
)

// Reason codes.
const (
	ReasonNoChallenge      = "NO_DEVICE_CHALLENGE"
	ReasonChallengeExpired = "DEVICE_CHALLENGE_EXPIRED"
	ReasonWrongKind        = "DEVICE_CHALLENGE_WRONG_KIND"
	ReasonNoDeviceKey      = "NO_DEVICE_KEY_REGISTERED"
	ReasonAlreadyEnrolled  = "DEVICE_ALREADY_ENROLLED"
)

// Keys is the store.
type Keys struct {
	app      *applier.Applier
	db       DB
	adapter  *devicekey.Adapter
	platform uuid.UUID
	now      func() time.Time
}

// New builds the store.
//
// It takes the applier because a device key's enrolment and revocation are
// state changes like any other in this system: the transition, its event and
// its audit record are written in one transaction. A holder's device being
// revoked is exactly the kind of act someone will later need to account for.
func New(app *applier.Applier, db DB, adapter *devicekey.Adapter, platform uuid.UUID) (*Keys, error) {
	switch {
	case app == nil:
		return nil, errors.New("holderdevice: an applier is required; a device key's life is audited")
	case db == nil:
		return nil, errors.New("holderdevice: a database is required")
	case adapter == nil:
		return nil, errors.New("holderdevice: a device-key adapter is required")
	case platform == uuid.Nil:
		return nil, errors.New("holderdevice: the platform tenant is required")
	}
	return &Keys{app: app, db: db, adapter: adapter, platform: platform, now: time.Now}, nil
}

// service is the platform acting for the holder channel.
func (k *Keys) service() applier.Actor {
	return applier.Actor{Kind: fsm.ActorService, ID: "svc_holder_channel"}
}

// WithClock overrides the clock, for tests.
func (k *Keys) WithClock(now func() time.Time) *Keys {
	out := *k
	out.now = now
	return &out
}

// Registered is a key the platform holds for a lineage.
type Registered struct {
	DeviceKeyID uuid.UUID
	devicekey.Authenticator
}

// For lists the active keys registered for a credential lineage.
func (k *Keys) For(ctx context.Context, lineageID uuid.UUID) ([]Registered, error) {
	rows, err := k.db.Query(ctx, `
		SELECT device_key_id, credential_id, public_key, coalesce(aaguid, ''::bytea), sign_count,
		       user_verified, transports, registered_at
		  FROM holder_device_keys
		 WHERE tenant_id = $1 AND credential_lineage_id = $2 AND state = 'ACTIVE'
		 ORDER BY registered_at`, k.platform, lineageID)
	if err != nil {
		return nil, fmt.Errorf("holderdevice: list keys: %w", err)
	}
	defer rows.Close()
	var out []Registered
	for rows.Next() {
		var r Registered
		var count int64
		if err := rows.Scan(&r.DeviceKeyID, &r.CredentialID, &r.PublicKey, &r.AAGUID, &count,
			&r.UserVerified, &r.Transports, &r.RegisteredAt); err != nil {
			return nil, fmt.Errorf("holderdevice: read a key: %w", err)
		}
		r.SignCount = uint32(count)
		out = append(out, r)
	}
	return out, rows.Err()
}

// View is a key as the holder's own page shows it: that it exists, that the
// person was verified, and when. Never the key itself.
func (k *Keys) View(ctx context.Context, deviceKeyID uuid.UUID) (Registered, error) {
	var r Registered
	var count int64
	err := k.db.QueryRow(ctx, `
		SELECT device_key_id, credential_id, public_key, coalesce(aaguid, ''::bytea), sign_count,
		       user_verified, transports, registered_at
		  FROM holder_device_keys WHERE device_key_id = $1 AND tenant_id = $2`,
		deviceKeyID, k.platform).Scan(&r.DeviceKeyID, &r.CredentialID, &r.PublicKey, &r.AAGUID,
		&count, &r.UserVerified, &r.Transports, &r.RegisteredAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Registered{}, fsm.NotFound("device key %s does not exist", deviceKeyID)
	}
	if err != nil {
		return Registered{}, fmt.Errorf("holderdevice: read the key: %w", err)
	}
	r.SignCount = uint32(count)
	return r, nil
}

// authenticators is what the adapter takes.
func authenticators(rs []Registered) []devicekey.Authenticator {
	out := make([]devicekey.Authenticator, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Authenticator)
	}
	return out
}

// Offer starts enrolling a device for this transfer's credential lineage, and
// returns the options for the browser.
//
// The holder must already be verified by the means Phase 1 established — this
// is a *second* factor being added, not a way to become verified without one.
// That ordering is OD-25: a device key adds to the holder check, and does not
// replace it.
func (k *Keys) Offer(ctx context.Context, transferID, lineageID uuid.UUID, label string) ([]byte, error) {
	existing, err := k.For(ctx, lineageID)
	if err != nil {
		return nil, err
	}
	ch, err := k.adapter.BeginRegistration(lineageRef(lineageID), label, authenticators(existing))
	if err != nil {
		return nil, err
	}
	if err := k.store(ctx, transferID, KindRegistration, ch); err != nil {
		return nil, err
	}
	return ch.Options, nil
}

// Enrol finishes a registration and stores the key.
func (k *Keys) Enrol(ctx context.Context, transferID, lineageID uuid.UUID, response []byte) (uuid.UUID, error) {
	ch, challengeID, err := k.take(ctx, transferID, KindRegistration)
	if err != nil {
		return uuid.Nil, err
	}
	auth, err := k.adapter.FinishRegistration(ch, response)
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.Must(uuid.NewV7())
	err = k.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		_, err := applier.CreateIn(ctx, u, applier.Creation[KeyState]{
			Machine: KeyMachine, Table: "holder_device_keys", IDColumn: "device_key_id",
			ID: id, TenantID: k.platform,
			Command: applier.Command{
				Trigger: TriggerEnrol, Actor: k.service(),
				CommandID: "device:enrol:" + challengeID.String(),
				// Names no key material and no person: the lineage, and what
				// kind of device answered.
				Payload: map[string]any{
					"credential_lineage_id": lineageID.String(),
					"user_verified":         auth.UserVerified,
					"transports":            auth.Transports,
				},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state KeyState) error {
				tag, err := tx.Exec(ctx, `
					INSERT INTO holder_device_keys (device_key_id, tenant_id, credential_lineage_id,
						credential_id, public_key, aaguid, sign_count, user_verified, transports, state, version)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1)
					ON CONFLICT (credential_lineage_id, credential_id) DO NOTHING`,
					id, k.platform, lineageID, auth.CredentialID, auth.PublicKey, auth.AAGUID,
					int64(auth.SignCount), auth.UserVerified, auth.Transports, string(state))
				if err != nil {
					return fmt.Errorf("holderdevice: store the key: %w", err)
				}
				if tag.RowsAffected() == 0 {
					// The adapter excludes a registered device, so reaching
					// this means an older challenge was answered with a device
					// since enrolled.
					return fsm.PreconditionFailed(ReasonAlreadyEnrolled,
						"this device is already enrolled for this credential")
				}
				return nil
			},
		})
		return err
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// Proof is what a successful assertion established, for the caller to record.
type Proof struct {
	DeviceKeyID uuid.UUID
	// UserVerified says the device checked the person this time, not merely
	// that it was present.
	UserVerified bool
	// Binding is what the device signed over. A caller recording a receipt
	// must check it against the receipt it is about to write: a proof of
	// *something* is not a proof of this.
	Binding []byte
	At      time.Time
}

// Challenge asks a registered device to prove it is present. ErrNotRegistered
// from the adapter is not a failure: a holder who never enrolled a device is
// verified the way Phase 1 verified them, and the caller decides that.
func (k *Keys) Challenge(ctx context.Context, transferID, lineageID uuid.UUID) ([]byte, error) {
	registered, err := k.For(ctx, lineageID)
	if err != nil {
		return nil, err
	}
	if len(registered) == 0 {
		return nil, fsm.PreconditionFailed(ReasonNoDeviceKey, "this credential has no registered device")
	}
	ch, err := k.adapter.BeginAssertion(lineageRef(lineageID), authenticators(registered))
	if err != nil {
		return nil, err
	}
	if err := k.store(ctx, transferID, KindAssertion, ch); err != nil {
		return nil, err
	}
	return ch.Options, nil
}

// ChallengeFor asks the device to approve one particular presentation: the
// binding digest becomes the challenge it signs, so the proof cannot be moved
// to another presentation.
//
// This is the difference between a platform that records that something
// happened and a holder who approved it.
func (k *Keys) ChallengeFor(ctx context.Context, transferID, lineageID uuid.UUID, binding []byte) ([]byte, error) {
	registered, err := k.For(ctx, lineageID)
	if err != nil {
		return nil, err
	}
	if len(registered) == 0 {
		return nil, fsm.PreconditionFailed(ReasonNoDeviceKey, "this credential has no registered device")
	}
	ch, err := k.adapter.BeginAssertionBoundTo(lineageRef(lineageID), authenticators(registered), binding)
	if err != nil {
		return nil, err
	}
	if err := k.store(ctx, transferID, KindAssertion, ch); err != nil {
		return nil, err
	}
	return ch.Options, nil
}

// Prove checks an assertion and moves the stored counter forward.
func (k *Keys) Prove(ctx context.Context, transferID, lineageID uuid.UUID, response []byte) (Proof, error) {
	registered, err := k.For(ctx, lineageID)
	if err != nil {
		return Proof{}, err
	}
	if len(registered) == 0 {
		return Proof{}, fsm.PreconditionFailed(ReasonNoDeviceKey, "this credential has no registered device")
	}
	ch, _, err := k.take(ctx, transferID, KindAssertion)
	if err != nil {
		return Proof{}, err
	}
	assertion, err := k.adapter.FinishAssertion(ch, authenticators(registered), response)
	if err != nil {
		return Proof{}, err
	}

	var which uuid.UUID
	for _, r := range registered {
		if string(r.CredentialID) == string(assertion.CredentialID) {
			which = r.DeviceKeyID
		}
	}
	if which == uuid.Nil {
		return Proof{}, errors.New("holderdevice: the assertion names a key that is not registered here")
	}
	// The counter only moves forward. The guard is in the UPDATE rather than
	// in Go, so two assertions racing cannot both move it.
	tag, err := k.db.Exec(ctx, `
		UPDATE holder_device_keys
		   SET sign_count = $3, last_asserted_at = now(), version = version + 1, updated_at = now()
		 WHERE device_key_id = $1 AND tenant_id = $2 AND state = 'ACTIVE' AND sign_count < $3`,
		which, k.platform, int64(assertion.SignCount))
	if err != nil {
		return Proof{}, fmt.Errorf("holderdevice: move the counter: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// Either the counter did not advance — a replay the adapter's clone
		// check did not see because the stored value was already higher — or
		// the key was revoked between the two reads.
		return Proof{}, fsm.PreconditionFailed(ReasonChallengeExpired,
			"this proof does not advance the device's counter")
	}
	binding, err := ch.Bound()
	if err != nil {
		return Proof{}, err
	}
	return Proof{DeviceKeyID: which, UserVerified: assertion.UserVerified,
		Binding: binding, At: assertion.At}, nil
}

// Revoke ends a device key: a holder who lost a phone, or an institution
// acting on a report. The row stays, because what it once proved stays true.
// The command id is the caller's, as everywhere else in this system: it is
// what decides whether a second call is a retry of the same act — idempotent —
// or a new one, which a revoked key refuses.
func (k *Keys) Revoke(ctx context.Context, deviceKeyID uuid.UUID, reason string, actor applier.Actor,
	commandID string) error {
	switch {
	case reason == "":
		return errors.New("holderdevice: revoking a device key records why")
	case commandID == "":
		return errors.New("holderdevice: revoking a device key names its command")
	}
	return k.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, keyLock(k.platform, deviceKeyID)); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[KeyState]{
			Machine: KeyMachine, Table: "holder_device_keys", IDColumn: "device_key_id",
			ID: deviceKeyID, TenantID: k.platform,
			Columns: map[string]any{"revoked_at": applier.Now, "revocation_reason": reason},
			Command: applier.Command{
				Trigger: TriggerRevoke, Actor: actor, CommandID: commandID,
				ReasonCodes: []string{reason},
				Payload:     map[string]any{"reason_code": reason},
			},
		})
		return err
	})
}

// store writes a challenge, retiring any outstanding one of the same kind so a
// holder cannot answer the older of two after seeing the newer.
func (k *Keys) store(ctx context.Context, transferID uuid.UUID, kind string, ch devicekey.Challenge) error {
	previous, err := k.outstanding(ctx, transferID, kind)
	if err != nil {
		return err
	}
	id := uuid.Must(uuid.NewV7())
	return k.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if previous != uuid.Nil {
			if err := u.Lock(ctx, challengeLock(k.platform, previous)); err != nil {
				return err
			}
			if _, err := applier.ApplyIn(ctx, u, applier.Change[ChallengeState]{
				Machine: ChallengeMachine, Table: "holder_device_challenges", IDColumn: "challenge_id",
				ID: previous, TenantID: k.platform,
				Command: applier.Command{
					Trigger: TriggerSupersede, Actor: k.service(),
					CommandID:   "device:supersede:" + id.String(),
					ReasonCodes: []string{"SUPERSEDED_BY_A_NEWER_CHALLENGE"},
				},
			}); err != nil {
				return err
			}
		}
		_, err := applier.CreateIn(ctx, u, applier.Creation[ChallengeState]{
			Machine: ChallengeMachine, Table: "holder_device_challenges", IDColumn: "challenge_id",
			ID: id, TenantID: k.platform,
			Command: applier.Command{
				Trigger: TriggerIssue, Actor: k.service(), CommandID: "device:challenge:" + id.String(),
				Payload: map[string]any{"kind": kind, "transfer_session_id": transferID.String()},
			},
			Insert: func(ctx context.Context, tx pgx.Tx, state ChallengeState) error {
				// The server-side half is stored here and never given to the
				// browser: a challenge the browser could choose is no challenge.
				_, err := tx.Exec(ctx, `
					INSERT INTO holder_device_challenges (challenge_id, tenant_id, transfer_session_id,
						kind, session_blob, state, respond_by, version)
					VALUES ($1,$2,$3,$4,$5,$6,$7,1)`,
					id, k.platform, transferID, kind, ch.Session, string(state), ch.ExpiresAt)
				if err != nil {
					return fmt.Errorf("holderdevice: store the challenge: %w", err)
				}
				return nil
			},
		})
		return err
	})
}

// outstanding is the live challenge of a kind, or uuid.Nil.
func (k *Keys) outstanding(ctx context.Context, transferID uuid.UUID, kind string) (uuid.UUID, error) {
	var id uuid.UUID
	err := k.db.QueryRow(ctx, `
		SELECT challenge_id FROM holder_device_challenges
		 WHERE tenant_id = $1 AND transfer_session_id = $2 AND kind = $3 AND state = 'ISSUED'
		 ORDER BY issued_at DESC LIMIT 1`, k.platform, transferID, kind).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("holderdevice: look for an outstanding challenge: %w", err)
	}
	return id, nil
}

// take redeems the outstanding challenge of a kind.
//
// Single use whichever way the answer goes: a challenge answered wrongly is
// still answered, and leaving it live would give an attacker unlimited
// attempts against one challenge — which is the replay protection it exists to
// provide. So the redemption is committed before the answer is judged.
func (k *Keys) take(ctx context.Context, transferID uuid.UUID, kind string) (devicekey.Challenge, uuid.UUID, error) {
	id, err := k.outstanding(ctx, transferID, kind)
	if err != nil {
		return devicekey.Challenge{}, uuid.Nil, err
	}
	if id == uuid.Nil {
		return devicekey.Challenge{}, uuid.Nil, fsm.PreconditionFailed(ReasonNoChallenge,
			"there is no outstanding %s challenge for this transfer", kind)
	}
	var (
		blob    []byte
		respond time.Time
	)
	err = k.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, challengeLock(k.platform, id)); err != nil {
			return err
		}
		if err := u.Tx().QueryRow(ctx, `
			SELECT session_blob, respond_by FROM holder_device_challenges WHERE challenge_id = $1`,
			id).Scan(&blob, &respond); err != nil {
			return fmt.Errorf("holderdevice: read the challenge: %w", err)
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[ChallengeState]{
			Machine: ChallengeMachine, Table: "holder_device_challenges", IDColumn: "challenge_id",
			ID: id, TenantID: k.platform,
			Columns: map[string]any{"redeemed_at": applier.Now},
			Command: applier.Command{
				Trigger: TriggerRedeem, Actor: k.service(), CommandID: "device:redeem:" + id.String(),
				Payload: map[string]any{"kind": kind},
			},
		})
		return err
	})
	if err != nil {
		return devicekey.Challenge{}, uuid.Nil, err
	}
	if k.now().After(respond) {
		return devicekey.Challenge{}, uuid.Nil, fsm.PreconditionFailed(ReasonChallengeExpired,
			"this %s challenge has expired", kind)
	}
	return devicekey.Challenge{Session: blob, ExpiresAt: respond}, id, nil
}

// keyLock is a device key's lock reference.
func keyLock(tenantID, deviceKeyID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: KeyMachine.Name(), ID: deviceKeyID},
		Table: "holder_device_keys", IDColumn: "device_key_id",
	}
}

// challengeLock is a challenge's lock reference.
func challengeLock(tenantID, challengeID uuid.UUID) applier.LockRef {
	return applier.LockRef{
		Ref:   applier.Ref{TenantID: tenantID, AggregateType: ChallengeMachine.Name(), ID: challengeID},
		Table: "holder_device_challenges", IDColumn: "challenge_id",
	}
}

// lineageRef is the WebAuthn user handle: the lineage's own id. It is not a
// person identifier and never leaves the platform.
func lineageRef(lineageID uuid.UUID) []byte {
	b := lineageID
	return b[:]
}
