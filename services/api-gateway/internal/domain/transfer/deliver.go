package transfer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Delivery (§30.17, §15.10, §22.11).
//
// The claims move into the relier's custody: opened from the issuer's own
// disclosures under MATERIALIZATION, re-encrypted under the relier's key, and
// written once. The issuer shredding its copy afterwards does not reach the
// relier's, and the relier's own retention obligations begin.
//
// Retrieval is the relier's, and re-checks everything first (EP6): an
// authorization is a permission to ask, not a guarantee of an answer.

// Reason codes delivery records.
const (
	ReasonAuthorizationInvalid = "AUTHORIZATION_NOT_ISSUED"
	ReasonNotTheAudience       = "NOT_THE_AUDIENCE"
	ReasonConsentWithdrawn     = "CONSENT_WITHDRAWN"
	ReasonDeliveryNotAvailable = "DELIVERY_NOT_AVAILABLE"
	ReasonIssuerSuspended      = "ISSUER_SUSPENDED"
	ReasonRelierSuspended      = "RELIER_SUSPENDED"
)

// Deliveries turns authorizations into deliveries and hands them over. It
// holds the keys because it is the only thing that opens a credential's
// disclosures and seals them again for someone else.
type Deliveries struct {
	svc  *Service
	keys keyprovider.KeyProvider
	// validator runs §15.7 again at release: the credential's status, its
	// key's standing and its validity, as they are now. It is the same code
	// that ran at authorization, because the question is the same one.
	validator *Validator
}

// NewDeliveries builds the service.
func NewDeliveries(svc *Service, keys keyprovider.KeyProvider, validator *Validator) (*Deliveries, error) {
	if svc == nil || keys == nil || validator == nil {
		return nil, errors.New("transfer: deliveries need the transfer service, a key provider and a validator")
	}
	return &Deliveries{svc: svc, keys: keys, validator: validator}, nil
}

// MakeAvailable creates the delivery an authorized transfer is waiting for
// (§30.14 row 25, §30.17 row 1). It is the platform's own step: the relier is
// told there is something to retrieve, not handed it.
func (d *Deliveries) MakeAvailable(ctx context.Context, transferID uuid.UUID) error {
	cmd := "deliver:" + transferID.String()
	return d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		authorizationID, err := authorizationOf(ctx, d.svc.db, transferID)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, d.svc.lock(transferID), authorizationLock(d.svc.platform, authorizationID)); err != nil {
			return err
		}
		var (
			state        string
			credentialID uuid.UUID
		)
		if err := u.Tx().QueryRow(ctx, `
			SELECT state, credential_id FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			transferID).Scan(&state, &credentialID); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StateAuthorized {
			return nil
		}
		// Nothing is made available on ground that has moved since the
		// authorization: the authorization is invalidated instead, and no
		// delivery is ever created (§30.14, §30.16 row 4).
		if reason, ended, err := d.standingFor(ctx, credentialID, transferID); err != nil {
			return err
		} else if ended {
			return d.invalidateIn(ctx, u, transferID, authorizationID, reason)
		}
		deliveryID := uuid.Must(uuid.NewV7())
		if _, err := applier.CreateIn(ctx, u, applier.Creation[DeliveryState]{
			Machine: DeliveryMachine, Table: "deliveries", IDColumn: "delivery_id",
			ID: deliveryID, TenantID: d.svc.platform,
			Command: applier.Command{Trigger: TriggerMakeAvailable, Actor: d.svc.service(), CommandID: cmd + ":delivery"},
			Insert: func(ctx context.Context, tx pgx.Tx, state DeliveryState) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO deliveries (delivery_id, tenant_id, authorization_id, transfer_session_id, state)
					VALUES ($1,$2,$3,$4,$5)`, deliveryID, d.svc.platform, authorizationID, transferID, string(state))
				return err
			},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: transferID,
			TenantID: d.svc.platform, Columns: map[string]any{"delivery_id": deliveryID},
			Command: applier.Command{Trigger: TriggerDeliveryAvailable, Actor: d.svc.service(), CommandID: cmd},
		})
		return err
	})
}

// RetrieveInput is a relier asking for what it was authorized to receive.
type RetrieveInput struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	TransferID    uuid.UUID
	// Principal is the relier's API principal, recorded with the decryption.
	Principal string
	CommandID string
}

// Claim is one disclosed claim, with the salt that opens the issuer's
// commitment to it: a relier checks the value against the signed credential
// itself, rather than trusting the platform's word for it.
type Claim struct {
	Name  string
	Value string
	Salt  string
}

// Delivery is what a relier retrieves (§15.10).
type Delivery struct {
	DeliveryID          uuid.UUID
	PresentationID      uuid.UUID
	IssuerInstitutionID uuid.UUID
	// Credential is the issuer's signed credential exactly as it was signed,
	// with its issuance receipt: the relier verifies both for itself.
	Credential portable.Signed
	Receipt    portable.Signed
	// PresentationReceipt is the platform's statement that this presentation
	// happened, for this audience.
	PresentationReceipt portable.Signed
	Claims              []Claim
	HolderVerification  HolderVerificationSummary
	PurposeCode         string
	LinkOnly            bool
	// LineageSeq is the credential's place in its lineage, as the platform's
	// own record states it. An update carries it because that is what the
	// recipient compares with where it stands; the credential's signed payload
	// names its predecessor, which is what the recipient verifies.
	LineageSeq int
}

// HolderVerificationSummary is what the relier is told about the holder check:
// results and provenance, never a score, a distance or a capture.
type HolderVerificationSummary struct {
	Liveness      string
	HolderMatch   string
	ProviderClass string
	ModelVersions []string
	VerifiedAt    string
}

// Retrieve hands a relier what it was authorized to receive (§30.17 row 2,
// EP6). The first call materialises: the issuer's disclosures are opened under
// MATERIALIZATION, exactly the authorized claims are re-sealed under the
// relier's own key, and the delivery is MATERIALIZED. A later call reads what
// was written — a relier that asks twice gets the same claims, and the issuer
// is not asked again.
func (d *Deliveries) Retrieve(ctx context.Context, in RetrieveInput) (Delivery, error) {
	if in.TenantID == uuid.Nil || in.InstitutionID == uuid.Nil || in.TransferID == uuid.Nil ||
		in.Principal == "" || in.CommandID == "" {
		return Delivery{}, errors.New("transfer: retrieving names its tenant, institution, transfer, principal and command")
	}
	row, err := d.deliveryOf(ctx, in.TransferID)
	if err != nil {
		return Delivery{}, err
	}
	if row.audience != in.InstitutionID {
		// Another institution's delivery is not found, not refused: a relier
		// learns nothing about transfers that are not its own.
		return Delivery{}, fsm.NotFound("transfer %s does not exist", in.TransferID)
	}
	switch row.state {
	case DeliveryMaterialized:
		return d.stored(ctx, in, row)
	case DeliveryAvailable:
	default:
		return Delivery{}, fsm.PreconditionFailed(ReasonDeliveryNotAvailable, "this delivery is %s", row.state)
	}
	return d.materialize(ctx, in, row)
}

// deliveryRow is what a retrieval reads about a delivery and what stands
// behind it.
type deliveryRow struct {
	deliveryID, authorizationID, transferID uuid.UUID
	audience, issuer, credential            uuid.UUID
	consentID                               uuid.UUID
	state                                   DeliveryState
	authorizationState, consentState        string
	expired                                 bool
	claims                                  []string
	action, purpose                         string
	linkOnly                                bool
	presentationReceipt                     []byte
	liveness, match                         uuid.UUID
	holderVerifiedAt                        *time.Time
}

func (d *Deliveries) deliveryOf(ctx context.Context, transferID uuid.UUID) (deliveryRow, error) {
	var (
		r     deliveryRow
		state string
	)
	err := d.svc.db.QueryRow(ctx, `
		SELECT d.delivery_id, d.state, a.authorization_id, a.state, a.audience_institution_id, a.disclosed_claims,
		       a.action, a.purpose_code, a.expires_at <= now(), c.consent_id, c.state,
		       t.transfer_session_id, t.issuer_institution_id, t.credential_id, t.link_only, t.presentation_receipt,
		       t.liveness_evidence_id, t.holder_match_evidence_id, t.holder_verified_at
		  FROM deliveries d
		  JOIN authorizations a ON a.authorization_id = d.authorization_id
		  JOIN consents c ON c.consent_id = a.consent_id
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = d.transfer_session_id
		 WHERE d.transfer_session_id = $1`, transferID).Scan(&r.deliveryID, &state, &r.authorizationID,
		&r.authorizationState, &r.audience, &r.claims, &r.action, &r.purpose, &r.expired, &r.consentID, &r.consentState,
		&r.transferID, &r.issuer, &r.credential, &r.linkOnly, &r.presentationReceipt, &r.liveness, &r.match,
		&r.holderVerifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return deliveryRow{}, fsm.NotFound("transfer %s has nothing to retrieve", transferID)
	}
	if err != nil {
		return deliveryRow{}, fmt.Errorf("transfer: read the delivery: %w", err)
	}
	r.state = DeliveryState(state)
	return r, nil
}

// Standing is what a delivery still rests on: the authorization and the
// consent behind it, and what it was for. A relier's own reuse intake asks for
// this later, when it decides whether it may build on what it received.
type Standing struct {
	AuthorizationID     uuid.UUID
	ConsentID           uuid.UUID
	AuthorizationState  string
	Expired             bool
	ConsentState        string
	PurposeCode         string
	DisclosedClaims     []string
	IssuerInstitutionID uuid.UUID
	LinkOnly            bool
	State               DeliveryState
}

// StandingFor reports what the delivery of a transfer to this institution
// rests on. Another institution's delivery does not exist, as with Retrieve.
func (d *Deliveries) StandingFor(ctx context.Context, institutionID, transferID uuid.UUID) (Standing, error) {
	r, err := d.deliveryOf(ctx, transferID)
	if err != nil {
		return Standing{}, err
	}
	if r.audience != institutionID {
		return Standing{}, fsm.NotFound("transfer %s does not exist", transferID)
	}
	return Standing{
		AuthorizationID: r.authorizationID, ConsentID: r.consentID, AuthorizationState: r.authorizationState,
		Expired: r.expired, ConsentState: r.consentState, PurposeCode: r.purpose, DisclosedClaims: r.claims,
		IssuerInstitutionID: r.issuer, LinkOnly: r.linkOnly, State: r.state,
	}, nil
}

// releasable is EP6: everything that must still hold when the claims are
// handed over, read from PostgreSQL inside the retrieval.
func (d *Deliveries) releasable(ctx context.Context, r deliveryRow) error {
	if err := d.releasableNow(r); err != nil {
		return err
	}
	// And the credential itself, checked again as §15.7 checks it: a
	// credential revoked between the authorization and the retrieval is not
	// delivered on.
	t, err := d.validator.load(ctx, r.transferID)
	if err != nil {
		return err
	}
	recheck, err := d.validator.credentialRecheck(ctx, t)
	if errors.Is(err, ErrNotYet) {
		// The platform cannot say now whether the credential still stands, so
		// it hands nothing over and says so: the relier asks again.
		return fsm.PreconditionFailed(ReasonTrustDataStale, "this delivery cannot be released just now")
	}
	if err != nil {
		return err
	}
	if recheck.trigger != TriggerAuthorize {
		return fsm.PreconditionFailed(recheck.reason, "this credential can no longer be relied on")
	}
	return nil
}

// releasableNow is what the delivery's own rows say, without asking the
// registry: the authorization and the consent.
func (d *Deliveries) releasableNow(r deliveryRow) error {
	switch {
	case AuthorizationState(r.authorizationState) != AuthorizationIssued:
		return fsm.PreconditionFailed(ReasonAuthorizationInvalid, "this authorization is %s", r.authorizationState)
	case r.expired:
		return fsm.PreconditionFailed(ReasonAuthorizationInvalid, "this authorization has expired")
	case consent.State(r.consentState) == consent.StateWithdrawn:
		return fsm.PreconditionFailed(ReasonConsentWithdrawn, "the holder has withdrawn this consent")
	case consent.State(r.consentState) != consent.StateConsumed:
		return fsm.PreconditionFailed(ReasonConsentNotOpen, "this consent is %s", r.consentState)
	}
	return nil
}

// materialize opens the issuer's disclosures, keeps only what was authorized,
// and seals that into the relier's custody — then records it, in one unit with
// the delivery, the authorization and the transfer.
func (d *Deliveries) materialize(ctx context.Context, in RetrieveInput, r deliveryRow) (Delivery, error) {
	if err := d.releasable(ctx, r); err != nil {
		// A retrieval that comes too late expires the delivery; one that finds
		// the ground moved under it revokes it. Either way nothing is handed
		// over, and the relier is told which.
		if r.expired {
			if expireErr := d.Expire(ctx, r.transferID); expireErr != nil {
				return Delivery{}, expireErr
			}
			return Delivery{}, err
		}
		if revokeErr := d.revoke(ctx, r, reasonOfError(err)); revokeErr != nil {
			return Delivery{}, revokeErr
		}
		return Delivery{}, err
	}
	claims, err := d.open(ctx, opening{credential: r.credential, issuer: r.issuer,
		basis: r.authorizationID, claims: r.claims})
	if err != nil {
		return Delivery{}, err
	}
	sealed, wrapped, err := d.seal(ctx, in.TenantID, in.InstitutionID, r.deliveryID, "delivered_claims", claims)
	if err != nil {
		return Delivery{}, err
	}
	cmd := "materialize:" + r.deliveryID.String()
	err = d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, d.svc.lock(r.transferID),
			deliveryLock(d.svc.platform, r.deliveryID), authorizationLock(d.svc.platform, r.authorizationID)); err != nil {
			return err
		}
		fresh, err := d.deliveryOf(ctx, r.transferID)
		if err != nil {
			return err
		}
		if fresh.state != DeliveryAvailable {
			return fsm.PreconditionFailed(ReasonDeliveryNotAvailable, "this delivery is %s", fresh.state)
		}
		// Inside the transaction, what the rows say must still hold; the
		// registry was read a moment ago, outside it.
		if err := d.releasableNow(fresh); err != nil {
			return err
		}
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, wrapped.DEKID, in.InstitutionID, string(wrapped.Purpose), wrapped.KEKID,
			wrapped.KEKVersion, wrapped.WrapNonce, wrapped.WrappedKey); err != nil {
			return fmt.Errorf("transfer: record the delivery key: %w", err)
		}
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO delivered_claims (delivery_id, tenant_id, institution_id, transfer_session_id, claims_ct, claims_dek_id)
			VALUES ($1,$2,$3,$4,$5,$6)`, r.deliveryID, in.TenantID, in.InstitutionID, r.transferID, sealed,
			wrapped.DEKID); err != nil {
			return fmt.Errorf("transfer: record the delivered claims: %w", err)
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[DeliveryState]{
			Machine: DeliveryMachine, Table: "deliveries", IDColumn: "delivery_id", ID: r.deliveryID, TenantID: d.svc.platform,
			Columns: map[string]any{"materialized_at": applier.Now},
			Command: applier.Command{Trigger: TriggerMaterialize, Actor: d.svc.service(), CommandID: cmd + ":delivery"},
		}); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[AuthorizationState]{
			Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id", ID: r.authorizationID,
			TenantID: d.svc.platform,
			Command: applier.Command{Trigger: TriggerExerciseAuthorization, Actor: d.svc.service(),
				CommandID: cmd + ":authorization"},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: r.transferID,
			TenantID: d.svc.platform, Columns: map[string]any{"delivered_at": applier.Now},
			Command: applier.Command{Trigger: TriggerDeliver, Actor: d.svc.service(), CommandID: cmd},
		})
		return err
	})
	if err != nil {
		return Delivery{}, err
	}
	return d.assemble(ctx, r, claims)
}

// open reads the issuer's own disclosures and keeps only the claims the
// authorization names. Everything else the credential commits to stays sealed
// where it is.
func (d *Deliveries) open(ctx context.Context, o opening) ([]Claim, error) {
	if len(o.claims) == 0 {
		// Nothing was authorized — a LINK_ONLY transfer, which the database
		// also holds to disclosing nothing.
		return nil, nil
	}
	var (
		jobID, issuerTenant uuid.UUID
		sealedBytes         []byte
		purpose             string
		wrapped             keyprovider.WrappedDEK
	)
	err := d.svc.db.QueryRow(ctx, `
		SELECT cd.issuance_job_id, cd.tenant_id, cd.disclosures_ct,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM credential_disclosures cd JOIN wrapped_deks w ON w.dek_id = cd.dek_id
		 WHERE cd.credential_id = $1`, o.credential).Scan(&jobID, &issuerTenant, &sealedBytes, &wrapped.DEKID,
		&wrapped.OwnerInstitutionID, &purpose, &wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if err != nil {
		return nil, fmt.Errorf("transfer: read the credential's disclosures: %w", err)
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	dek, err := d.keys.UnwrapDEK(ctx, wrapped, keyprovider.DecryptAuthorization{
		TenantID: issuerTenant.String(), Principal: d.svc.actorID, PrincipalKind: keyprovider.KindService,
		InstitutionID: o.issuer.String(), PurposeOfUse: keyprovider.UseMaterialization,
		ObjectType: "credential_disclosures", ObjectID: jobID.String(), BasisRef: o.basis.String(),
	})
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dek)

	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return nil, err
	}
	plaintext, err := envelope.Open(dek, credential.DisclosuresAAD(issuerTenant, o.issuer, jobID, wrapped.DEKID), sealed)
	if err != nil {
		return nil, fmt.Errorf("transfer: decrypt the credential's disclosures: %w", err)
	}
	defer zeroBytes(plaintext)
	var disclosures credential.Disclosures
	if err := json.Unmarshal(plaintext, &disclosures); err != nil {
		return nil, fmt.Errorf("transfer: read the credential's disclosures: %w", err)
	}
	return SelectDisclosed(disclosures.Claims, o.claims)
}

// SelectDisclosed keeps, of a credential's openings, exactly the authorized
// claims (§37, R-23). Every other opening — and its salt, which is what would
// let a relier test a guess against that claim's commitment — stays sealed.
func SelectDisclosed(openings []credential.ClaimOpening, authorized []string) ([]Claim, error) {
	var out []Claim
	for _, want := range authorized {
		for _, opening := range openings {
			if opening.Name == want {
				out = append(out, Claim{Name: opening.Name, Value: opening.Value, Salt: opening.Salt})
				break
			}
		}
	}
	if len(out) != len(authorized) {
		// The authorization names a claim the credential does not open. It
		// was checked at validation; if it is gone now, nothing is delivered.
		return nil, fmt.Errorf("transfer: the credential does not open every authorized claim")
	}
	return out, nil
}

// opening is one credential's disclosures to open: which credential, whose it
// is, what may be taken from it, and under what basis the decryption is
// authorized and audited.
type opening struct {
	credential, issuer, basis uuid.UUID
	claims                    []string
}

// seal re-encrypts the claims under the relier's own pii key: this is the
// moment custody moves. objectType and objectID are what the ciphertext is
// bound to, so a delivery's claims do not open under another's.
func (d *Deliveries) seal(ctx context.Context, tenantID, institutionID, objectID uuid.UUID, objectType string,
	claims []Claim) ([]byte, keyprovider.WrappedDEK, error) {
	plaintext, err := json.Marshal(claims)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("transfer: encode the delivered claims: %w", err)
	}
	defer zeroBytes(plaintext)
	dek, err := envelope.NewDEK()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	defer zeroBytes(dek)
	dekID := "dek_" + uuid.NewString()
	sealed, err := envelope.Seal(dek, deliveredClaimsAAD(tenantID, institutionID, objectID, objectType, dekID), plaintext)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("transfer: encrypt the delivered claims: %w", err)
	}
	encoded, err := sealed.Encode()
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, err
	}
	wrapped, err := d.keys.WrapDEK(ctx, institutionID.String(), keyprovider.PurposePII, dekID, dek)
	if err != nil {
		return nil, keyprovider.WrappedDEK{}, fmt.Errorf("transfer: wrap the delivery key: %w", err)
	}
	return encoded, wrapped, nil
}

// deliveredClaimsAAD binds the ciphertext to the relier, the delivery and the
// key that opens it: ciphertext moved to another delivery does not open.
func deliveredClaimsAAD(tenantID, institutionID, objectID uuid.UUID, objectType, dekID string) envelope.DataAAD {
	return envelope.DataAAD{TenantID: tenantID.String(), InstitutionID: institutionID.String(),
		ObjectType: objectType, ObjectID: objectID.String(), Field: "claims", SchemaVersion: 1, DEKID: dekID}
}

// stored reads a delivery that was already materialised, under the relier's
// own RELIER_ACCESS: it reads its own custody, and the issuer is not asked
// again (§30.17: a repeat returns the stored copy).
func (d *Deliveries) stored(ctx context.Context, in RetrieveInput, r deliveryRow) (Delivery, error) {
	var (
		sealedBytes []byte
		purpose     string
		wrapped     keyprovider.WrappedDEK
	)
	err := d.svc.db.QueryRow(ctx, `
		SELECT dc.claims_ct, w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM delivered_claims dc JOIN wrapped_deks w ON w.dek_id = dc.claims_dek_id
		 WHERE dc.delivery_id = $1`, r.deliveryID).Scan(&sealedBytes, &wrapped.DEKID, &wrapped.OwnerInstitutionID,
		&purpose, &wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, fsm.NotFound("delivery %s has no claims", r.deliveryID)
	}
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the delivered claims: %w", err)
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)

	dek, err := d.keys.UnwrapDEK(ctx, wrapped, keyprovider.DecryptAuthorization{
		TenantID: in.TenantID.String(), Principal: in.Principal, PrincipalKind: keyprovider.KindInstitution,
		InstitutionID: in.InstitutionID.String(), PurposeOfUse: keyprovider.UseRelierAccess,
		ObjectType: "delivered_claims", ObjectID: r.deliveryID.String(), BasisRef: r.authorizationID.String(),
	})
	if err != nil {
		return Delivery{}, err
	}
	defer zeroBytes(dek)

	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return Delivery{}, err
	}
	plaintext, err := envelope.Open(dek, deliveredClaimsAAD(in.TenantID, in.InstitutionID, r.deliveryID, "delivered_claims", wrapped.DEKID), sealed)
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: decrypt the delivered claims: %w", err)
	}
	defer zeroBytes(plaintext)
	var claims []Claim
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the delivered claims: %w", err)
	}
	return d.assemble(ctx, r, claims)
}

// assemble is what the relier receives: the issuer's signed credential and its
// receipt, the platform's presentation receipt, the claims it was authorized
// to see, and a summary of the holder check.
func (d *Deliveries) assemble(ctx context.Context, r deliveryRow, claims []Claim) (Delivery, error) {
	out := Delivery{
		DeliveryID: r.deliveryID, PresentationID: r.transferID, IssuerInstitutionID: r.issuer,
		Claims: claims, PurposeCode: r.purpose, LinkOnly: r.linkOnly,
	}
	var (
		signed, sig []byte
		receiptRaw  []byte
	)
	if err := d.svc.db.QueryRow(ctx, `SELECT signed_bytes, signature, receipt FROM credentials WHERE credential_id = $1`,
		r.credential).Scan(&signed, &sig, &receiptRaw); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the credential: %w", err)
	}
	out.Credential = portable.Signed{Signed: signed, Sig: base64.RawURLEncoding.EncodeToString(sig)}
	var stored credential.StoredReceipt
	if err := json.Unmarshal(receiptRaw, &stored); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the issuance receipt: %w", err)
	}
	receiptSigned, err := base64.RawURLEncoding.DecodeString(stored.SignedBytes)
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: the issuance receipt is not base64url: %w", err)
	}
	out.Receipt = portable.Signed{Signed: receiptSigned, Sig: stored.Sig}

	var presentation StoredReceipt
	if err := json.Unmarshal(r.presentationReceipt, &presentation); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the presentation receipt: %w", err)
	}
	presentationSigned, _, err := presentation.Receipt()
	if err != nil {
		return Delivery{}, err
	}
	out.PresentationReceipt = portable.Signed{Signed: presentationSigned, Sig: presentation.Sig}

	summary, err := d.holderSummary(ctx, r)
	if err != nil {
		return Delivery{}, err
	}
	out.HolderVerification = summary
	return out, nil
}

// holderSummary is the holder check as a relier is told it: results and
// provenance, and nothing that could be turned back into a capture.
func (d *Deliveries) holderSummary(ctx context.Context, r deliveryRow) (HolderVerificationSummary, error) {
	out := HolderVerificationSummary{}
	if r.holderVerifiedAt != nil {
		out.VerifiedAt = r.holderVerifiedAt.UTC().Format(time.RFC3339Nano)
	}
	rows, err := d.svc.db.Query(ctx, `
		SELECT evidence_type, result, provider_class, coalesce(model_version, '') FROM evidence
		 WHERE evidence_id = ANY($1)`, []uuid.UUID{r.liveness, r.match})
	if err != nil {
		return HolderVerificationSummary{}, fmt.Errorf("transfer: read the holder evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var typ, result, class, modelVersion string
		if err := rows.Scan(&typ, &result, &class, &modelVersion); err != nil {
			return HolderVerificationSummary{}, err
		}
		if typ == "LIVENESS" {
			out.Liveness = result
		} else {
			out.HolderMatch = result
		}
		out.ProviderClass = class
		if modelVersion != "" {
			out.ModelVersions = append(out.ModelVersions, typ+":"+modelVersion)
		}
	}
	return out, rows.Err()
}

// revoke ends a delivery whose release re-check failed, and invalidates the
// authorization with it (§30.17 row 4).
func (d *Deliveries) revoke(ctx context.Context, r deliveryRow, reason string) error {
	if r.state != DeliveryAvailable {
		return nil
	}
	cmd := "revoke-delivery:" + r.deliveryID.String() + ":" + reason
	return d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, d.svc.lock(r.transferID), deliveryLock(d.svc.platform, r.deliveryID),
			authorizationLock(d.svc.platform, r.authorizationID)); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[DeliveryState]{
			Machine: DeliveryMachine, Table: "deliveries", IDColumn: "delivery_id", ID: r.deliveryID, TenantID: d.svc.platform,
			Command: applier.Command{Trigger: TriggerRevokeDeliv, Actor: d.svc.service(), CommandID: cmd + ":delivery",
				ReasonCodes: []string{reason}},
		}); err != nil {
			return err
		}
		if AuthorizationState(r.authorizationState) == AuthorizationIssued {
			if _, err := applier.ApplyIn(ctx, u, applier.Change[AuthorizationState]{
				Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id", ID: r.authorizationID,
				TenantID: d.svc.platform, Columns: map[string]any{"invalidation_reason": invalidationReason(reason)},
				Command: applier.Command{Trigger: TriggerInvalidateAuthorization, Actor: d.svc.service(),
					CommandID: cmd + ":authorization", ReasonCodes: []string{reason}},
			}); err != nil {
				return err
			}
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: r.transferID,
			TenantID: d.svc.platform, Columns: map[string]any{"terminal_reason_code": reason},
			Command: applier.Command{Trigger: TriggerRevokeAuthorization, Actor: d.svc.service(), CommandID: cmd,
				ReasonCodes: []string{reason}},
		})
		return err
	})
}

// invalidationReason maps a release failure to the authorization's own
// vocabulary (§24.5).
func invalidationReason(reason string) string {
	switch reason {
	case ReasonConsentWithdrawn:
		return "CONSENT_WITHDRAWN"
	case ReasonIssuerSuspended, ReasonRelierSuspended:
		return "INSTITUTION_SUSPENDED"
	}
	// Everything else is about the credential itself: revoked, suspended,
	// superseded, or signed by a key since declared compromised.
	return "CREDENTIAL_REVOKED"
}

func deliveryLock(tenantID, deliveryID uuid.UUID) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{TenantID: tenantID, AggregateType: DeliveryMachine.Name(), ID: deliveryID},
		Table: "deliveries", IDColumn: "delivery_id"}
}

func authorizationLock(tenantID, authorizationID uuid.UUID) applier.LockRef {
	return applier.LockRef{Ref: applier.Ref{TenantID: tenantID, AggregateType: AuthorizationMachine.Name(), ID: authorizationID},
		Table: "authorizations", IDColumn: "authorization_id"}
}

// zeroBytes wipes a buffer that held plaintext. The claims themselves are
// strings, which Go does not let anyone wipe; what can be zeroed — the data
// key and the decrypted bytes — is.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// reasonOfError is the reason code a refusal carries, for the record of why a
// delivery was revoked.
func reasonOfError(err error) string {
	var fe *fsm.Error
	if errors.As(err, &fe) && fe.Reason != "" {
		return fe.Reason
	}
	return ReasonDeliveryNotAvailable
}

// Expire ends a delivery the relier did not retrieve in time, with its
// authorization (§30.17 row 3, §30.16 row 3).
func (d *Deliveries) Expire(ctx context.Context, transferID uuid.UUID) error {
	r, err := d.deliveryOf(ctx, transferID)
	if err != nil {
		return err
	}
	if r.state != DeliveryAvailable || !r.expired {
		return nil
	}
	cmd := "expire-delivery:" + r.deliveryID.String()
	return d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, d.svc.lock(r.transferID), deliveryLock(d.svc.platform, r.deliveryID),
			authorizationLock(d.svc.platform, r.authorizationID)); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[DeliveryState]{
			Machine: DeliveryMachine, Table: "deliveries", IDColumn: "delivery_id", ID: r.deliveryID, TenantID: d.svc.platform,
			Command: applier.Command{Trigger: TriggerExpireDeliv, Actor: d.svc.service(), CommandID: cmd + ":delivery"},
		}); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[AuthorizationState]{
			Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id", ID: r.authorizationID,
			TenantID: d.svc.platform,
			Command:  applier.Command{Trigger: TriggerExpireAuthorization, Actor: d.svc.service(), CommandID: cmd + ":authorization"},
		}); err != nil {
			return err
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: r.transferID,
			TenantID: d.svc.platform, Columns: map[string]any{"terminal_reason_code": ReasonExpired},
			Command: applier.Command{Trigger: TriggerExpireDelivery, Actor: d.svc.service(), CommandID: cmd,
				ReasonCodes: []string{ReasonExpired}},
		})
		return err
	})
}

// WithdrawConsent is the holder taking back a consent that has been used
// (§23.6, §30.15 row 7). What has already been materialised stays where it is
// — the relier's own retention obligations govern it, and no one can reach
// into another institution's custody — but nothing more is delivered on it: an
// open delivery is revoked and its authorization invalidated.
func (d *Deliveries) WithdrawConsent(ctx context.Context, h Holder, commandID string) error {
	if !h.AtLeast(ScopeVerifiedHolder) {
		return scopeError(ScopeVerifiedHolder, h)
	}
	if commandID == "" {
		return errors.New("transfer: withdrawing names its command")
	}
	r, err := d.deliveryOf(ctx, h.TransferID)
	if err != nil {
		return err
	}
	if consent.State(r.consentState) != consent.StateConsumed {
		return fsm.PreconditionFailed(ReasonConsentNotOpen, "this consent is %s and cannot be withdrawn", r.consentState)
	}
	standing, err := d.svc.standingLocks(ctx, r.transferID)
	if err != nil {
		return err
	}
	return d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, append([]applier.LockRef{d.svc.lock(r.transferID),
			consent.LockRef(d.svc.platform, r.consentID), deliveryLock(d.svc.platform, r.deliveryID),
			authorizationLock(d.svc.platform, r.authorizationID)}, standing...)...); err != nil {
			return err
		}
		if done, err := d.svc.replayed(ctx, u.Tx(), r.transferID, commandID); err != nil || done {
			return err
		}
		fresh, err := d.deliveryOf(ctx, r.transferID)
		if err != nil {
			return err
		}
		if consent.State(fresh.consentState) != consent.StateConsumed {
			return fsm.PreconditionFailed(ReasonConsentNotOpen, "this consent is %s", fresh.consentState)
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
			Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: fresh.consentID, TenantID: d.svc.platform,
			Columns: map[string]any{"withdrawn_at": applier.Now},
			Command: applier.Command{Trigger: consent.TriggerWithdraw, Actor: holderActor(h), CommandID: commandID + ":consent"},
		}); err != nil {
			return err
		}
		// The holder is taking back this reliance, so the permission to be
		// updated on it goes too: nothing more is sent on either.
		if err := d.svc.endStanding(ctx, u, r.transferID, consent.TriggerWithdraw, "", commandID,
			holderActor(h)); err != nil {
			return err
		}
		if fresh.state != DeliveryAvailable {
			// Already materialised: the claims are the relier's, under its own
			// retention. The withdrawal is recorded and reaches no further.
			return nil
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[DeliveryState]{
			Machine: DeliveryMachine, Table: "deliveries", IDColumn: "delivery_id", ID: fresh.deliveryID,
			TenantID: d.svc.platform,
			Command: applier.Command{Trigger: TriggerRevokeDeliv, Actor: d.svc.service(), CommandID: commandID + ":delivery",
				ReasonCodes: []string{ReasonConsentWithdrawn}},
		}); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[AuthorizationState]{
			Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id", ID: fresh.authorizationID,
			TenantID: d.svc.platform, Columns: map[string]any{"invalidation_reason": ReasonConsentWithdrawn},
			Command: applier.Command{Trigger: TriggerInvalidateAuthorization, Actor: d.svc.service(),
				CommandID: commandID + ":authorization", ReasonCodes: []string{ReasonConsentWithdrawn}},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: fresh.transferID,
			TenantID: d.svc.platform, Columns: map[string]any{"terminal_reason_code": ReasonConsentWithdrawn},
			// The holder withdrew the consent; carrying that to the delivery,
			// the authorization and the transfer is the platform's own act
			// (§30.17 row 4).
			Command: applier.Command{Trigger: TriggerRevokeAuthorization, Actor: d.svc.service(), CommandID: commandID,
				ReasonCodes: []string{ReasonConsentWithdrawn}},
		})
		return err
	})
}

// invalidateIn invalidates an authorization and ends its transfer, inside the
// caller's unit. It is the delivery-less half of revoke.
func (d *Deliveries) invalidateIn(ctx context.Context, u *applier.Unit, transferID, authorizationID uuid.UUID,
	reason string) error {
	cmd := "invalidate:" + authorizationID.String() + ":" + reason
	if _, err := applier.ApplyIn(ctx, u, applier.Change[AuthorizationState]{
		Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id", ID: authorizationID,
		TenantID: d.svc.platform, Columns: map[string]any{"invalidation_reason": invalidationReason(reason)},
		Command: applier.Command{Trigger: TriggerInvalidateAuthorization, Actor: d.svc.service(),
			CommandID: cmd + ":authorization", ReasonCodes: []string{reason}},
	}); err != nil {
		return err
	}
	_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
		Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: transferID,
		TenantID: d.svc.platform, Columns: map[string]any{"terminal_reason_code": reason},
		Command: applier.Command{Trigger: TriggerRevokeAuthorization, Actor: d.svc.service(), CommandID: cmd,
			ReasonCodes: []string{reason}},
	})
	return err
}

// InvalidateDue ends an open delivery whose credential or institutions no
// longer stand behind it (§30.16 row 4, §30.17 row 4). A relier that turns up
// afterwards finds nothing to retrieve, which is the point: an authorization
// stops being usable when what it rests on stops holding, not when someone
// happens to ask.
func (d *Deliveries) InvalidateDue(ctx context.Context, transferID uuid.UUID) error {
	r, err := d.deliveryOf(ctx, transferID)
	if err != nil {
		return err
	}
	if r.state != DeliveryAvailable {
		return nil
	}
	reason, ended, err := d.standingOf(ctx, r)
	if err != nil || !ended {
		return err
	}
	return d.revoke(ctx, r, reason)
}

// standingOf says whether what an authorization rests on still stands: the
// credential's own status, and both institutions'.
func (d *Deliveries) standingOf(ctx context.Context, r deliveryRow) (string, bool, error) {
	return d.standingFor(ctx, r.credential, r.transferID)
}

// standingFor is the same question for a transfer that may not have a delivery
// yet — one authorized a moment ago (§30.14: invalidation before a delivery is
// created).
func (d *Deliveries) standingFor(ctx context.Context, credentialID, transferID uuid.UUID) (string, bool, error) {
	var (
		credentialState, issuerState, relierState string
		issuerCanIssue, relierCanRely             bool
	)
	if err := d.svc.db.QueryRow(ctx, `
		SELECT c.state, i.state, i.can_issue, a.state, a.can_rely
		  FROM credentials c
		  JOIN institutions i ON i.institution_id = c.institution_id
		  JOIN credential_transfer_sessions t ON t.credential_id = c.credential_id
		  JOIN institutions a ON a.institution_id = t.relying_institution_id
		 WHERE c.credential_id = $1 AND t.transfer_session_id = $2`, credentialID, transferID).
		Scan(&credentialState, &issuerState, &issuerCanIssue, &relierState, &relierCanRely); err != nil {
		return "", false, fmt.Errorf("transfer: read what the authorization rests on: %w", err)
	}
	switch {
	case credentialState == "REVOKED":
		return ReasonRevoked, true, nil
	case credentialState != "ACTIVE":
		return ReasonSuspended, true, nil
	case institution.State(issuerState) != institution.StateActive || !issuerCanIssue:
		return ReasonIssuerSuspended, true, nil
	case institution.State(relierState) != institution.StateActive || !relierCanRely:
		return ReasonRelierSuspended, true, nil
	}
	return "", false, nil
}

// authorizationOf is the authorization a transfer was given, for locking
// before the unit that may end it.
func authorizationOf(ctx context.Context, db DB, transferID uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	if err := db.QueryRow(ctx, `SELECT authorization_id FROM authorizations WHERE transfer_session_id = $1`,
		transferID).Scan(&id); err != nil {
		return uuid.Nil, fmt.Errorf("transfer: read the authorization: %w", err)
	}
	return id, nil
}
