package transfer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/envelope"
	"ukyc/services/api-gateway/internal/crypto/keyprovider"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/audit"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// Delivering an update under the holder's standing permission (18 §G.3).
//
// This is the second of the two authorised channels. The first is a fresh
// presentation, which is an ordinary transfer; this one is the holder having
// said, when they presented the credential, that the relier may also be given
// its successor. Everything the first channel checks at release is checked
// again here, because a standing permission is not a standing exemption: the
// credential must still verify, the holder's permission must still stand, and
// the successor must really be the successor of what this relier holds.

// Reason codes for an update the platform will not deliver.
const (
	// ReasonUpdateConsentRequired is the default: the holder did not grant a
	// standing permission, so the relier must ask them to present the new
	// credential.
	ReasonUpdateConsentRequired = "UPDATE_CONSENT_REQUIRED"
	// ReasonStandingExpired is a permission that has run out.
	ReasonStandingExpired = "UPDATE_CONSENT_EXPIRED"
	// ReasonClaimOutOfStandingScope is an update that would disclose more than
	// the holder allowed.
	ReasonClaimOutOfStandingScope = "CLAIM_OUT_OF_STANDING_SCOPE"
	// ReasonNotTheSuccessor is a credential that does not continue the lineage
	// this relier relied on.
	ReasonNotTheSuccessor = "NOT_THE_SUCCESSOR"
)

// UpdateInput is a relier asking for the successor of a credential it holds.
type UpdateInput struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	// TransferID is the presentation the reliance rests on: the one the holder
	// gave the standing permission with.
	TransferID uuid.UUID
	// NotificationID is the news this delivery answers, and LinkID the link it
	// is about. The delivery is recorded against both.
	NotificationID uuid.UUID
	LinkID         uuid.UUID
	// Successor is the credential to deliver, and Predecessor what the relier
	// holds now: continuity is checked between them.
	Successor   uuid.UUID
	Predecessor uuid.UUID
	Principal   string
	CommandID   string
}

// DeliverUpdate hands a relier the successor's claims under the holder's
// standing permission, and records that custody moved.
func (d *Deliveries) DeliverUpdate(ctx context.Context, in UpdateInput) (Delivery, error) {
	switch {
	case in.TenantID == uuid.Nil || in.InstitutionID == uuid.Nil || in.TransferID == uuid.Nil:
		return Delivery{}, errors.New("transfer: an update names its tenant, institution and presentation")
	case in.NotificationID == uuid.Nil || in.LinkID == uuid.Nil || in.Successor == uuid.Nil:
		return Delivery{}, errors.New("transfer: an update names the notice, the link and the credential")
	case in.CommandID == "" || in.Principal == "":
		return Delivery{}, errors.New("transfer: an update names its principal and command")
	}
	// Already delivered: the relier reads what it was given rather than asking
	// the issuer's disclosures again.
	if done, err := d.deliveredUpdate(ctx, in); err != nil || done.DeliveryID != uuid.Nil {
		return done, err
	}

	// The presentation this reliance rests on, and that it is this relier's.
	standing, err := d.StandingFor(ctx, in.InstitutionID, in.TransferID)
	if err != nil {
		return Delivery{}, err
	}
	permission, found, err := d.svc.standingConsent(ctx, d.svc.db, in.TransferID)
	switch {
	case err != nil:
		return Delivery{}, err
	case !found || permission.state == consent.StateRequested || permission.state == consent.StateCaptured:
		return Delivery{}, fsm.PreconditionFailed(ReasonUpdateConsentRequired,
			"the holder has not allowed updates to be sent for this reliance")
	case permission.state == consent.StateWithdrawn || permission.state == consent.StateRevoked:
		return Delivery{}, fsm.PreconditionFailed(ReasonConsentWithdrawn,
			"the holder has withdrawn the permission to send updates")
	case permission.state == consent.StateExpired || permission.expired:
		return Delivery{}, fsm.PreconditionFailed(ReasonStandingExpired,
			"the holder's permission to send updates has expired")
	case permission.state != consent.StateGranted:
		return Delivery{}, fsm.PreconditionFailed(ReasonUpdateConsentRequired,
			"this permission is %s", permission.state)
	}

	// The link must still be the relier's own live reliance.
	if err := d.linkIsLive(ctx, in); err != nil {
		return Delivery{}, err
	}

	// Lineage continuity, which the relier will check for itself as well: the
	// successor continues the lineage it relied on, names the credential it
	// holds, and sits later in the lineage.
	successor, err := d.successorRow(ctx, in.Successor)
	if err != nil {
		return Delivery{}, err
	}
	if err := continuous(successor, in.Predecessor, standing.IssuerInstitutionID); err != nil {
		return Delivery{}, err
	}

	// No more than the holder allowed: what this presentation disclosed,
	// intersected with what the permission names.
	claims := permitted(standing.DisclosedClaims, permission.claims)
	if len(claims) == 0 {
		return Delivery{}, fsm.PreconditionFailed(ReasonClaimOutOfStandingScope,
			"the holder's permission covers none of what was disclosed")
	}

	// Everything the first channel checks at release, checked again now,
	// against the successor and for this relier: its own status-freshness
	// bound applies here exactly as it does to a presentation.
	recheck, err := d.validator.credentialRecheck(ctx, transferRow{
		credential: in.Successor, issuer: standing.IssuerInstitutionID, relier: in.InstitutionID,
		purpose: standing.PurposeCode, claims: claims})
	if errors.Is(err, ErrNotYet) {
		// Which kind of staleness it is belongs in the record: a list that was
		// never published and a snapshot that cannot be read are different
		// operational problems, and the relier is told the same thing either
		// way.
		return Delivery{}, fsm.PreconditionFailed(ReasonTrustDataStale,
			"this update cannot be released just now (%s)", recheck.reason)
	}
	if err != nil {
		return Delivery{}, err
	}
	if recheck.trigger != TriggerAuthorize {
		return Delivery{}, fsm.PreconditionFailed(recheck.reason, "this credential cannot be relied on")
	}
	// What the re-check approved is what is delivered: a claim the successor
	// does not open is not delivered because the permission named it.
	return d.materializeUpdate(ctx, in, standing, permission, successor, recheck.claims)
}

// permitted is what may be delivered: a claim must be both in what the
// presentation disclosed and in what the standing permission names.
func permitted(disclosed, allowed []string) []string {
	var out []string
	for _, c := range disclosed {
		if slices.Contains(allowed, c) && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// successorCredential is the credential to deliver, as its own row states it.
type successorCredential struct {
	id, lineage, issuer uuid.UUID
	supersedes          *uuid.UUID
	seq                 int
	state               string
}

func (d *Deliveries) successorRow(ctx context.Context, id uuid.UUID) (successorCredential, error) {
	c := successorCredential{id: id}
	err := d.svc.db.QueryRow(ctx, `
		SELECT lineage_id, institution_id, supersedes, lineage_seq, state FROM credentials WHERE credential_id = $1`,
		id).Scan(&c.lineage, &c.issuer, &c.supersedes, &c.seq, &c.state)
	if errors.Is(err, pgx.ErrNoRows) {
		return successorCredential{}, fsm.NotFound("credential %s does not exist", id)
	}
	if err != nil {
		return successorCredential{}, fmt.Errorf("transfer: read the successor: %w", err)
	}
	return c, nil
}

// continuous is the lineage-continuity check of §G.3: the same issuer, the
// same lineage, naming the credential the relier holds, and later in it.
func continuous(successor successorCredential, predecessor, issuer uuid.UUID) error {
	switch {
	case successor.issuer != issuer:
		return fsm.PreconditionFailed(ReasonNotTheSuccessor, "this credential is another institution's")
	case successor.supersedes == nil:
		return fsm.PreconditionFailed(ReasonNotTheSuccessor, "this credential supersedes nothing")
	case predecessor != uuid.Nil && *successor.supersedes != predecessor:
		return fsm.PreconditionFailed(ReasonNotTheSuccessor,
			"this credential supersedes something else than what was relied on")
	case successor.seq < 2:
		// Unreachable while the database holds the lineage's order (migration
		// 000034: a credential that names a predecessor is at its place plus
		// one). It stays as the check this code would want if that rule were
		// ever relaxed.
		return fsm.PreconditionFailed(ReasonNotTheSuccessor, "this credential is the first of its lineage")
	}
	return nil
}

// linkIsLive is the relier's own reliance, still active and still its own.
func (d *Deliveries) linkIsLive(ctx context.Context, in UpdateInput) error {
	var (
		state       string
		institution uuid.UUID
	)
	err := d.svc.db.QueryRow(ctx, `
		SELECT state, relier_institution_id FROM reliance_links WHERE link_id = $1 AND tenant_id = $2`,
		in.LinkID, in.TenantID).Scan(&state, &institution)
	if errors.Is(err, pgx.ErrNoRows) {
		return fsm.NotFound("reliance link %s does not exist", in.LinkID)
	}
	if err != nil {
		return fmt.Errorf("transfer: read the reliance link: %w", err)
	}
	if institution != in.InstitutionID {
		return fsm.NotFound("reliance link %s does not exist", in.LinkID)
	}
	if state == "ACTIVE" {
		return nil
	}
	// A reliance the platform itself suspended because the issuer revoked what
	// was relied on may still collect the successor: that is how the relier
	// puts it right, and the holder's standing permission covers exactly this.
	// One its own relier suspended or revoked may not — that was its decision.
	if state == "SUSPENDED" {
		reason, err := d.latestSuspension(ctx, in.LinkID)
		if err != nil {
			return err
		}
		if reason == "UPSTREAM_REVOKED" || reason == "UPSTREAM_SUSPENDED" {
			return nil
		}
	}
	return fsm.PreconditionFailed(ReasonLinkNotActive, "this reliance is %s", state)
}

// latestSuspension is why a link was last suspended.
func (d *Deliveries) latestSuspension(ctx context.Context, linkID uuid.UUID) (string, error) {
	var reason string
	err := d.svc.db.QueryRow(ctx, `
		SELECT coalesce(reason_code, '') FROM reliance_link_events
		 WHERE link_id = $1 AND to_state = 'SUSPENDED' ORDER BY seq DESC LIMIT 1`, linkID).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("transfer: read why the reliance was suspended: %w", err)
	}
	return reason, nil
}

// ReasonLinkNotActive is a reliance that is not being relied on.
const ReasonLinkNotActive = "LINK_NOT_ACTIVE"

// materializeUpdate opens the successor's disclosures, keeps what the holder
// allowed, and seals that into the relier's custody — recorded in one unit
// with the delivery, as the first channel's materialization is.
func (d *Deliveries) materializeUpdate(ctx context.Context, in UpdateInput, standing Standing,
	permission standingRow, successor successorCredential, claims []string) (Delivery, error) {
	opened, err := d.open(ctx, opening{credential: in.Successor, issuer: successor.issuer,
		basis: permission.id, claims: claims})
	if err != nil {
		return Delivery{}, err
	}
	id := uuid.Must(uuid.NewV7())
	sealed, wrapped, err := d.seal(ctx, in.TenantID, in.InstitutionID, id, "change_deliveries", opened)
	if err != nil {
		return Delivery{}, err
	}
	err = d.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO wrapped_deks (dek_id, owner_institution_id, purpose, kek_id, kek_version, wrap_nonce, wrapped_key)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			wrapped.DEKID, in.InstitutionID, string(wrapped.Purpose), wrapped.KEKID, wrapped.KEKVersion,
			wrapped.WrapNonce, wrapped.WrappedKey); err != nil {
			return fmt.Errorf("transfer: record the update's key: %w", err)
		}
		if _, err := u.Tx().Exec(ctx, `
			INSERT INTO change_deliveries (change_delivery_id, tenant_id, notification_id, link_id,
				relier_institution_id, consent_id, credential_id, lineage_seq, claims, claims_ct, claims_dek_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			id, in.TenantID, in.NotificationID, in.LinkID, in.InstitutionID, permission.id, in.Successor,
			successor.seq, claims, sealed, wrapped.DEKID); err != nil {
			return fmt.Errorf("transfer: record the update delivery: %w", err)
		}
		// The standing permission is not consumed — it stands for the next
		// change too — so what is accounted for is the delivery itself.
		return applier.AuditIn(ctx, u, applier.AuditEntry{
			TenantID: in.TenantID, AuditType: "CHANGE_UPDATE_DELIVERED",
			Actor:      applier.Actor{Kind: fsm.ActorRelier, ID: in.Principal},
			TargetType: "change_delivery", TargetID: id.String(), Outcome: audit.OutcomeSuccess,
			Payload: map[string]any{"notification_id": in.NotificationID.String(),
				"credential_id": in.Successor.String(), "lineage_seq": successor.seq, "claims": claims,
				"consent_id": permission.id.String()},
		})
	})
	if err != nil {
		return Delivery{}, err
	}
	return d.updateDelivery(ctx, in, id, successor, opened, standing)
}

// updateDelivery is what the relier is handed: the issuer's signed credential
// and receipt exactly as signed, and the claims. There is no presentation
// receipt, because there was no presentation — the holder's standing
// permission is what this rests on, and the relier has its own record of it.
func (d *Deliveries) updateDelivery(ctx context.Context, in UpdateInput, id uuid.UUID,
	successor successorCredential, claims []Claim, standing Standing) (Delivery, error) {
	var (
		signed, sig, receiptRaw []byte
	)
	if err := d.svc.db.QueryRow(ctx, `
		SELECT signed_bytes, signature, receipt FROM credentials WHERE credential_id = $1`,
		in.Successor).Scan(&signed, &sig, &receiptRaw); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the successor's bytes: %w", err)
	}
	var stored credential.StoredReceipt
	if err := json.Unmarshal(receiptRaw, &stored); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the issuance receipt: %w", err)
	}
	receiptSigned, err := base64.RawURLEncoding.DecodeString(stored.SignedBytes)
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: the issuance receipt is not base64url: %w", err)
	}
	return Delivery{
		DeliveryID: id, PresentationID: in.TransferID, IssuerInstitutionID: successor.issuer,
		Credential: portable.Signed{Signed: signed, Sig: base64.RawURLEncoding.EncodeToString(sig)},
		Receipt:    portable.Signed{Signed: receiptSigned, Sig: stored.Sig},
		Claims:     claims, PurposeCode: standing.PurposeCode, LineageSeq: successor.seq,
	}, nil
}

// deliveredUpdate is the update this relier was already given for a notice: a
// repeat returns the stored copy rather than opening the issuer's disclosures
// again (§30.17's rule, applied to this channel).
func (d *Deliveries) deliveredUpdate(ctx context.Context, in UpdateInput) (Delivery, error) {
	var (
		id, credentialID uuid.UUID
		seq              int
		names            []string
		sealedBytes      []byte
		wrapped          keyprovider.WrappedDEK
		purpose          string
	)
	err := d.svc.db.QueryRow(ctx, `
		SELECT cd.change_delivery_id, cd.credential_id, cd.lineage_seq, cd.claims, cd.claims_ct,
		       w.dek_id, w.owner_institution_id, w.purpose, w.kek_id, w.kek_version, w.wrap_nonce, w.wrapped_key
		  FROM change_deliveries cd JOIN wrapped_deks w ON w.dek_id = cd.claims_dek_id
		 WHERE cd.notification_id = $1 AND cd.tenant_id = $2`, in.NotificationID, in.TenantID).
		Scan(&id, &credentialID, &seq, &names, &sealedBytes, &wrapped.DEKID, &wrapped.OwnerInstitutionID,
			&purpose, &wrapped.KEKID, &wrapped.KEKVersion, &wrapped.WrapNonce, &wrapped.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Delivery{}, nil
	}
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the delivered update: %w", err)
	}
	wrapped.Purpose = keyprovider.KEKPurpose(purpose)
	dek, err := d.keys.UnwrapDEK(ctx, wrapped, keyprovider.DecryptAuthorization{
		TenantID: in.TenantID.String(), Principal: in.Principal, PrincipalKind: keyprovider.KindInstitution,
		InstitutionID: in.InstitutionID.String(), PurposeOfUse: keyprovider.UseRelierAccess,
		ObjectType: "change_deliveries", ObjectID: id.String(), BasisRef: in.NotificationID.String(),
	})
	if err != nil {
		return Delivery{}, err
	}
	defer zeroBytes(dek)
	sealed, err := envelope.Decode(sealedBytes)
	if err != nil {
		return Delivery{}, err
	}
	plaintext, err := envelope.Open(dek, deliveredClaimsAAD(in.TenantID, in.InstitutionID, id,
		"change_deliveries", wrapped.DEKID), sealed)
	if err != nil {
		return Delivery{}, fmt.Errorf("transfer: decrypt the delivered update: %w", err)
	}
	defer zeroBytes(plaintext)
	var claims []Claim
	if err := json.Unmarshal(plaintext, &claims); err != nil {
		return Delivery{}, fmt.Errorf("transfer: read the delivered update: %w", err)
	}
	successor, err := d.successorRow(ctx, credentialID)
	if err != nil {
		return Delivery{}, err
	}
	standing, err := d.StandingFor(ctx, in.InstitutionID, in.TransferID)
	if err != nil {
		return Delivery{}, err
	}
	return d.updateDelivery(ctx, in, id, successor, claims, standing)
}
