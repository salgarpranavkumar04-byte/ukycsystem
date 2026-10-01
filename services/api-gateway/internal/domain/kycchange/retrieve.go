package kycchange

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// Retrieving the successor (§G.3).
//
// A relier that has been told its customer's credential was re-issued has two
// ways to get the new one, and no third: the holder's standing permission, or
// asking the customer to present it. This is the first. The platform checks
// everything it checks at any release, and the relier verifies what it is given
// for itself — that is the whole point of the design, and a delivery the
// platform vouched for would be a platform the relier had to trust.

// Updater delivers the successor under the holder's standing permission. It is
// the transfer service's deliveries, which hold the custody machinery.
type Updater interface {
	DeliverUpdate(ctx context.Context, in transfer.UpdateInput) (transfer.Delivery, error)
}

// WithUpdater gives the inbox its delivery channel.
func (p *Propagations) WithUpdater(u Updater) *Propagations {
	p.updates = u
	return p
}

// Reason codes for a retrieval the platform will not make.
const (
	// ReasonNothingToRetrieve is a notice with no successor behind it: a
	// revocation or a suspension is news, not an offer.
	ReasonNothingToRetrieve = "NOTHING_TO_RETRIEVE"
	// ReasonNoticeSuperseded is a retrieval through a notice a newer change
	// has already retired.
	ReasonNoticeSuperseded = "NOTIFICATION_SUPERSEDED"
	// ReasonUpdatesNotConfigured is a deployment with no delivery channel.
	ReasonUpdatesNotConfigured = "UPDATES_NOT_AVAILABLE"
)

// RetrieveRequest is a relier collecting the successor a notice offered.
type RetrieveRequest struct {
	TenantID       uuid.UUID
	InstitutionID  uuid.UUID
	NotificationID uuid.UUID
	Principal      string
	CommandID      string
}

// Retrieve hands the relier the successor's claims, under the holder's standing
// permission, for the scope that permission names. Without the permission it
// answers `UPDATE_CONSENT_REQUIRED`, and the relier asks its customer to
// present the current credential instead.
func (p *Propagations) Retrieve(ctx context.Context, req RetrieveRequest) (transfer.Delivery, error) {
	switch {
	case req.TenantID == uuid.Nil || req.InstitutionID == uuid.Nil || req.NotificationID == uuid.Nil:
		return transfer.Delivery{}, errors.New("kycchange: a retrieval names its tenant, institution and notice")
	case req.Principal == "" || req.CommandID == "":
		return transfer.Delivery{}, errors.New("kycchange: a retrieval names its principal and command")
	}
	if p.updates == nil {
		return transfer.Delivery{}, fsm.PreconditionFailed(ReasonUpdatesNotConfigured,
			"this deployment delivers no updates")
	}
	n, err := p.notice(ctx, req.TenantID, req.NotificationID)
	if err != nil {
		return transfer.Delivery{}, err
	}
	switch {
	case n.State == NotificationSuperseded:
		// A newer change has already reached this relier. Retrieving the older
		// successor would move it to a credential that is itself superseded.
		return transfer.Delivery{}, fsm.ConflictBecause(ReasonNoticeSuperseded,
			"a newer change has superseded this notice")
	case n.Class != ClassReissued || !n.SuccessorRetrievable:
		return transfer.Delivery{}, fsm.PreconditionFailed(ReasonNothingToRetrieve,
			"a %s notice offers nothing to retrieve", n.Class)
	}
	rests, err := p.basisOf(ctx, n.LinkID)
	if err != nil {
		return transfer.Delivery{}, err
	}
	successor, err := p.successorFor(ctx, req.NotificationID)
	if err != nil {
		return transfer.Delivery{}, err
	}
	return p.updates.DeliverUpdate(ctx, transfer.UpdateInput{
		TenantID: req.TenantID, InstitutionID: req.InstitutionID, TransferID: rests.transferID,
		NotificationID: req.NotificationID, LinkID: n.LinkID, Successor: successor.id,
		Predecessor: successor.predecessor, Principal: req.Principal, CommandID: req.CommandID,
	})
}

// basis is the presentation a link's latest basis rests on: the one the holder
// gave their standing permission with.
type basis struct {
	transferID uuid.UUID
}

func (p *Propagations) basisOf(ctx context.Context, linkID uuid.UUID) (basis, error) {
	var r basis
	err := p.db.QueryRow(ctx, `
		SELECT transfer_session_id FROM reliance_link_basis WHERE link_id = $1
		 ORDER BY created_at DESC, transfer_session_id DESC LIMIT 1`, linkID).Scan(&r.transferID)
	if errors.Is(err, pgx.ErrNoRows) {
		return basis{}, fsm.PreconditionFailed(ReasonNothingToRetrieve,
			"this reliance rests on no presentation")
	}
	if err != nil {
		return basis{}, fmt.Errorf("kycchange: read the reliance's basis: %w", err)
	}
	return r, nil
}

// offered is the credential a notice offers, and the one it replaces.
type offered struct {
	id, predecessor uuid.UUID
}

// successorFor is the credential the propagation behind a notice was about,
// read from the change's own record of what succeeded what.
func (p *Propagations) successorFor(ctx context.Context, notificationID uuid.UUID) (offered, error) {
	var o offered
	err := p.db.QueryRow(ctx, `
		SELECT kc.successor, kc.predecessor
		  FROM change_notifications n
		  JOIN change_propagations g ON g.propagation_id = n.propagation_id
		  JOIN kyc_change_credentials kc ON kc.lineage_id = g.lineage_id
		  JOIN credentials s ON s.credential_id = kc.successor AND s.lineage_seq = g.to_lineage_seq
		 WHERE n.notification_id = $1`, notificationID).Scan(&o.id, &o.predecessor)
	if errors.Is(err, pgx.ErrNoRows) {
		return offered{}, fsm.PreconditionFailed(ReasonNothingToRetrieve,
			"the successor this notice is about is not on record")
	}
	if err != nil {
		return offered{}, fmt.Errorf("kycchange: read the notice's successor: %w", err)
	}
	return o, nil
}
