package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The institution's read of a consent (§34.2 F).
//
// An institution reads the consents of its own verification sessions. A
// relying institution reads the transfer consent it was given — but only once
// the holder has been verified: before that, a transfer tells a relier nothing
// at all, and a consent that exists would say that the credential validated
// (§15.6, no status oracle).

// ConsentRecord is a consent as the institution that may see it is shown it.
type ConsentRecord struct {
	ConsentID        uuid.UUID
	Type             string
	State            string
	ValidUntil       time.Time
	SessionID        *uuid.UUID
	TransferID       *uuid.UUID
	Purpose          string
	Claims           []string
	TextDigest       string
	TextVersion      string
	CapturedAt       *time.Time
	GrantedAt        *time.Time
	ConsumedAt       *time.Time
	WithdrawnAt      *time.Time
	RevokedAt        *time.Time
	RevocationReason string
}

// ReadConsent returns a consent to the institution asking for it, or NOT_FOUND
// — which is also the answer for a consent that exists and is not theirs to
// see, because "you may not see this one" is itself an answer.
func ReadConsent(ctx context.Context, db Reader, institutionID, consentID uuid.UUID) (ConsentRecord, error) {
	var (
		r          ConsentRecord
		ownerInst  uuid.UUID
		relier     *uuid.UUID
		verifiedAt *time.Time
		artefact   []byte
	)
	err := db.QueryRow(ctx, `
		SELECT c.consent_id, c.consent_type, c.state, c.valid_until, c.institution_id, c.session_id,
		       c.transfer_session_id, c.consent_text_version, c.artefact, c.captured_at, c.granted_at, c.consumed_at,
		       c.withdrawn_at, c.revoked_at, coalesce(c.revocation_reason, ''), t.relying_institution_id,
		       t.holder_verified_at
		  FROM consents c
		  LEFT JOIN credential_transfer_sessions t ON t.transfer_session_id = c.transfer_session_id
		 WHERE c.consent_id = $1`, consentID).Scan(&r.ConsentID, &r.Type, &r.State, &r.ValidUntil, &ownerInst,
		&r.SessionID, &r.TransferID, &r.TextVersion, &artefact, &r.CapturedAt, &r.GrantedAt, &r.ConsumedAt,
		&r.WithdrawnAt, &r.RevokedAt, &r.RevocationReason, &relier, &verifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConsentRecord{}, fsm.NotFound("consent %s does not exist", consentID)
	}
	if err != nil {
		return ConsentRecord{}, fmt.Errorf("transfer: read the consent: %w", err)
	}

	if r.Type != string(consent.TypeTransferDisclosure) {
		// An onboarding consent belongs to the institution that took it.
		if ownerInst != institutionID {
			return ConsentRecord{}, fsm.NotFound("consent %s does not exist", consentID)
		}
		return r, nil
	}
	// A transfer consent is the recipient's to read, and only once the holder
	// has been verified for that transfer.
	if relier == nil || *relier != institutionID || verifiedAt == nil {
		return ConsentRecord{}, fsm.NotFound("consent %s does not exist", consentID)
	}
	var a Artefact
	if err := decodeArtefact(artefact, &a); err != nil {
		return ConsentRecord{}, err
	}
	r.Purpose, r.Claims, r.TextDigest = a.PurposeCode, a.Scope.Claims, a.RenderedTextDigest
	if r.Claims == nil {
		r.Claims = []string{}
	}
	return r, nil
}

// decodeArtefact reads a stored artefact, if there is one.
func decodeArtefact(raw []byte, into *Artefact) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("transfer: read the consent artefact: %w", err)
	}
	return nil
}
