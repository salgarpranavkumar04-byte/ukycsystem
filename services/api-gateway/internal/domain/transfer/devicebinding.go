package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
)

// The holder's device binding (P2.4).
//
// A holder with a device key approves the *disclosure* — these claims, from
// this credential, to this institution, for this purpose — and not the
// platform's bookkeeping about it. That is both the right thing for a person to
// be approving and the useful thing for a relier: every field of the binding is
// in the receipt, so a relier recomputes the digest and compares rather than
// taking the platform's word that a device approved something.

// BindingContext domain-separates the digest, so a signature over a binding
// can never be read as a signature over anything else.
const BindingContext = "ukyc/presentation-binding/v1"

// bindingObject is what the digest is taken over. Field names and order are
// fixed by the canonical encoding; a relier rebuilds this from the receipt.
type bindingObject struct {
	Ctx                   string   `json:"ctx"`
	PresentationID        string   `json:"presentation_id"`
	AudienceInstitutionID string   `json:"audience_institution_id"`
	PurposeCode           string   `json:"purpose_code"`
	CredentialDigest      string   `json:"credential_digest"`
	RPNonceDigest         string   `json:"rp_nonce_digest"`
	RequestedClaims       []string `json:"requested_claims"`
}

// LineageOf is the credential lineage the holder's transfer is about, which is
// what a device key is registered against.
func (s *Service) LineageOf(ctx context.Context, h Holder) (uuid.UUID, error) {
	var lineage *uuid.UUID
	if err := s.db.QueryRow(ctx, `
		SELECT credential_lineage_id FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1 AND tenant_id = $2`, h.TransferID, s.platform).Scan(&lineage); err != nil {
		return uuid.Nil, fmt.Errorf("transfer: read the lineage: %w", err)
	}
	if lineage == nil {
		// Before a credential is selected there is no lineage, and so nothing
		// a device key could be registered against.
		return uuid.Nil, fsm.PreconditionFailed(ReasonNoSelection,
			"no credential has been selected for this transfer yet")
	}
	return *lineage, nil
}

// PresentationBinding is the digest the holder's device signs: what they are
// approving, as a value a relier can recompute.
func (s *Service) PresentationBinding(ctx context.Context, h Holder) ([]byte, error) {
	var (
		relier       uuid.UUID
		purpose      string
		rpNonce      []byte
		claims       []string
		credentialID *uuid.UUID
	)
	if err := s.db.QueryRow(ctx, `
		SELECT relying_institution_id, purpose_code, rp_nonce_digest, requested_claims, credential_id
		  FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1 AND tenant_id = $2`,
		h.TransferID, s.platform).Scan(&relier, &purpose, &rpNonce, &claims, &credentialID); err != nil {
		return nil, fmt.Errorf("transfer: read the presentation: %w", err)
	}
	if credentialID == nil {
		return nil, fsm.PreconditionFailed(ReasonNoSelection,
			"no credential has been selected for this transfer yet")
	}
	var digest []byte
	if err := s.db.QueryRow(ctx, `SELECT credential_digest FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&digest); err != nil {
		return nil, fmt.Errorf("transfer: read the credential's digest: %w", err)
	}
	if claims == nil {
		claims = []string{}
	}
	encoded, err := canonjson.Marshal(bindingObject{
		Ctx:                   BindingContext,
		PresentationID:        h.TransferID.String(),
		AudienceInstitutionID: relier.String(),
		PurposeCode:           purpose,
		CredentialDigest:      base64.RawURLEncoding.EncodeToString(digest),
		RPNonceDigest:         base64.RawURLEncoding.EncodeToString(rpNonce),
		RequestedClaims:       claims,
	})
	if err != nil {
		return nil, fmt.Errorf("transfer: encode the binding: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}

// RecordDeviceProof stores what the holder's device approved, after checking
// that it approved *this* presentation.
//
// The check is the point: a proof of something is not a proof of this, and the
// platform must not be able to attach a proof of one disclosure to another.
func (s *Service) RecordDeviceProof(ctx context.Context, h Holder, deviceKeyID uuid.UUID,
	userVerified bool, binding []byte, at time.Time) error {
	if !userVerified {
		return errors.New("transfer: a device proof that did not verify the person is not a holder binding")
	}
	expected, err := s.PresentationBinding(ctx, h)
	if err != nil {
		return err
	}
	// Constant time, because this compares a value an attacker supplies
	// against one the platform computed.
	if subtle.ConstantTimeCompare(binding, expected) != 1 {
		return fsm.PreconditionFailed(ReasonBindingMismatch,
			"this proof approves a different presentation")
	}
	if _, err := s.db.Exec(ctx, `
		UPDATE credential_transfer_sessions
		   SET device_key_id = $3, device_user_verified = $4, device_binding = $5, device_asserted_at = $6
		 WHERE transfer_session_id = $1 AND tenant_id = $2`,
		h.TransferID, s.platform, deviceKeyID, userVerified, binding, at.UTC()); err != nil {
		return fmt.Errorf("transfer: record the device proof: %w", err)
	}
	return nil
}

// deviceBindingOf reads what the holder's device approved, for the receipt.
func (s *Service) deviceBindingOf(ctx context.Context, transferID uuid.UUID) (*portable.DeviceBinding, error) {
	var (
		userVerified *bool
		binding      []byte
		at           *time.Time
	)
	if err := s.db.QueryRow(ctx, `
		SELECT device_user_verified, device_binding, device_asserted_at
		  FROM credential_transfer_sessions
		 WHERE transfer_session_id = $1 AND tenant_id = $2`,
		transferID, s.platform).Scan(&userVerified, &binding, &at); err != nil {
		return nil, fmt.Errorf("transfer: read the device binding: %w", err)
	}
	if userVerified == nil || at == nil {
		// No device, which is not a failure: a holder who never enrolled one
		// is verified the way Phase 1 verified them (OD-25).
		return nil, nil
	}
	return &portable.DeviceBinding{
		Method:        portable.HolderBindingDeviceKey,
		UserVerified:  *userVerified,
		BindingDigest: base64.RawURLEncoding.EncodeToString(binding),
		AssertedAt:    at.UTC().Format(time.RFC3339Nano),
	}, nil
}
