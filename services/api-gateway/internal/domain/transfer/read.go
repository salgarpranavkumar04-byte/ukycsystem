package transfer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// What the relier sees (04 §15.6).
const (
	RelierInProgress         = "IN_PROGRESS"
	RelierNotCompleted       = "NOT_COMPLETED"
	RelierHolderVerified     = "HOLDER_VERIFIED"
	RelierPolicyRejected     = "POLICY_REJECTED"
	RelierAuthorized         = "AUTHORIZED"
	RelierDelivered          = "DELIVERED"
	CoarseHolderIncomplete   = "HOLDER_DID_NOT_COMPLETE"
	CoarseVerificationFailed = "HOLDER_VERIFICATION_NOT_PASSED"
)

// RelierView is the relier's projection of its transfer. Until the holder is
// verified it says only IN_PROGRESS or NOT_COMPLETED: never the credential's
// status, its issuer or why (§15.6).
type RelierView struct {
	TransferID      uuid.UUID
	Status          string
	CoarseReason    string
	Purpose         string
	RequestedClaims []string
	MinAssurance    string
	LinkOnly        bool
	ExpiresAt       time.Time
	// IssuerInstitutionID is shown once the holder is verified.
	IssuerInstitutionID *uuid.UUID
	// ReasonCodes are the relier's own: why its policy refused. They are set
	// only for POLICY_REJECTED, which is its own decision and no one else's
	// business to hide from it (§15.6).
	ReasonCodes []string
}

// Reader is what the projections read with.
type Reader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// RelierProjection reads a transfer as its relier may see it. Another
// institution's transfer is not found.
func RelierProjection(ctx context.Context, db Reader, relierInstitutionID, transferID uuid.UUID) (RelierView, error) {
	var (
		v           RelierView
		state       string
		issuer      *uuid.UUID
		verifiedAt  *time.Time
		holderStage bool
	)
	err := db.QueryRow(ctx, `
		SELECT transfer_session_id, state, purpose_code, requested_claims, min_assurance, link_only, expires_at,
		       issuer_institution_id, holder_verified_at,
		       EXISTS (SELECT 1 FROM capture_challenges c WHERE c.transfer_session_id = t.transfer_session_id)
		  FROM credential_transfer_sessions t
		 WHERE transfer_session_id = $1 AND relying_institution_id = $2`, transferID, relierInstitutionID).Scan(
		&v.TransferID, &state, &v.Purpose, &v.RequestedClaims, &v.MinAssurance, &v.LinkOnly, &v.ExpiresAt,
		&issuer, &verifiedAt, &holderStage)
	if errors.Is(err, pgx.ErrNoRows) {
		return RelierView{}, fsm.NotFound("transfer %s does not exist", transferID)
	}
	if err != nil {
		return RelierView{}, fmt.Errorf("transfer: read the transfer: %w", err)
	}
	v.Status, v.CoarseReason = relierStatus(State(state), verifiedAt != nil, holderStage)
	if verifiedAt != nil {
		v.IssuerInstitutionID = issuer
	}
	if v.Status == RelierPolicyRejected {
		if err := db.QueryRow(ctx, `
			SELECT reason_codes FROM decisions
			 WHERE transfer_session_id = $1 AND decision_type = 'PRE_DISCLOSURE' AND state = 'FINAL'`,
			transferID).Scan(&v.ReasonCodes); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return RelierView{}, fmt.Errorf("transfer: read the pre-disclosure decision: %w", err)
		}
	}
	return v, nil
}

// RelierStatusFor is §15.6's table, for tests and for anything that must show
// the same answer the projection would.
func RelierStatusFor(s State, verified, holderStage bool) (status, coarse string) {
	return relierStatus(s, verified, holderStage)
}

// relierStatus is §15.6's table. verified is whether the holder was verified;
// holderStage whether holder verification was reached at all.
func relierStatus(s State, verified, holderStage bool) (status, coarse string) {
	switch s {
	case StateHolderVerified, StatePreDisclosureAccepted:
		return RelierHolderVerified, ""
	case StatePolicyRejected:
		return RelierPolicyRejected, ""
	case StateAuthorized, StateDeliveryPending:
		return RelierAuthorized, ""
	case StateDelivered:
		return RelierDelivered, ""
	case StateConsentRevoked, StateAuthorizationRevoked, StateDeliveryExpired:
		return string(s), ""
	case StateCancelled, StateExpired:
		if verified {
			return string(s), ""
		}
		return RelierNotCompleted, CoarseHolderIncomplete
	case StateLivenessFailed, StateHolderMismatch:
		return RelierNotCompleted, CoarseVerificationFailed
	case StateInconclusive:
		if holderStage {
			return RelierNotCompleted, CoarseVerificationFailed
		}
		return RelierNotCompleted, CoarseHolderIncomplete
	case StateConsentDenied, StateCredentialSignatureInvalid, StateCredentialRevoked, StateCredentialExpired, StateCredentialInvalid:
		return RelierNotCompleted, CoarseHolderIncomplete
	}
	return RelierInProgress, ""
}

// HolderView is the holder's own view of their transfer: exact state and
// reason, and whom the claims would go to, named from the registry.
type HolderView struct {
	TransferID      uuid.UUID
	State           State
	ReasonCode      string
	Scope           Scope
	RecipientName   string
	Purpose         string
	RequestedClaims []string
	LinkOnly        bool
	ExpiresAt       time.Time
}

// HolderProjection reads the holder's transfer.
func HolderProjection(ctx context.Context, db Reader, h Holder) (HolderView, error) {
	v := HolderView{TransferID: h.TransferID, Scope: h.Scope}
	var (
		state  string
		reason *string
	)
	// The scope is read with the transfer, not taken from the session as the
	// request began: a step that widens it — holder verification — must show
	// the holder what they may now do.
	var scope string
	err := db.QueryRow(ctx, `
		SELECT t.state, t.terminal_reason_code, i.display_name, t.purpose_code, t.requested_claims, t.link_only, t.expires_at,
		       s.scope
		  FROM credential_transfer_sessions t
		  JOIN institutions i ON i.institution_id = t.relying_institution_id
		  JOIN holder_sessions s ON s.holder_session_id = $2
		 WHERE t.transfer_session_id = $1`, h.TransferID, h.SessionID).Scan(
		&state, &reason, &v.RecipientName, &v.Purpose, &v.RequestedClaims, &v.LinkOnly, &v.ExpiresAt, &scope)
	if err != nil {
		return HolderView{}, fmt.Errorf("transfer: read the holder's transfer: %w", err)
	}
	v.State, v.Scope = State(state), Scope(scope)
	if reason != nil {
		v.ReasonCode = *reason
	}
	return v, nil
}
