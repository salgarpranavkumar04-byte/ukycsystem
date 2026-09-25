package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
)

// The holder's consent (§23.4, §30.15 and §30.14 rows 12–13): the platform
// renders the text, the holder confirms or declines it, and a granted consent
// may be revoked until it is used. No institution may capture it: these are
// holder-session operations, and the holder channel has no tenant key.

// Consent reason codes.
const (
	ReasonConsentTextMismatch = "CONSENT_TEXT_MISMATCH"
	ReasonConsentNotOpen      = "CONSENT_NOT_OPEN"
	ReasonConsentDenied       = "CONSENT_DENIED"
	ReasonConsentRevoked      = "CONSENT_REVOKED"
)

// ConsentView is what the holder is shown: the platform's own text, and the
// digest they confirm it by.
type ConsentView struct {
	ConsentID uuid.UUID
	Artefact  Artefact
	// RecipientName and ProviderName are the institutions as the registry
	// names them, never as a relier would write itself.
	RecipientName string
	ProviderName  string
	Text          string
	// Digest is the SHA-256 of Text, base64url: what a capture must present.
	Digest string
	State  consent.State
}

type consentRow struct {
	id                     uuid.UUID
	state                  consent.State
	artefact               Artefact
	relierName, issuerName string
	expired                bool
}

func (s *Service) consentOf(ctx context.Context, q Reader, transferID uuid.UUID) (consentRow, error) {
	var (
		c     consentRow
		state string
		raw   []byte
	)
	err := q.QueryRow(ctx, `
		SELECT c.consent_id, c.state, c.artefact, c.valid_until <= now(), r.display_name, i.display_name
		  FROM consents c
		  JOIN credential_transfer_sessions t ON t.transfer_session_id = c.transfer_session_id
		  JOIN institutions r ON r.institution_id = t.relying_institution_id
		  JOIN institutions i ON i.institution_id = t.issuer_institution_id
		 WHERE c.transfer_session_id = $1`, transferID).Scan(&c.id, &state, &raw, &c.expired, &c.relierName, &c.issuerName)
	if errors.Is(err, pgx.ErrNoRows) {
		return consentRow{}, fsm.PreconditionFailed(ReasonConsentNotOpen, "this transfer has no consent to confirm yet")
	}
	if err != nil {
		return consentRow{}, fmt.Errorf("transfer: read the consent: %w", err)
	}
	c.state = consent.State(state)
	if err := json.Unmarshal(raw, &c.artefact); err != nil {
		return consentRow{}, fmt.Errorf("transfer: read the consent artefact: %w", err)
	}
	return c, nil
}

// view renders the text and checks it is the text the artefact committed to.
func (c consentRow) view() (ConsentView, error) {
	text := RenderConsent(c.artefact, c.relierName, c.issuerName)
	sum := sha256.Sum256([]byte(text))
	digest := base64.RawURLEncoding.EncodeToString(sum[:])
	if digest != c.artefact.RenderedTextDigest {
		// The catalogue changed under a drafted consent: rendering something
		// else than was committed to would be exactly the substitution the
		// digest exists to prevent.
		return ConsentView{}, fmt.Errorf("transfer: consent %s no longer renders the text it was drafted with", c.id)
	}
	return ConsentView{ConsentID: c.id, Artefact: c.artefact, RecipientName: c.relierName, ProviderName: c.issuerName,
		Text: text, Digest: digest, State: c.state}, nil
}

// Consent is the consent the holder is being asked for.
func (s *Service) Consent(ctx context.Context, h Holder) (ConsentView, error) {
	if h.Scope != ScopeSelected && h.Scope != ScopeVerifiedHolder {
		return ConsentView{}, scopeError(ScopeSelected, h)
	}
	c, err := s.consentOf(ctx, s.db, h.TransferID)
	if err != nil {
		return ConsentView{}, err
	}
	return c.view()
}

// ConsentDecision is the holder confirming or declining what they were shown.
type ConsentDecision struct {
	Holder Holder
	// Digest is the digest of the text the holder was shown: a capture that
	// does not present it is refused (§23.4, binding guarantee B1).
	Digest    string
	CommandID string
}

// CaptureConsent records the holder's confirmation (§30.14 row 12): the
// consent is CAPTURED, and usable only once the same transfer's holder
// verification passes.
func (s *Service) CaptureConsent(ctx context.Context, in ConsentDecision) error {
	return s.decideConsent(ctx, in, true)
}

// DenyConsent records the holder declining; the transfer ends there.
func (s *Service) DenyConsent(ctx context.Context, in ConsentDecision) error {
	return s.decideConsent(ctx, in, false)
}

func (s *Service) decideConsent(ctx context.Context, in ConsentDecision, capture bool) error {
	if in.Holder.Scope != ScopeSelected {
		return scopeError(ScopeSelected, in.Holder)
	}
	if in.CommandID == "" {
		return errors.New("transfer: a consent decision names its command")
	}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		c, err := s.consentOf(ctx, u.Tx(), in.Holder.TransferID)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, s.lock(in.Holder.TransferID), consent.LockRef(s.platform, c.id)); err != nil {
			return err
		}
		if done, err := s.replayed(ctx, u.Tx(), in.Holder.TransferID, in.CommandID); err != nil || done {
			return err
		}
		var state string
		if err := u.Tx().QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			in.Holder.TransferID).Scan(&state); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StateCredentialValidated || c.state != consent.StateRequested || c.expired {
			return fsm.PreconditionFailed(ReasonConsentNotOpen, "this consent is not open to answer")
		}
		view, err := c.view()
		if err != nil {
			return err
		}
		if capture {
			// What was confirmed must be what was shown.
			if subtle.ConstantTimeCompare([]byte(view.Digest), []byte(in.Digest)) != 1 {
				return fsm.PreconditionFailed(ReasonConsentTextMismatch, "this is not the consent text that was shown")
			}
		}
		trigger, consentTrigger := TriggerCaptureConsent, consent.TriggerCapture
		columns := map[string]any{"captured_at": applier.Now}
		transferColumns := map[string]any{}
		if !capture {
			trigger, consentTrigger = TriggerDenyConsent, consent.TriggerDeny
			columns = map[string]any{"denied_at": applier.Now}
			transferColumns["terminal_reason_code"] = ReasonConsentDenied
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
			Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: c.id, TenantID: s.platform,
			Columns: columns,
			Command: applier.Command{Trigger: consentTrigger, Actor: holderActor(in.Holder), CommandID: in.CommandID + ":consent"},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: in.Holder.TransferID,
			TenantID: s.platform, Columns: transferColumns,
			Command: applier.Command{Trigger: trigger, Actor: holderActor(in.Holder), CommandID: in.CommandID},
		})
		return err
	})
}

// RevokeConsent is the holder taking back a granted consent before it is used
// (§30.14: HOLDER_VERIFIED or PRE_DISCLOSURE_ACCEPTED → CONSENT_REVOKED).
func (s *Service) RevokeConsent(ctx context.Context, h Holder, commandID string) error {
	if h.Scope != ScopeVerifiedHolder {
		return scopeError(ScopeVerifiedHolder, h)
	}
	if commandID == "" {
		return errors.New("transfer: revoking consent names its command")
	}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		c, err := s.consentOf(ctx, u.Tx(), h.TransferID)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, s.lock(h.TransferID), consent.LockRef(s.platform, c.id)); err != nil {
			return err
		}
		if done, err := s.replayed(ctx, u.Tx(), h.TransferID, commandID); err != nil || done {
			return err
		}
		// Which states a transfer may be revoked from is the machine's to say.
		if c.state != consent.StateGranted {
			return fsm.PreconditionFailed(ReasonConsentNotOpen, "this consent is %s and cannot be revoked", c.state)
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
			Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: c.id, TenantID: s.platform,
			Columns: map[string]any{"revoked_at": applier.Now, "revocation_reason": consent.ReasonHolderRevoked},
			Command: applier.Command{Trigger: consent.TriggerRevoke, Actor: holderActor(h), CommandID: commandID + ":consent",
				ReasonCodes: []string{consent.ReasonHolderRevoked}},
		}); err != nil {
			return err
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: h.TransferID,
			TenantID: s.platform, Columns: map[string]any{"terminal_reason_code": ReasonConsentRevoked},
			Command: applier.Command{Trigger: TriggerRevokeConsent, Actor: holderActor(h), CommandID: commandID,
				ReasonCodes: []string{consent.ReasonHolderRevoked}},
		})
		return err
	})
}

// holderActor is the holder of a session, as the audit records them: the
// session, never a person.
func holderActor(h Holder) applier.Actor {
	return applier.Actor{Kind: fsm.ActorHolder, ID: "holder:" + h.SessionID.String()}
}

// CSRFToken is a token bound to a holder session, which the holder's page
// sends back on every change it makes (§23.4, binding guarantee B5). The
// cookie is already SameSite=Strict; this is the second lock on the same door,
// and it is derived, so nothing is stored for it.
func (s *Service) CSRFToken(h Holder) (string, error) {
	sum, _, err := s.digests.HMAC(digest.PurposeIndex, []byte("ukyc/holder-csrf/v1|"+h.SessionID.String()))
	if err != nil {
		return "", fmt.Errorf("transfer: derive the holder's token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

// CheckCSRF refuses a change that did not come from the holder's own page.
func (s *Service) CheckCSRF(h Holder, token string) error {
	want, err := s.CSRFToken(h)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(token)) != 1 {
		return &fsm.Error{Code: fsm.CodeForbidden, Reason: "CSRF_TOKEN_INVALID",
			Message: "this request did not come from the holder's page"}
	}
	return nil
}
