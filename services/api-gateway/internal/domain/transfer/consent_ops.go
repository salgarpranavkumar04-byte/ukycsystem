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
	// Standing is the separate permission the holder may also give, rendered
	// and digested like the disclosure. It is absent where there is nothing to
	// stand for — a link-only presentation discloses no claims.
	Standing *StandingView
}

// StandingView is the standing permission as the holder is shown it.
type StandingView struct {
	Text       string
	Digest     string
	ValidUntil string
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
		 WHERE c.transfer_session_id = $1 AND c.consent_type = 'TRANSFER_DISCLOSURE'`, transferID).Scan(&c.id, &state, &raw, &c.expired, &c.relierName, &c.issuerName)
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
	if !h.AtLeast(ScopeSelected) {
		return ConsentView{}, scopeError(ScopeSelected, h)
	}
	c, err := s.consentOf(ctx, s.db, h.TransferID)
	if err != nil {
		return ConsentView{}, err
	}
	v, err := c.view()
	if err != nil {
		return ConsentView{}, err
	}
	// The standing permission is offered alongside, as its own question, from
	// the record drafted when the transfer was validated. Once answered it is
	// no longer an offer.
	r, found, err := s.standingConsent(ctx, s.db, h.TransferID)
	if err != nil || !found || r.state != consent.StateRequested {
		return v, err
	}
	artefact, text, err := StandingArtefact(c.artefact, c.relierName, c.issuerName, r.validUntil)
	if err != nil {
		return v, nil
	}
	v.Standing = &StandingView{Text: text, Digest: artefact.RenderedTextDigest, ValidUntil: r.validUntil}
	return v, nil
}

// ConsentDecision is the holder confirming or declining what they were shown.
type ConsentDecision struct {
	Holder Holder
	// Digest is the digest of the text the holder was shown: a capture that
	// does not present it is refused (§23.4, binding guarantee B1).
	Digest string
	// AllowUpdates is the holder also granting the standing permission they
	// were shown on its own page (18 §G.3, OD-19): if what was verified about
	// them changes, the relier may be sent the new answer without asking them
	// again. It is off unless they choose it, and `StandingDigest` must be the
	// digest of that page, for the same reason the disclosure's is.
	AllowUpdates   bool
	StandingDigest string
	CommandID      string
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
	if !in.Holder.AtLeast(ScopeSelected) {
		return scopeError(ScopeSelected, in.Holder)
	}
	if in.CommandID == "" {
		return errors.New("transfer: a consent decision names its command")
	}
	standing, err := s.standingLocks(ctx, in.Holder.TransferID)
	if err != nil {
		return err
	}
	return s.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		c, err := s.consentOf(ctx, u.Tx(), in.Holder.TransferID)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, append([]applier.LockRef{s.lock(in.Holder.TransferID),
			consent.LockRef(s.platform, c.id)}, standing...)...); err != nil {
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
		// The standing permission is answered with the disclosure, on its own
		// page: the holder may send this disclosure without standing for the
		// next one, and a refusal of the disclosure refuses both.
		if err := s.captureStanding(ctx, u, in, c, capture && in.AllowUpdates); err != nil {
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

// captureStanding answers the standing permission the holder was offered: the
// same rule as the disclosure's — what was agreed to must be what was shown —
// applied to its own page.
func (s *Service) captureStanding(ctx context.Context, u *applier.Unit, in ConsentDecision, c consentRow,
	allow bool) error {
	r, found, err := s.standingConsent(ctx, u.Tx(), in.Holder.TransferID)
	if err != nil || !found || r.state != consent.StateRequested {
		return err
	}
	if !allow {
		// Offered and declined. The disclosure still goes ahead; only the
		// permission to be updated does not.
		_, err = applier.ApplyIn(ctx, u, applier.Change[consent.State]{
			Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: r.id, TenantID: s.platform,
			Columns: map[string]any{"denied_at": applier.Now},
			Command: applier.Command{Trigger: consent.TriggerDeny, Actor: holderActor(in.Holder),
				CommandID: in.CommandID + ":standing"},
		})
		return err
	}
	artefact, text, err := StandingArtefact(c.artefact, c.relierName, c.issuerName, r.validUntil)
	if err != nil {
		return fsm.PreconditionFailed(ReasonStandingNotOffered, "%v", err)
	}
	sum := sha256.Sum256([]byte(text))
	digest := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(digest), []byte(in.StandingDigest)) != 1 ||
		artefact.RenderedTextDigest != digest {
		return fsm.PreconditionFailed(ReasonConsentTextMismatch,
			"this is not the standing permission that was shown")
	}
	_, err = applier.ApplyIn(ctx, u, applier.Change[consent.State]{
		Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: r.id, TenantID: s.platform,
		Columns: map[string]any{"captured_at": applier.Now},
		Command: applier.Command{Trigger: consent.TriggerCapture, Actor: holderActor(in.Holder),
			CommandID: in.CommandID + ":standing"},
	})
	return err
}

// ReasonStandingNotOffered is a standing permission asked for where there is
// nothing to stand for: a link-only presentation discloses no claims.
const ReasonStandingNotOffered = "STANDING_NOT_OFFERED"

// RevokeConsent is the holder taking back a granted consent before it is used
// (§30.14: HOLDER_VERIFIED or PRE_DISCLOSURE_ACCEPTED → CONSENT_REVOKED).
func (s *Service) RevokeConsent(ctx context.Context, h Holder, commandID string) error {
	if !h.AtLeast(ScopeVerifiedHolder) {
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
		if err := s.endStanding(ctx, u, h.TransferID, consent.TriggerRevoke, consent.ReasonHolderRevoked,
			commandID, holderActor(h)); err != nil {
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

// standing is the holder's standing permission for a transfer, if they gave
// one.
type standingRow struct {
	id         uuid.UUID
	state      consent.State
	claims     []string
	expired    bool
	validUntil string
}

func (s *Service) standingConsent(ctx context.Context, q Reader, transferID uuid.UUID) (standingRow, bool, error) {
	var (
		r     standingRow
		state string
	)
	err := q.QueryRow(ctx, `
		SELECT consent_id, state, coalesce(standing_claims, '{}'), valid_until <= now(),
		       to_char(valid_until at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		  FROM consents WHERE transfer_session_id = $1 AND consent_type = $2`,
		transferID, string(consent.TypeUpdateDelivery)).Scan(&r.id, &state, &r.claims, &r.expired, &r.validUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return standingRow{}, false, nil
	}
	if err != nil {
		return standingRow{}, false, fmt.Errorf("transfer: read the standing permission: %w", err)
	}
	r.state = consent.State(state)
	return r, true, nil
}

// grantStanding makes the holder's standing permission usable, in the same
// unit as the disclosure's grant.
func (s *Service) grantStanding(ctx context.Context, u *applier.Unit, in CaptureInput, transferID uuid.UUID) error {
	r, found, err := s.standingConsent(ctx, u.Tx(), transferID)
	if err != nil || !found || r.state != consent.StateCaptured {
		return err
	}
	_, err = applier.ApplyIn(ctx, u, applier.Change[consent.State]{
		Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: r.id, TenantID: s.platform,
		Columns: map[string]any{"granted_at": applier.Now, "granted_by": "holder:" + in.Holder.SessionID.String()},
		Command: applier.Command{Trigger: consent.TriggerVerify, Actor: s.service(),
			CommandID: in.CommandID + ":standing"},
	})
	return err
}

// endStanding withdraws or revokes the standing permission with whatever ended
// the reliance it belonged to. A permission that stands must not outlive the
// presentation it was given for.
func (s *Service) endStanding(ctx context.Context, u *applier.Unit, transferID uuid.UUID,
	trigger fsm.Trigger, reason, commandID string, actor applier.Actor) error {
	r, found, err := s.standingConsent(ctx, u.Tx(), transferID)
	if err != nil || !found {
		return err
	}
	if r.state != consent.StateGranted && r.state != consent.StateCaptured {
		return nil
	}
	columns := map[string]any{}
	switch trigger {
	case consent.TriggerWithdraw:
		// A standing permission is never consumed, so the machine's withdrawal
		// (which follows a use) does not apply to it: the holder taking it
		// back is a revocation, with their own reason on it.
		if r.state != consent.StateGranted && r.state != consent.StateCaptured {
			return nil
		}
		trigger = consent.TriggerRevoke
		columns["revoked_at"] = applier.Now
		columns["revocation_reason"] = consent.ReasonHolderRevoked
		reason = consent.ReasonHolderRevoked
	case consent.TriggerRevoke:
		columns["revoked_at"] = applier.Now
		columns["revocation_reason"] = reason
	case consent.TriggerExpire:
		columns["expired_at"] = applier.Now
	}
	var codes []string
	if reason != "" {
		codes = []string{reason}
	}
	_, err = applier.ApplyIn(ctx, u, applier.Change[consent.State]{
		Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: r.id, TenantID: s.platform,
		Columns: columns,
		Command: applier.Command{Trigger: trigger, Actor: actor, CommandID: commandID + ":standing",
			ReasonCodes: codes},
	})
	return err
}

// standingLocks is the standing permission's lock, if the transfer has one.
// Every unit that may move it must take it up front, as the kernel requires.
func (s *Service) standingLocks(ctx context.Context, transferID uuid.UUID) ([]applier.LockRef, error) {
	r, found, err := s.standingConsent(ctx, s.db, transferID)
	if err != nil || !found {
		return nil, err
	}
	return []applier.LockRef{consent.LockRef(s.platform, r.id)}, nil
}
