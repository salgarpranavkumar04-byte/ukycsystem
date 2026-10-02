package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/institution"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/verifier"
)

// Pre-disclosure acceptance (§30.14 rows 20–21, 04 §15.9, 09 §28.4).
//
// The holder has been verified; now the relier's own policy decides whether to
// accept this credential at all, on metadata alone. Nothing of the person is
// read here, and nothing is disclosed: a rejection costs the holder nothing
// but the transfer.

// Reason codes pre-disclosure records.
const (
	ReasonPolicyRejected = "POLICY_REJECTED"
	ReasonNoPolicy       = "RELYING_POLICY_NOT_CONFIGURED"
)

// PreDiscloseDue leases a verified transfer and decides it.
func (va *Validator) PreDiscloseDue(ctx context.Context, id uuid.UUID) error {
	leased, err := va.leaseFor(ctx, id, StateHolderVerified)
	if err != nil || !leased {
		return err
	}
	defer va.release(ctx, id)
	return va.PreDisclose(ctx, id)
}

// PreDisclose applies the relier's policy to a verified transfer.
func (va *Validator) PreDisclose(ctx context.Context, id uuid.UUID) error {
	t, err := va.load(ctx, id)
	if err != nil {
		return err
	}
	if t.state != StateHolderVerified {
		return nil // another worker, or the holder, moved it
	}
	in, err := va.preDisclosureInput(ctx, t)
	if err != nil {
		return err
	}
	pol, err := va.policies.Current(t.relier)
	if err != nil {
		return fmt.Errorf("transfer: read the relier's policy: %w", err)
	}
	decision := pol.PreDisclose(in)

	trigger, reasons := TriggerAcceptPreDisclosure, []string(nil)
	if decision.Outcome != policy.OutcomeAccept {
		trigger, reasons = TriggerRejectPreDisclosure, decision.ReasonCodes
	}
	cmd := "pre-disclose:" + t.id.String()
	return va.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		// The consent is locked with the transfer, because a refusal takes it
		// back in the same unit.
		c, err := va.svc.consentOf(ctx, u.Tx(), t.id)
		if err != nil {
			return err
		}
		if err := u.Lock(ctx, va.svc.lock(t.id), consent.LockRef(va.svc.platform, c.id)); err != nil {
			return err
		}
		var state string
		if err = u.Tx().QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`,
			t.id).Scan(&state); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StateHolderVerified {
			return nil
		}
		// The decision is the platform's record, taken for the relier: its own
		// audit export can hold no transfer, and this is a transfer's fact.
		recorded, err := va.decisions.RecordIn(ctx, u, policy.RecordRequest{
			TenantID: va.svc.platform, InstitutionID: t.relier, TransferSessionID: t.id,
			Decision: decision, Actor: va.svc.service(), CommandID: cmd + ":decision",
		})
		if err != nil {
			return err
		}
		columns := map[string]any{"pre_disclosure_decision_id": recorded.DecisionID}
		if trigger == TriggerRejectPreDisclosure {
			columns["terminal_reason_code"] = ReasonPolicyRejected
			if err := va.svc.revokeConsentIn(ctx, u, t.id); err != nil {
				return err
			}
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: t.id,
			TenantID: va.svc.platform, Columns: columns,
			Command: applier.Command{Trigger: trigger, Actor: va.svc.service(), CommandID: cmd, ReasonCodes: reasons,
				PolicyVersion: decision.PolicyVersion},
		})
		return err
	})
}

// preDisclosureInput gathers the metadata the relier decides on: who issued,
// whether the registry still permits them to, what the credential rests on,
// and what produced the evidence behind it.
func (va *Validator) preDisclosureInput(ctx context.Context, t transferRow) (policy.PreDisclosureInput, error) {
	in := policy.PreDisclosureInput{Purpose: t.purpose, Issuer: t.issuer}
	var (
		state    string
		canIssue bool
	)
	if err := va.svc.db.QueryRow(ctx, `SELECT state, can_issue FROM institutions WHERE institution_id = $1`,
		t.issuer).Scan(&state, &canIssue); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the issuer: %w", err)
	}
	in.Trusted = institution.State(state) == institution.StateActive && canIssue

	var signed []byte
	if err := va.svc.db.QueryRow(ctx, `SELECT signed_bytes FROM credentials WHERE credential_id = $1`,
		t.credential).Scan(&signed); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the credential: %w", err)
	}
	var obj struct {
		Payload portable.Payload `json:"payload"`
	}
	if err := json.Unmarshal(signed, &obj); err != nil {
		return policy.PreDisclosureInput{}, fmt.Errorf("transfer: read the credential's payload: %w", err)
	}
	in.EvidenceBasis = obj.Payload.EvidenceBasis
	in.ProviderClasses = providerClasses(obj.Payload.VerificationSummary)
	return in, nil
}

// providerClasses is every class behind the credential's own evidence, as its
// verification summary records them.
func providerClasses(s portable.VerificationSummary) []verification.ProviderClass {
	var out []verification.ProviderClass
	add := func(c string) {
		if c == "" {
			return
		}
		class := verification.ProviderClass(c)
		for _, seen := range out {
			if seen == class {
				return
			}
		}
		out = append(out, class)
	}
	for _, c := range s.Document.ProviderClasses {
		add(c)
	}
	if s.InitialLiveness != nil {
		add(s.InitialLiveness.ProviderClass)
	}
	if s.IdentityMatch != nil {
		add(s.IdentityMatch.ProviderClass)
	}
	return out
}

// revokeConsentIn ends a consent whose transfer has been refused, so nothing
// the holder gave stands behind a transfer that is over.
func (s *Service) revokeConsentIn(ctx context.Context, u *applier.Unit, transferID uuid.UUID) error {
	var (
		consentID uuid.UUID
		state     string
	)
	switch err := u.Tx().QueryRow(ctx, `SELECT consent_id, state FROM consents WHERE transfer_session_id = $1`,
		transferID).Scan(&consentID, &state); {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		return fmt.Errorf("transfer: read the consent: %w", err)
	}
	change, ok := consentEnd(TriggerCancel, consent.State(state))
	if !ok {
		return nil
	}
	change.Columns["revocation_reason"] = consent.ReasonSessionFailed
	change.Command.ReasonCodes = []string{consent.ReasonSessionFailed}
	change.Table, change.IDColumn, change.ID, change.TenantID = "consents", "consent_id", consentID, s.platform
	change.Machine = consent.Machine
	change.Command.Actor, change.Command.CommandID = s.service(), "end:"+transferID.String()+":consent"
	_, err := applier.ApplyIn(ctx, u, change)
	return err
}

// Authorization (§30.14 row 24, §24.5, §15.7).
//
// Everything is checked again, from PostgreSQL and never from a cache, in the
// transaction that authorizes: the credential's status and key, the consent,
// and the transfer itself. What was true when the holder started is not what
// authorizes a disclosure; what is true now is.

// ReceiptSigner signs presentation receipts with the platform's
// presentation_binding key. It is the platform's own statement that this
// credential was presented to this relier — not an issuer signature, and
// nothing about whether the claims are true (04 §15.5).
type ReceiptSigner interface {
	signing.Signer
}

// AuthorizeDue leases an accepted transfer and authorizes it.
func (va *Validator) AuthorizeDue(ctx context.Context, id uuid.UUID) error {
	leased, err := va.leaseFor(ctx, id, StatePreDisclosureAccepted)
	if err != nil || !leased {
		return err
	}
	defer va.release(ctx, id)
	return va.Authorize(ctx, id)
}

// Authorize re-checks and authorizes a transfer the relier's policy accepted.
func (va *Validator) Authorize(ctx context.Context, id uuid.UUID) error {
	if va.receipts == nil {
		return fsm.PreconditionFailed("PRESENTATION_RECEIPTS_UNAVAILABLE",
			"this deployment cannot sign presentation receipts")
	}
	t, err := va.load(ctx, id)
	if err != nil {
		return err
	}
	if t.state != StatePreDisclosureAccepted {
		return nil
	}
	recheck, err := va.recheck(ctx, t)
	if errors.Is(err, ErrNotYet) {
		// The platform's own view is stale. Nothing is decided on it, and
		// nothing is held against the transfer: the next sweep tries again.
		return nil
	}
	if err != nil {
		return err
	}
	if recheck.trigger != TriggerAuthorize {
		return va.settle(ctx, t, settlement{
			trigger: recheck.trigger, reason: recheck.reason, evidence: verification.EvidenceCredentialValidity,
			result: verification.ResultFail, input: recheck.digest,
		})
	}

	authorizationID := uuid.Must(uuid.NewV7())
	receipt, err := va.receipt(t, recheck)
	if err != nil {
		// The receipt's signer is unavailable: the transfer stays where it is
		// and is tried again (F32). Nothing is authorized without a receipt.
		return err
	}
	return va.issueAuthorization(ctx, t, authorizationID, recheck, receipt)
}

// ErrNotYet is a re-check that cannot be made now — the registry or the
// issuer's list is not fresh enough to judge by. Nothing is decided and
// nothing moves: the worker tries again. §30.14 offers no terminal for it from
// PRE_DISCLOSURE_ACCEPTED, and inventing one would end a transfer for the
// platform's own staleness.
var ErrNotYet = errors.New("transfer: the trust data is not fresh enough to authorize on")

// recheckResult is what the re-checks found.
type recheckResult struct {
	trigger fsm.Trigger
	reason  string
	digest  []byte
	// claims are what may be disclosed, and action what the consent allows.
	claims []string
	action string
	// consentID, captureID and the evidence the authorization rests on.
	consentID                    uuid.UUID
	captureID                    uuid.UUID
	liveness, match              uuid.UUID
	authenticity, validity       uuid.UUID
	livenessDigest, matchDigest  []byte
	credentialDigest             []byte
	purpose, rpNonceDigestBase64 string
	// deviceBinding is present when the holder's own device approved this
	// presentation (P2.4). Absent is not a failure: a holder who never
	// enrolled a device is verified the way Phase 1 verified them, which is
	// what OD-25 decided — a device key adds to the holder check.
	//
	// Nothing sets it yet. The mechanism is built and tested in
	// `internal/devicekey` and `internal/domain/holderdevice` — a proof bound
	// to the receipt's own digest, so it cannot be moved to another
	// presentation — and what remains is the holder-channel route by which a
	// holder answers the challenge. Until that exists this stays nil and the
	// receipt carries no binding, rather than carrying an empty one.
	deviceBinding *portable.DeviceBinding
}

// recheck is §15.7 at authorization: what the credential is now, and then what
// the transfer rests on — the consent among it.
func (va *Validator) recheck(ctx context.Context, t transferRow) (recheckResult, error) {
	out, err := va.credentialRecheck(ctx, t)
	if err != nil || out.trigger != TriggerAuthorize {
		return out, err
	}
	if err := va.authorizationSubject(ctx, t, &out); err != nil {
		return out, err
	}
	// What the holder's own device approved, if they have one. Absent is not a
	// failure: OD-25 made a device key an addition to the holder check, so a
	// holder who never enrolled one is verified the way Phase 1 verified them.
	binding, err := va.svc.deviceBindingOf(ctx, t.id)
	if err != nil {
		return out, err
	}
	out.deviceBinding = binding
	return out, nil
}

// credentialRecheck is the part of §15.7 about the credential itself: its
// authenticity and status now, its validity, and the freshness of the list
// that says so. It is asked again at release, where the question is the same.
func (va *Validator) credentialRecheck(ctx context.Context, t transferRow) (recheckResult, error) {
	out := recheckResult{trigger: TriggerAuthorize, purpose: t.purpose}
	res, env, err := va.verify(ctx, t)
	if err != nil {
		return recheckResult{}, err
	}
	digest := sha256.Sum256(env.Signed)
	out.digest, out.credentialDigest = digest[:], digest[:]
	switch {
	case res.Verdict == verifier.Unknown || res.Payload == nil:
		// The platform cannot say. That is its own staleness, not a fault in
		// the credential, and nothing is decided on it.
		out.reason = firstReason(res.ReasonCodes, "SNAPSHOT_UNKNOWN")
		return out, ErrNotYet
	case res.Verdict != verifier.Valid:
		out.trigger, out.reason = TriggerCredentialInvalid, firstReason(res.ReasonCodes, verifier.ReasonSignatureInvalid)
		return out, nil
	}
	p := *res.Payload

	last, _ := va.v.Accepted()
	snap, err := va.provider.Latest(ctx, last)
	if err != nil {
		return out, ErrNotYet
	}
	list, err := credential.LatestList(ctx, va.registryDB, t.issuer, p.Status.ListID)
	if err != nil {
		if fsm.IsCode(err, fsm.CodeNotFound) {
			out.reason = "STATUS_LIST_NOT_PUBLISHED"
			return out, ErrNotYet
		}
		return recheckResult{}, err
	}
	st := va.v.Status(p, t.issuer.String(), list.SignedBytes, list.Signature, snap)
	switch {
	case st.Verdict != verifier.Valid:
		out.reason = firstReason(st.ReasonCodes, "STATUS_LIST_UNUSABLE")
		return out, ErrNotYet
	case st.Status == verifier.StatusRevoked:
		out.trigger, out.reason = TriggerCredentialRevoked, ReasonRevoked
		return out, nil
	case st.Status == verifier.StatusSuspended:
		out.trigger, out.reason = TriggerCredentialInvalid, ReasonSuspended
		return out, nil
	case st.Status == verifier.StatusSuperseded:
		out.trigger, out.reason = TriggerCredentialInvalid, ReasonSuperseded
		return out, nil
	}
	if reason, err := va.v.Validity(p); err != nil {
		if reason == verifier.ReasonExpired {
			out.trigger, out.reason = TriggerCredentialExpired, ReasonExpiredCredential
			return out, nil
		}
		out.trigger, out.reason = TriggerCredentialInvalid, reason
		return out, nil
	}
	// The relier's own bound on how old the status it relies on may be. The
	// verifier applies the platform's; this applies the relier's, if stricter.
	if err := va.statusFresh(t, list); err != nil {
		return out, ErrNotYet
	}
	claims, ok := disclosable(p, t)
	if !ok {
		out.trigger, out.reason = TriggerCredentialInvalid, ReasonNoRequestedClaims
		return out, nil
	}
	out.claims, out.action = claims, actionMaterialize
	if t.linkOnly {
		out.claims, out.action = []string{}, actionLinkOnly
	}
	out.rpNonceDigestBase64 = base64.RawURLEncoding.EncodeToString(t.rpNonceDigest)
	return out, nil
}

// statusFresh applies the relier's own maximum status age, when it has one.
func (va *Validator) statusFresh(t transferRow, list credential.PublishedList) error {
	pol, err := va.policies.Current(t.relier)
	if err != nil {
		return err
	}
	relying, ok := pol.Relying()
	if !ok || relying.MaxStatusAge <= 0 {
		return nil
	}
	var obj struct {
		Payload portable.StatusListPayload `json:"payload"`
	}
	if err := json.Unmarshal(list.SignedBytes, &obj); err != nil {
		return fmt.Errorf("transfer: read the status list: %w", err)
	}
	published, err := time.Parse(time.RFC3339Nano, obj.Payload.PublishedAt)
	if err != nil {
		return fmt.Errorf("transfer: read the status list's time: %w", err)
	}
	if time.Since(published) > relying.MaxStatusAge {
		return fmt.Errorf("transfer: the status list is older than this relier accepts")
	}
	return nil
}

// authorizationSubject reads what the authorization and its receipt name: the
// consent, the capture, and the evidence the transfer rests on.
func (va *Validator) authorizationSubject(ctx context.Context, t transferRow, out *recheckResult) error {
	var consentState string
	if err := va.svc.db.QueryRow(ctx, `
		SELECT t.consent_id, c.state, t.capture_id, t.liveness_evidence_id, t.holder_match_evidence_id,
		       t.authenticity_evidence_id, t.validity_evidence_id
		  FROM credential_transfer_sessions t JOIN consents c ON c.consent_id = t.consent_id
		 WHERE t.transfer_session_id = $1`, t.id).Scan(&out.consentID, &consentState, &out.captureID, &out.liveness,
		&out.match, &out.authenticity, &out.validity); err != nil {
		return fmt.Errorf("transfer: read what the transfer rests on: %w", err)
	}
	if consent.State(consentState) != consent.StateGranted {
		// The holder took it back, or it lapsed, between verification and now.
		out.trigger, out.reason = TriggerRevokeConsent, ReasonConsentRevoked
		return nil
	}
	// The receipt names the evidence by a digest of the record's own keyed
	// input digest: enough for a relier to tie the receipt to the evidence
	// summary it is given, and nothing that can be reversed to a capture.
	for id, into := range map[uuid.UUID]*[]byte{out.liveness: &out.livenessDigest, out.match: &out.matchDigest} {
		var keyed []byte
		if err := va.svc.db.QueryRow(ctx, `SELECT input_digest FROM evidence WHERE evidence_id = $1`, id).
			Scan(&keyed); err != nil {
			return fmt.Errorf("transfer: read the holder evidence: %w", err)
		}
		sum := sha256.Sum256(append([]byte("ukyc/presentation-evidence/v1|"+id.String()+"|"), keyed...))
		*into = sum[:]
	}
	return nil
}

// receipt signs the platform's statement that this presentation happened
// (§15.5). It is signed before anything is written: a receipt that cannot be
// signed authorizes nothing.
//
// A device binding (P2.4), when the holder has one, is carried in the payload:
// the platform's signature attests the platform's own part, and the binding is
// how a relier knows a holder-held key approved *this* presentation. The
// platform cannot forge that half.
func (va *Validator) receipt(t transferRow, r recheckResult) (StoredReceipt, error) {
	payload := portable.PresentationReceiptPayload{
		PresentationID: t.id.String(), AudienceInstitutionID: t.relier.String(),
		RPNonceDigest: r.rpNonceDigestBase64, PurposeCode: r.purpose,
		CredentialDigest: base64.RawURLEncoding.EncodeToString(r.credentialDigest),
		HolderVerification: portable.HolderVerificationRef{
			CaptureID:              r.captureID.String(),
			LivenessEvidenceDigest: base64.RawURLEncoding.EncodeToString(r.livenessDigest),
			MatchEvidenceDigest:    base64.RawURLEncoding.EncodeToString(r.matchDigest),
			Result:                 string(verification.ResultPass),
		},
		ConsentID: r.consentID.String(), DisclosedClaims: r.claims,
		AuthorizedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if payload.DisclosedClaims == nil {
		payload.DisclosedClaims = []string{}
	}
	payload.DeviceBinding = r.deviceBinding
	if payload.DeviceBinding != nil &&
		payload.DeviceBinding.BindingDigest == "" {
		// Belt and braces: a binding with no digest is not a binding, and a
		// relier cannot check it. Better no claim than an uncheckable one.
		return StoredReceipt{}, errors.New("transfer: a device binding with no digest")
	}
	sig, err := signing.Sign(va.receipts, signing.CtxPresentationReceipt,
		signing.Header{Typ: portable.PresentationReceiptHeaderType}, payload)
	if err != nil {
		return StoredReceipt{}, fmt.Errorf("transfer: sign the presentation receipt: %w", err)
	}
	return StoredReceipt{
		SignedBytes: base64.RawURLEncoding.EncodeToString(sig.SignedBytes),
		Sig:         base64.RawURLEncoding.EncodeToString(sig.Bytes),
		KeyID:       sig.KeyID,
	}, nil
}

// StoredReceipt is a presentation receipt as the transfer keeps it. The signed
// bytes are kept base64url and never as jsonb: a signature is over exact
// bytes, and a database that reformats them would break it.
type StoredReceipt struct {
	SignedBytes string `json:"signed_bytes"`
	Sig         string `json:"sig"`
	KeyID       string `json:"key_id"`
}

// Receipt returns the signed bytes and signature as they were signed.
func (r StoredReceipt) Receipt() (signed, sig []byte, err error) {
	if signed, err = base64.RawURLEncoding.DecodeString(r.SignedBytes); err != nil {
		return nil, nil, fmt.Errorf("transfer: the receipt is not base64url: %w", err)
	}
	if sig, err = base64.RawURLEncoding.DecodeString(r.Sig); err != nil {
		return nil, nil, fmt.Errorf("transfer: the receipt's signature is not base64url: %w", err)
	}
	return signed, sig, nil
}

// issueAuthorization writes the authorization, consumes the consent and the
// evidence it rests on, stores the receipt and moves the transfer — one unit,
// so a relier can never hold an authorization for a consent that was not
// consumed for it.
func (va *Validator) issueAuthorization(ctx context.Context, t transferRow, authorizationID uuid.UUID,
	r recheckResult, receipt StoredReceipt) error {
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		return fmt.Errorf("transfer: encode the presentation receipt: %w", err)
	}
	cmd := "authorize:" + t.id.String()
	expires := time.Now().Add(va.svc.opts.AuthorizationTTL).UTC().Truncate(time.Microsecond)
	return va.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		refs := []applier.LockRef{va.svc.lock(t.id), consent.LockRef(va.svc.platform, r.consentID)}
		for _, id := range []uuid.UUID{r.authenticity, r.validity, r.liveness, r.match} {
			refs = append(refs, verification.EvidenceLockRef(va.svc.platform, id))
		}
		if err := u.Lock(ctx, refs...); err != nil {
			return err
		}
		var state, consentState string
		if err := u.Tx().QueryRow(ctx, `
			SELECT t.state, c.state FROM credential_transfer_sessions t JOIN consents c ON c.consent_id = t.consent_id
			 WHERE t.transfer_session_id = $1`, t.id).Scan(&state, &consentState); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != StatePreDisclosureAccepted {
			return nil
		}
		if consent.State(consentState) != consent.StateGranted {
			// It changed between the re-check and this transaction. HG-CONSENT
			// is checked here, inside the transaction, for exactly this.
			return fsm.PreconditionFailed(ReasonConsentRevoked, "this consent is %s", consentState)
		}
		if _, err := applier.CreateIn(ctx, u, applier.Creation[AuthorizationState]{
			Machine: AuthorizationMachine, Table: "authorizations", IDColumn: "authorization_id",
			ID: authorizationID, TenantID: va.svc.platform, InstitutionID: &t.relier,
			Command: applier.Command{Trigger: TriggerIssueAuthorization, Actor: va.svc.service(), CommandID: cmd + ":authorization"},
			Insert: func(ctx context.Context, tx pgx.Tx, state AuthorizationState) error {
				_, err := tx.Exec(ctx, `
					INSERT INTO authorizations (authorization_id, tenant_id, transfer_session_id, consent_id,
						audience_institution_id, purpose_code, action, disclosed_claims, credential_digest, expires_at, state)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
					authorizationID, va.svc.platform, t.id, r.consentID, t.relier, r.purpose, r.action,
					r.claims, r.credentialDigest, expires, string(state))
				return err
			},
		}); err != nil {
			return err
		}
		if _, err := applier.ApplyIn(ctx, u, applier.Change[consent.State]{
			Machine: consent.Machine, Table: "consents", IDColumn: "consent_id", ID: r.consentID, TenantID: va.svc.platform,
			// The consent names what used it: this authorization, once.
			Columns: map[string]any{"consumed_at": applier.Now, "consumed_by": authorizationID},
			Command: applier.Command{Trigger: consent.TriggerConsume, Actor: va.svc.service(), CommandID: cmd + ":consent"},
		}); err != nil {
			return err
		}
		// The evidence this authorization rests on is spent with it: none of it
		// can be counted towards a second disclosure.
		for _, id := range []uuid.UUID{r.authenticity, r.validity, r.liveness, r.match} {
			if err := va.evidence.ConsumeEvidenceIn(ctx, u, va.svc.platform, id, authorizationID, cmd); err != nil {
				return err
			}
		}
		_, err := applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: t.id,
			TenantID: va.svc.platform,
			Columns: map[string]any{"authorization_id": authorizationID, "authorized_at": applier.Now,
				"presentation_receipt": receiptJSON},
			Command: applier.Command{Trigger: TriggerAuthorize, Actor: va.svc.service(), CommandID: cmd},
		})
		return err
	})
}
