package transfer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/trust"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/applier"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/verifier"
)

// Validation (§30.14 rows 4–11; assertions A and B of §15.4).
//
// The platform runs the same isolated verifier a relier would, over a snapshot
// of the registry read through the ukyc_verifier role, and the issuer's
// published status list. Nothing of the credential reaches the relier here:
// what the holder chose is checked before the holder is asked for anything
// else (N1, verify before collecting).

// Reason codes validation records.
const (
	ReasonEnvironmentMismatch = "ENVIRONMENT_MISMATCH"
	ReasonAssuranceBelow      = "ASSURANCE_BELOW_MINIMUM"
	ReasonNoRequestedClaims   = "NO_REQUESTED_CLAIMS"
	ReasonSuspended           = "CREDENTIAL_SUSPENDED"
	ReasonSuperseded          = "CREDENTIAL_SUPERSEDED"
	ReasonTrustDataStale      = "TRUST_DATA_STALE"
	ReasonRevoked             = "CREDENTIAL_REVOKED"
	ReasonExpiredCredential   = "CREDENTIAL_EXPIRED"
	// ReasonNoSelection and ReasonBindingMismatch belong to the device binding
	// (P2.4): nothing to bind to yet, and a proof of another presentation.
	ReasonNoSelection     = "NO_CREDENTIAL_SELECTED"
	ReasonBindingMismatch = "DEVICE_BINDING_MISMATCH"
)

// registryReader is the verifier's pool: what the snapshot provider reads the
// registry with, and what the published status lists are read with.
type registryReader interface {
	trust.DB
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Policies gives the relier's current policy, whose version the consent
// artefact records.
type Policies interface {
	Current(institutionID uuid.UUID) (*policy.Policy, error)
}

// ValidatorOptions tune validation. Zero values take the design's.
type ValidatorOptions struct {
	Env string
	// Receipts signs presentation receipts (the platform's
	// presentation_binding key, held by the trust agent). A validator without
	// one validates and decides but authorizes nothing.
	Receipts ReceiptSigner
	// Name identifies this worker in leases.
	Name string
	// Attempts is how many times UNKNOWN is retried before INCONCLUSIVE
	// (§30.14: WORKER(3)); RetryAfter spaces them, so three span two minutes.
	Attempts   int
	RetryAfter time.Duration
	Lease      time.Duration
	// Now is the clock the verifier judges validity and snapshot freshness by.
	// It defaults to time.Now, and the gateway never sets it.
	//
	// It is here because validity is the one verdict that changes with nothing
	// but time: §14.4 refuses to issue a credential that is already expired, so
	// the expiry path (F18) cannot be reached by arranging data, only by asking
	// later. The verifier has carried its own clock from the start for this
	// reason; this passes it through.
	Now func() time.Time
}

func (o *ValidatorOptions) defaults() {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Attempts == 0 {
		o.Attempts = 3
	}
	if o.RetryAfter == 0 {
		o.RetryAfter = time.Minute
	}
	if o.Lease == 0 {
		o.Lease = 30 * time.Second
	}
}

// Validator checks the selected credential and drafts the consent.
type Validator struct {
	svc *Service
	// registryDB is the verifier's own pool: the registry and the published
	// lists, and nothing of any institution's.
	registryDB registryReader
	provider   *trust.SnapshotProvider
	v          *verifier.Verifier
	evidence   *verification.Checks
	policies   Policies
	decisions  *policy.Decisions
	// receipts signs presentation receipts with the platform's
	// presentation_binding key. Without it nothing is authorized.
	receipts ReceiptSigner
	opts     ValidatorOptions
}

// NewValidator builds the validator. registryDB is the verifier's own pool,
// which may read the registry and the published lists and nothing else.
func NewValidator(svc *Service, registryDB registryReader, registryID string, roots []trust.Root, evidence *verification.Checks,
	policies Policies, opts ValidatorOptions) (*Validator, error) {
	if svc == nil || registryDB == nil || evidence == nil || policies == nil {
		return nil, errors.New("transfer: a validator needs the transfer service, the verifier's pool, evidence and policies")
	}
	opts.defaults()
	if strings.TrimSpace(opts.Env) == "" || strings.TrimSpace(opts.Name) == "" {
		return nil, errors.New("transfer: a validator names its environment and itself")
	}
	provider, err := trust.NewSnapshotProvider(registryDB, registryID, roots)
	if err != nil {
		return nil, err
	}
	v, err := verifier.New(verifier.Config{Environment: opts.Env, Version: "ukyc-verifier-v1", Now: opts.Now})
	if err != nil {
		return nil, err
	}
	decisions, err := policy.NewDecisions(svc.app)
	if err != nil {
		return nil, err
	}
	if opts.Receipts != nil && opts.Receipts.Purpose() != signing.PurposePresentationBinding {
		return nil, fmt.Errorf("transfer: presentation receipts are signed by a presentation_binding key, not %s",
			opts.Receipts.Purpose())
	}
	return &Validator{svc: svc, registryDB: registryDB, provider: provider, v: v, evidence: evidence, policies: policies,
		decisions: decisions, receipts: opts.Receipts, opts: opts}, nil
}

// transferRow is what validation reads about a transfer.
type transferRow struct {
	id, relier, issuer, credential, lineage uuid.UUID
	holderSession                           *uuid.UUID
	state                                   State
	purpose, minAssurance                   string
	claims                                  []string
	linkOnly                                bool
	attempts                                int
	expiresAt                               time.Time
	rpNonceDigest                           []byte
	relierName, issuerName                  string
}

func (va *Validator) load(ctx context.Context, id uuid.UUID) (transferRow, error) {
	var t transferRow
	var state string
	err := va.svc.db.QueryRow(ctx, `
		SELECT t.transfer_session_id, t.relying_institution_id, t.issuer_institution_id, t.credential_id, t.credential_lineage_id,
		       t.holder_session_id, t.state, t.purpose_code, t.min_assurance, t.requested_claims, t.link_only,
		       t.validation_attempts, t.expires_at, t.rp_nonce_digest, r.display_name, i.display_name
		  FROM credential_transfer_sessions t
		  JOIN institutions r ON r.institution_id = t.relying_institution_id
		  JOIN institutions i ON i.institution_id = t.issuer_institution_id
		 WHERE t.transfer_session_id = $1`, id).Scan(&t.id, &t.relier, &t.issuer, &t.credential, &t.lineage,
		&t.holderSession, &state, &t.purpose, &t.minAssurance, &t.claims, &t.linkOnly, &t.attempts, &t.expiresAt,
		&t.rpNonceDigest, &t.relierName, &t.issuerName)
	if errors.Is(err, pgx.ErrNoRows) {
		return transferRow{}, fsm.NotFound("transfer %s does not exist", id)
	}
	if err != nil {
		return transferRow{}, fmt.Errorf("transfer: read the transfer to validate: %w", err)
	}
	t.state = State(state)
	return t, nil
}

// ValidateDue leases and validates transfers waiting on validation.
func (va *Validator) ValidateDue(ctx context.Context, id uuid.UUID) error {
	leased, err := va.lease(ctx, id)
	if err != nil || !leased {
		return err
	}
	defer va.release(ctx, id)
	return va.Validate(ctx, id)
}

func (va *Validator) lease(ctx context.Context, id uuid.UUID) (bool, error) {
	return va.leaseFor(ctx, id, StateCredentialSelected, StateIssuerSignatureVerified)
}

// leaseFor claims a transfer for this worker while it is in one of the states
// given, so two workers never carry one transfer at once.
func (va *Validator) leaseFor(ctx context.Context, id uuid.UUID, states ...State) (bool, error) {
	names := make([]string, 0, len(states))
	for _, s := range states {
		names = append(names, string(s))
	}
	tag, err := va.svc.db.Exec(ctx, `
		UPDATE credential_transfer_sessions SET leased_until = now() + make_interval(secs => $3), leased_by = $2
		 WHERE transfer_session_id = $1 AND next_attempt_at <= now() AND (leased_until IS NULL OR leased_until < now())
		   AND state = ANY($4)`, id, va.opts.Name, va.opts.Lease.Seconds(), names)
	if err != nil {
		return false, fmt.Errorf("transfer: lease the transfer: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// release gives the lease back, so the next step does not wait for it to run out.
func (va *Validator) release(ctx context.Context, id uuid.UUID) {
	_, _ = va.svc.db.Exec(ctx, `UPDATE credential_transfer_sessions SET leased_until = NULL, leased_by = NULL
		 WHERE transfer_session_id = $1 AND leased_by = $2`, id, va.opts.Name)
}

// Validate carries a transfer as far as it can: authenticity, then validity,
// then the consent artefact.
func (va *Validator) Validate(ctx context.Context, id uuid.UUID) error {
	for range 2 {
		t, err := va.load(ctx, id)
		if err != nil {
			return err
		}
		switch t.state {
		case StateCredentialSelected:
			if err := va.authenticity(ctx, t); err != nil {
				return err
			}
			// An attempt that did not move it — a retry — is the end of this run.
			after, err := va.load(ctx, id)
			if err != nil || after.state == t.state {
				return err
			}
		case StateIssuerSignatureVerified:
			return va.validity(ctx, t)
		default:
			return nil
		}
	}
	return nil
}

// envelope reads the credential exactly as it was signed and receipted.
func (va *Validator) envelope(ctx context.Context, credentialID uuid.UUID) (verifier.Envelope, error) {
	var (
		signed, sig []byte
		receiptRaw  []byte
	)
	if err := va.svc.db.QueryRow(ctx, `SELECT signed_bytes, signature, receipt FROM credentials WHERE credential_id = $1`,
		credentialID).Scan(&signed, &sig, &receiptRaw); err != nil {
		return verifier.Envelope{}, fmt.Errorf("transfer: read the credential: %w", err)
	}
	var stored credential.StoredReceipt
	if err := json.Unmarshal(receiptRaw, &stored); err != nil {
		return verifier.Envelope{}, fmt.Errorf("transfer: read the credential's receipt: %w", err)
	}
	rs, err1 := base64.RawURLEncoding.DecodeString(stored.SignedBytes)
	rsig, err2 := base64.RawURLEncoding.DecodeString(stored.Sig)
	if err1 != nil || err2 != nil {
		return verifier.Envelope{}, errors.New("transfer: the credential's receipt is not base64url")
	}
	return verifier.Envelope{Signed: signed, Sig: sig, ReceiptSigned: rs, ReceiptSig: rsig}, nil
}

// verify runs the isolated verifier over the latest snapshot.
func (va *Validator) verify(ctx context.Context, t transferRow) (verifier.Result, verifier.Envelope, error) {
	env, err := va.envelope(ctx, t.credential)
	if err != nil {
		return verifier.Result{}, env, err
	}
	last, _ := va.v.Accepted()
	snap, err := va.provider.Latest(ctx, last)
	if err != nil {
		// The registry cannot be read or does not verify: nothing is decided
		// from it, and the attempt is spent.
		return verifier.Result{Verdict: verifier.Unknown, ReasonCodes: []string{verifier.ReasonSnapshotInvalid}}, env, nil
	}
	return va.v.Verify(env, snap), env, nil
}

// authenticity is assertion A (§30.14 rows 4–7).
func (va *Validator) authenticity(ctx context.Context, t transferRow) error {
	res, env, err := va.verify(ctx, t)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(env.Signed)
	switch res.Verdict {
	case verifier.Valid:
		return va.settle(ctx, t, settlement{
			trigger: TriggerSignatureVerified, evidence: verification.EvidenceCredentialAuthenticity,
			result: verification.ResultPass, input: digest[:],
			columns: map[string]any{"verifier_version": res.VerifierVersion, "validation_attempts": 0},
		})
	case verifier.Suspect:
		return va.settle(ctx, t, settlement{
			trigger: TriggerCredentialInvalid, reason: firstReason(res.ReasonCodes, verifier.ReasonCompromiseWindow),
			evidence: verification.EvidenceCredentialAuthenticity, result: verification.ResultFail, input: digest[:],
		})
	case verifier.Unknown:
		return va.retry(ctx, t, verification.EvidenceCredentialAuthenticity, firstReason(res.ReasonCodes, ReasonTrustDataStale), digest[:])
	default:
		// INVALID. A credential of another environment is not a forgery: it is
		// simply not for this deployment (HG-ENV).
		trigger, reason := TriggerSignatureInvalid, firstReason(res.ReasonCodes, verifier.ReasonSignatureInvalid)
		if slices.Contains(res.ReasonCodes, verifier.ReasonEnvironmentMismatch) || slices.Contains(res.ReasonCodes, verifier.ReasonKeyEnvMismatch) {
			trigger, reason = TriggerCredentialInvalid, ReasonEnvironmentMismatch
		}
		return va.settle(ctx, t, settlement{trigger: trigger, reason: reason,
			evidence: verification.EvidenceCredentialAuthenticity, result: verification.ResultFail, input: digest[:]})
	}
}

// validity is assertion B (§30.14 rows 8–11): status, time and assurance.
func (va *Validator) validity(ctx context.Context, t transferRow) error {
	res, env, err := va.verify(ctx, t)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(env.Signed)
	fail := func(trigger fsm.Trigger, reason string) error {
		return va.settle(ctx, t, settlement{trigger: trigger, reason: reason,
			evidence: verification.EvidenceCredentialValidity, result: verification.ResultFail, input: digest[:]})
	}
	if res.Verdict != verifier.Valid || res.Payload == nil {
		// Authenticity was true and is not now: the key's standing changed.
		if res.Verdict == verifier.Unknown {
			return va.retry(ctx, t, verification.EvidenceCredentialValidity, firstReason(res.ReasonCodes, ReasonTrustDataStale), digest[:])
		}
		return fail(TriggerCredentialInvalid, firstReason(res.ReasonCodes, verifier.ReasonSignatureInvalid))
	}
	p := *res.Payload

	last, _ := va.v.Accepted()
	snap, err := va.provider.Latest(ctx, last)
	if err != nil {
		return va.retry(ctx, t, verification.EvidenceCredentialValidity, ReasonTrustDataStale, digest[:])
	}
	list, err := credential.LatestList(ctx, va.registryDB, t.issuer, p.Status.ListID)
	if err != nil {
		if fsm.IsCode(err, fsm.CodeNotFound) {
			return va.retry(ctx, t, verification.EvidenceCredentialValidity, ReasonTrustDataStale, digest[:])
		}
		return err
	}
	st := va.v.Status(p, t.issuer.String(), list.SignedBytes, list.Signature, snap)
	switch {
	case st.Verdict != verifier.Valid:
		return va.retry(ctx, t, verification.EvidenceCredentialValidity, firstReason(st.ReasonCodes, ReasonTrustDataStale), digest[:])
	case st.Status == verifier.StatusRevoked:
		return fail(TriggerCredentialRevoked, ReasonRevoked)
	case st.Status == verifier.StatusSuspended:
		return fail(TriggerCredentialInvalid, ReasonSuspended)
	case st.Status == verifier.StatusSuperseded:
		return fail(TriggerCredentialInvalid, ReasonSuperseded)
	}
	if reason, err := va.v.Validity(p); err != nil {
		if reason == verifier.ReasonExpired {
			return fail(TriggerCredentialExpired, ReasonExpiredCredential)
		}
		return fail(TriggerCredentialInvalid, reason)
	}
	claims, ok := disclosable(p, t)
	switch {
	case !ok:
		return fail(TriggerCredentialInvalid, ReasonAssuranceBelow)
	case !t.linkOnly && len(claims) == 0:
		return fail(TriggerCredentialInvalid, ReasonNoRequestedClaims)
	}
	return va.settle(ctx, t, settlement{
		trigger: TriggerCredentialValidated, evidence: verification.EvidenceCredentialValidity,
		result: verification.ResultPass, input: digest[:], claims: claims,
		columns: map[string]any{"validation_attempts": 0},
	})
}

// disclosable is the claims a consent could cover: those asked for that the
// credential carries. It reports false when the assurance asked for is not met
// (HG-ASSURANCE), overall or on any claim that would be disclosed.
func disclosable(p portable.Payload, t transferRow) ([]string, bool) {
	return DisclosableClaims(p, t.claims, t.minAssurance)
}

// DisclosableClaims is the requested-claims intersection (§37, R-23): of what
// the relier asked for, the claims this credential commits to, in the order
// they were asked for, and nothing the relier did not ask for whatever else the
// credential carries. A claim below the relier's minimum assurance refuses the
// whole request rather than being quietly dropped from it, and so does a
// request none of whose claims the credential holds.
func DisclosableClaims(p portable.Payload, requested []string, minAssurance string) ([]string, bool) {
	if assuranceRank(p.Assurance.OverallLevel) < assuranceRank(minAssurance) {
		return nil, false
	}
	var out []string
	for _, want := range requested {
		for _, c := range p.Assurance.Claims {
			if c.Name != want {
				continue
			}
			if assuranceRank(c.Level) < assuranceRank(minAssurance) {
				return nil, false
			}
			out = append(out, want)
			break
		}
	}
	return out, true
}

func assuranceRank(level string) int {
	switch level {
	case "AL1":
		return 1
	case "AL2":
		return 2
	case "AL3":
		return 3
	}
	return 0
}

func firstReason(reasons []string, fallback string) string {
	if len(reasons) > 0 {
		return reasons[0]
	}
	return fallback
}

// retry spends an attempt on an UNKNOWN answer, and ends the transfer
// INCONCLUSIVE when they are gone (§30.14: WORKER(3) before the transition).
func (va *Validator) retry(ctx context.Context, t transferRow, typ verification.EvidenceType, reason string, input []byte) error {
	if t.attempts+1 < va.opts.Attempts {
		_, err := va.svc.db.Exec(ctx, `
			UPDATE credential_transfer_sessions
			   SET validation_attempts = validation_attempts + 1, next_attempt_at = now() + make_interval(secs => $2)
			 WHERE transfer_session_id = $1`, t.id, va.opts.RetryAfter.Seconds())
		if err != nil {
			return fmt.Errorf("transfer: schedule the next attempt: %w", err)
		}
		return nil
	}
	return va.settle(ctx, t, settlement{trigger: TriggerInconclusive, reason: reason, evidence: typ,
		result: verification.ResultUnknown, input: input})
}

// settlement is one move of the transfer with the evidence behind it.
type settlement struct {
	trigger  fsm.Trigger
	reason   string
	evidence verification.EvidenceType
	result   verification.Result
	input    []byte
	columns  map[string]any
	// claims are what a consent would disclose, for the artefact.
	claims []string
}

func (va *Validator) settle(ctx context.Context, t transferRow, s settlement) error {
	reasons := []string{}
	if s.reason != "" {
		reasons = append(reasons, s.reason)
	}
	finding := verification.Finding{
		Result: s.result, ReasonCodes: reasons, InputDigest: s.input,
		Provenance: verification.Provenance{
			ProviderID: "ukyc-verifier", ProviderVersion: "v1", ProviderClass: verification.ClassValidated,
			ThresholdsVersion: "verifier-v1",
		},
		ObservedAt: time.Now().UTC(), ValidFor: time.Hour,
	}
	cmd := fmt.Sprintf("validate:%s:%s:%d", t.id, s.trigger, t.attempts)
	return va.svc.app.RunUnit(ctx, func(ctx context.Context, u *applier.Unit) error {
		if err := u.Lock(ctx, va.svc.lock(t.id)); err != nil {
			return err
		}
		var state string
		if err := u.Tx().QueryRow(ctx, `SELECT state FROM credential_transfer_sessions WHERE transfer_session_id = $1`, t.id).
			Scan(&state); err != nil {
			return fmt.Errorf("transfer: read the transfer: %w", err)
		}
		if State(state) != t.state {
			return nil // someone else moved it
		}
		evidenceID, err := va.evidence.RecordTransferEvidenceIn(ctx, u, verification.TransferEvidence{
			TenantID: va.svc.platform, InstitutionID: t.relier, TransferID: t.id, Type: s.evidence, Finding: finding,
			CommandID: cmd + ":evidence",
		})
		if err != nil {
			return err
		}
		columns := map[string]any{}
		for k, v := range s.columns {
			columns[k] = v
		}
		switch s.evidence {
		case verification.EvidenceCredentialAuthenticity:
			columns["authenticity_evidence_id"] = evidenceID
		case verification.EvidenceCredentialValidity:
			columns["validity_evidence_id"] = evidenceID
		}
		if s.result != verification.ResultPass {
			columns["terminal_reason_code"] = s.reason
		}
		if s.trigger == TriggerCredentialValidated {
			consentID, err := va.draftConsent(ctx, u, t, s.claims)
			if err != nil {
				return err
			}
			columns["consent_id"] = consentID
		}
		_, err = applier.ApplyIn(ctx, u, applier.Change[State]{
			Machine: Machine, Table: "credential_transfer_sessions", IDColumn: "transfer_session_id", ID: t.id,
			TenantID: va.svc.platform, Columns: columns,
			Command: applier.Command{Trigger: s.trigger, Actor: va.svc.service(), CommandID: cmd, ReasonCodes: reasons},
		})
		return err
	})
}

// draftConsent writes the transfer's consent artefact, REQUESTED (§30.15).
func (va *Validator) draftConsent(ctx context.Context, u *applier.Unit, t transferRow, claims []string) (uuid.UUID, error) {
	var rpPolicy string
	if p, err := va.policies.Current(t.relier); err == nil {
		rpPolicy = p.Version()
	}
	holderSession := ""
	if t.holderSession != nil {
		holderSession = t.holderSession.String()
	}
	a, _, err := NewArtefact(ArtefactInput{
		TransferID: t.id.String(), HolderSessionID: holderSession,
		RecipientInstitutionID: t.relier.String(), RecipientName: t.relierName,
		ProviderInstitutionID: t.issuer.String(), ProviderName: t.issuerName,
		Purpose: t.purpose, Claims: claims, LinkOnly: t.linkOnly,
		CredentialID: t.credential.String(), LineageID: t.lineage.String(),
		ValidFrom: time.Now().UTC().Format(time.RFC3339), ValidUntil: t.expiresAt.UTC().Format(time.RFC3339),
		RPPolicyVersion: rpPolicy, RPNonceDigest: base64.RawURLEncoding.EncodeToString(t.rpNonceDigest),
	})
	if err != nil {
		return uuid.Nil, err
	}
	raw, err := a.Canonical()
	if err != nil {
		return uuid.Nil, err
	}
	digest, err := a.Digest()
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.Must(uuid.NewV7())
	_, err = applier.CreateIn(ctx, u, applier.Creation[consent.State]{
		Machine: consent.Machine, Table: "consents", IDColumn: "consent_id",
		ID: id, TenantID: va.svc.platform, InstitutionID: &t.relier,
		Command: applier.Command{Trigger: consent.TriggerRequest, Actor: va.svc.service(),
			CommandID: "consent:" + t.id.String(), PolicyVersion: a.PolicyReference.RPPolicyVersion,
			Payload: map[string]any{"transfer_session_id": t.id.String(), "purpose_code": t.purpose, "claims": a.Scope.Claims}},
		Insert: func(ctx context.Context, tx pgx.Tx, state consent.State) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO consents (consent_id, tenant_id, institution_id, transfer_session_id, consent_type, consent_text_version,
					granted_by, granted_at, valid_until, state, artefact, artefact_digest)
				VALUES ($1,$2,$3,$4,'TRANSFER_DISCLOSURE',$5,NULL,NULL,$6,$7,$8,$9)`,
				id, va.svc.platform, t.relier, t.id, ConsentTemplateVersion, t.expiresAt, string(state), raw, digest)
			return err
		},
	})
	if err != nil {
		return uuid.Nil, err
	}
	// And the standing permission the holder will be offered alongside it,
	// drafted now so that answering it is a transition of a record that
	// already exists — as the disclosure's answer is. A holder who says no
	// leaves it DENIED, which is itself worth knowing: they were asked.
	return id, va.draftStanding(ctx, u, t, a)
}

// draftStanding writes the standing permission's artefact, REQUESTED, beside
// the disclosure's. There is nothing to stand for where nothing is disclosed,
// and then there is nothing to draft.
func (va *Validator) draftStanding(ctx context.Context, u *applier.Unit, t transferRow, disclosure Artefact) error {
	validUntil := time.Now().Add(va.svc.opts.StandingTTL).UTC().Format(time.RFC3339)
	a, _, err := StandingArtefact(disclosure, t.relierName, t.issuerName, validUntil)
	if err != nil {
		return nil
	}
	raw, err := a.Canonical()
	if err != nil {
		return err
	}
	digest, err := a.Digest()
	if err != nil {
		return err
	}
	id := uuid.Must(uuid.NewV7())
	_, err = applier.CreateIn(ctx, u, applier.Creation[consent.State]{
		Machine: consent.Machine, Table: "consents", IDColumn: "consent_id",
		ID: id, TenantID: va.svc.platform, InstitutionID: &t.relier,
		Command: applier.Command{Trigger: consent.TriggerRequest, Actor: va.svc.service(),
			CommandID: "standing:" + t.id.String(), PolicyVersion: a.PolicyReference.RPPolicyVersion,
			Payload: map[string]any{"transfer_session_id": t.id.String(), "purpose_code": t.purpose,
				"consent_type": string(consent.TypeUpdateDelivery), "claims": a.Scope.Claims}},
		Insert: func(ctx context.Context, tx pgx.Tx, state consent.State) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO consents (consent_id, tenant_id, institution_id, transfer_session_id, consent_type,
					consent_text_version, granted_by, granted_at, valid_until, state, artefact, artefact_digest,
					standing_claims)
				VALUES ($1,$2,$3,$4,$5,$6,NULL,NULL,$7::timestamptz,$8,$9,$10,$11)`,
				id, va.svc.platform, t.relier, t.id, string(consent.TypeUpdateDelivery), ConsentTemplateVersion,
				validUntil, string(state), raw, digest, a.Scope.Claims)
			return err
		},
	})
	return err
}
