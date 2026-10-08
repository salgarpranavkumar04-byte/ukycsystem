// Package reuse is Bank B's own intake of a delivery it received: what it
// checks before it will onboard a customer on another institution's
// verification (docs/phase-1/03-verification-ovd-evidence.md §11.3,
// 09 §28.2 HG-REUSE-INTAKE, 04 §15.10).
//
// The platform runs it, but it is the relier's check, and it trusts the
// platform for none of it: the issuer's signature and its transparency receipt
// against a snapshot of the registry, the presentation receipt under a
// root-certified presentation_binding key and addressed to this institution
// and this presentation, and every claim opened against the issuer's own
// commitment. The same code a relier can run from outside with trustctl.
package reuse

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/domain/consent"
	"ukyc/services/api-gateway/internal/domain/policy"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/verification"
	"ukyc/services/api-gateway/internal/kernel/fsm"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
	"ukyc/services/api-gateway/internal/verifier"
)

// IntakeProviderID identifies the core reuse intake.
const IntakeProviderID = "core-reuse-intake"

// Reason codes the intake records. The per-claim detail stays out of them: a
// reason code is read from audit trails and event streams, and which of a
// person's claims failed to open is not something to scatter through those.
const (
	// ReasonCredentialNotVerified is the issuer's signature or receipt.
	ReasonCredentialNotVerified = "REUSE_CREDENTIAL_NOT_VERIFIED"
	// ReasonPresentationNotForUs is a presentation receipt that does not bind
	// this presentation, this credential and this institution together.
	ReasonPresentationNotForUs = "REUSE_PRESENTATION_NOT_BOUND"
	// ReasonClaimsDoNotOpen is a disclosed claim that is not the issuer's.
	ReasonClaimsDoNotOpen = "REUSE_CLAIMS_DO_NOT_OPEN"
	// ReasonNoClaimsDelivered is a claims delivery that disclosed nothing.
	ReasonNoClaimsDelivered = "REUSE_NO_CLAIMS_DELIVERED"
	// ReasonPurposeNotAccepted is a delivery for a purpose this institution
	// does not onboard by reuse.
	ReasonPurposeNotAccepted = "REUSE_PURPOSE_NOT_ACCEPTED"
	// ReasonNotRelianceable is an authorization or consent that no longer
	// stands behind the delivery (§24's cascade).
	ReasonNotRelianceable = "REUSE_AUTHORIZATION_NOT_STANDING"
	// ReasonNotReleased is the platform refusing to hand the claims over at
	// all. It is recorded separately from the basis being gone, so a relier —
	// and a test — can tell which of the two refused.
	ReasonNotReleased = "REUSE_DELIVERY_NOT_RELEASED"
	// ReasonTrustDataStale is the platform unable to read or verify the
	// registry: nothing is decided from it.
	ReasonTrustDataStale = "TRUST_DATA_STALE"
	// ReasonNoReusePolicy is an institution with no reuse configuration, which
	// cannot be onboarded by reuse at all.
	ReasonNoReusePolicy = "REUSE_NOT_CONFIGURED"
)

// Signals the intake records for what follows it: the link a verified reuse
// decision creates takes these from the evidence, not from the issuer's rows.
const (
	// SignalUpstreamAssurance is the credential's own overall assurance level.
	SignalUpstreamAssurance = "upstream_assurance"
	// SignalCredentialValidUntil bounds what the relier may rely on (§9.2).
	SignalCredentialValidUntil = "credential_valid_until"
	// SignalHolderAssurance is the holder check's method, provider class and
	// level, as one string.
	SignalHolderAssurance = "holder_verification_assurance"
)

// Deliveries hands the intake what the relier received.
type Deliveries interface {
	Retrieve(ctx context.Context, in transfer.RetrieveInput) (transfer.Delivery, error)
	StandingFor(ctx context.Context, institutionID, transferID uuid.UUID) (transfer.Standing, error)
}

// Snapshots is the registry as the verifier reads it.
type Snapshots interface {
	Latest(ctx context.Context, lastAccepted snapshot.Checkpoint) (snapshot.Snapshot, error)
}

// Policies gives a session's frozen policy: the intake judges under the rules
// the session started with, not under whatever is loaded now.
type Policies interface {
	Version(institutionID uuid.UUID, version string) (*policy.Policy, error)
}

// DB is what the intake and the effects read with.
type DB interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Intake implements verification.Provider for CREDENTIAL_REUSE_INTAKE.
type Intake struct {
	db         DB
	deliveries Deliveries
	snapshots  Snapshots
	policies   Policies
	v          *verifier.Verifier
	principal  string
}

// NewIntake builds the intake.
func NewIntake(db DB, deliveries Deliveries, snapshots Snapshots, policies Policies, env, principal string) (*Intake, error) {
	if db == nil || deliveries == nil || snapshots == nil || policies == nil {
		return nil, errors.New("reuse: the intake needs a database, deliveries, the registry and policies")
	}
	if strings.TrimSpace(env) == "" || strings.TrimSpace(principal) == "" {
		return nil, errors.New("reuse: the intake names its environment and itself")
	}
	v, err := verifier.New(verifier.Config{Environment: env, Version: "ukyc-verifier-v1"})
	if err != nil {
		return nil, err
	}
	return &Intake{db: db, deliveries: deliveries, snapshots: snapshots, policies: policies, v: v, principal: principal}, nil
}

// ID implements verification.Provider.
func (i *Intake) ID() string { return IntakeProviderID }

// Provenance implements verification.Provider. The class here is the intake's
// own — cryptographic checks over signed bytes, with no model in them. A
// finding refines it downwards to the class of the holder verification it rests
// on, because reuse is only ever as good as the check that put the holder in
// front of the issuer's reference.
func (i *Intake) Provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: IntakeProviderID, ProviderVersion: "core-1.0.0",
		ProviderClass: verification.ClassValidated, ThresholdsVersion: "reuse-intake-rules-v1",
	}
}

// Evaluate implements verification.Provider: it reads the delivery the session
// names and checks it.
func (i *Intake) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	transferID, err := uuid.Parse(req.SubjectRef)
	if err != nil {
		return verification.Finding{}, verification.Permanent(fmt.Errorf("reuse: %q is not a transfer id", req.SubjectRef))
	}
	planVersion, sessionTransfer, err := sessionOf(ctx, i.db, req.TenantID, req.SessionID)
	if err != nil {
		return verification.Finding{}, err
	}
	if sessionTransfer != transferID {
		// The check must be about the delivery the session was opened on.
		return verification.Finding{}, verification.Permanent(
			fmt.Errorf("reuse: session %s is not on transfer %s", req.SessionID, transferID))
	}
	pol, err := i.policies.Version(req.InstitutionID, planVersion)
	if err != nil {
		return verification.Finding{}, verification.Permanent(err)
	}
	purposes, ok := pol.ReusePurposes()
	if !ok {
		return i.fail(ReasonNoReusePolicy, transferID, nil), nil
	}

	standing, err := i.deliveries.StandingFor(ctx, req.InstitutionID, transferID)
	if err != nil {
		if fsm.IsCode(err, fsm.CodeNotFound) {
			return verification.Finding{}, verification.Permanent(err)
		}
		return verification.Finding{}, err
	}
	if reason, ok := notStanding(standing); !ok {
		return i.fail(ReasonNotRelianceable, transferID, map[string]any{"standing": reason}), nil
	}

	delivery, err := i.deliveries.Retrieve(ctx, transfer.RetrieveInput{TenantID: req.TenantID,
		InstitutionID: req.InstitutionID, TransferID: transferID, Principal: i.principal,
		CommandID: fmt.Sprintf("reuse-intake:%s:%d", req.CheckID, req.AttemptNo)})
	if err != nil {
		var kernel *fsm.Error
		if errors.As(err, &kernel) && kernel.Code == fsm.CodePreconditionFailed {
			// The platform will not release the claims: whatever the reason,
			// there is nothing here to onboard on.
			return i.fail(ReasonNotReleased, transferID, map[string]any{"standing": kernel.Reason}), nil
		}
		return verification.Finding{}, err
	}

	last, _ := i.v.Accepted()
	snap, err := i.snapshots.Latest(ctx, last)
	if err != nil {
		// Nothing is decided from a registry that cannot be read or does not
		// verify. The attempt is spent and the session may try again.
		return i.unknown(ReasonTrustDataStale, transferID), nil
	}

	return i.Check(CheckInput{Delivery: delivery, Standing: standing, Snapshot: snap,
		Audience: req.InstitutionID, Purposes: purposes}), nil
}

// sessionOf reads what a reuse session was opened under: the policy it froze
// and the delivery it decides on.
func sessionOf(ctx context.Context, db DB, tenantID, sessionID uuid.UUID) (string, uuid.UUID, error) {
	var (
		planVersion string
		transferID  *uuid.UUID
	)
	err := db.QueryRow(ctx, `
		SELECT check_plan_version, transfer_session_id FROM verification_sessions
		 WHERE session_id = $1 AND tenant_id = $2`, sessionID, tenantID).Scan(&planVersion, &transferID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, verification.Permanent(fsm.NotFound("session %s does not exist", sessionID))
	}
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("reuse: read the session: %w", err)
	}
	if transferID == nil {
		return "", uuid.Nil, verification.Permanent(fmt.Errorf("reuse: session %s names no delivery", sessionID))
	}
	return planVersion, *transferID, nil
}

// notStanding is §24's cascade at intake time.
//
// Of everything that must hold for a delivery to be released (EP6), only one
// thing can change between the relier collecting it and the relier onboarding
// on it: the holder can withdraw the consent. Collecting the delivery exercised
// the authorization, and an EXERCISED authorization stays that way — so there
// is nothing else here to re-check. Whatever else would stop a release is the
// retrieval's to refuse, and is recorded under its own reason.
func notStanding(s transfer.Standing) (string, bool) {
	if consent.State(s.ConsentState) == consent.StateWithdrawn {
		return transfer.ReasonConsentWithdrawn, false
	}
	return "", true
}

// CheckInput is everything the intake judges: what the relier received, what
// it rests on, the registry as it now stands, and the relier's own rules.
type CheckInput struct {
	Delivery transfer.Delivery
	Standing transfer.Standing
	Snapshot snapshot.Snapshot
	// Audience is this institution: the presentation must name it.
	Audience uuid.UUID
	// Purposes are those this institution onboards by reuse for.
	Purposes []string
}

// Check is the intake itself: a pure function of its input, so every path
// through it can be put to a test — including the ones a working platform
// never produces, which are the ones worth being sure about.
func (i *Intake) Check(in CheckInput) verification.Finding {
	d, standing, snap, audience, purposes := in.Delivery, in.Standing, in.Snapshot, in.Audience, in.Purposes
	signals := map[string]any{
		"issuer_institution_id": d.IssuerInstitutionID.String(),
		"presentation_id":       d.PresentationID.String(),
		"purpose_code":          d.PurposeCode,
		"claims_expected":       len(standing.DisclosedClaims),
		"claims_delivered":      len(d.Claims),
		"link_only":             d.LinkOnly,
		"checkpoint_tree_size":  snap.Checkpoint.TreeSize,
	}
	prov := i.Provenance()
	if class := verification.ProviderClass(d.HolderVerification.ProviderClass); class != "" {
		// The reuse rests on the holder check behind the presentation: a
		// stand-in there is a stand-in here, whatever the cryptography says.
		prov.ProviderClass = class
	}
	if len(d.HolderVerification.ModelVersions) > 0 {
		signals["holder_verification_models"] = d.HolderVerification.ModelVersions
	}
	signals["holder_verification"] = d.HolderVerification.Liveness + "/" + d.HolderVerification.HolderMatch

	finding := func(result verification.Result, reasons ...string) verification.Finding {
		f := verification.Finding{Result: result, ReasonCodes: reasons, Signals: signals, Provenance: prov,
			ObservedAt: time.Now().UTC(), ValidFor: reuseValidFor}
		f.InputDigest = digestOf(d)
		return f
	}

	// The issuer's own signature and its transparency receipt, against the
	// registry as it now stands.
	credentialBytes, err := canonjson.Canonicalize(d.Credential.Signed)
	if err != nil {
		return finding(verification.ResultFail, ReasonCredentialNotVerified)
	}
	res := i.v.Verify(envelopeOf(d, credentialBytes), snap)
	signals["credential_verdict"] = string(res.Verdict)
	signals["verifier_version"] = res.VerifierVersion
	if len(res.ReasonCodes) > 0 {
		// Why the verifier said what it said, kept beside the verdict: a relier
		// that is refused a delivery can see which rule refused it.
		signals["credential_reasons"] = res.ReasonCodes
	}
	switch res.Verdict {
	case verifier.Valid:
	case verifier.Unknown:
		return finding(verification.ResultUnknown, ReasonTrustDataStale)
	default:
		// INVALID or SUSPECT: a relier does not rely on either (HG-CRED-AUTH).
		return finding(verification.ResultFail, ReasonCredentialNotVerified)
	}

	// The platform's statement that this presentation was made to this
	// institution, about this credential, with the holder verified.
	receipt, reasons := verifier.PresentationReceipt(verifier.Presentation{
		Signed: receiptBytes(d.PresentationReceipt), Sig: decode(d.PresentationReceipt.Sig),
		Audience: audience.String(), PresentationID: d.PresentationID.String(), Credential: credentialBytes}, snap)
	if len(reasons) > 0 {
		signals["presentation_reasons"] = reasons
		return finding(verification.ResultFail, ReasonPresentationNotForUs)
	}
	signals["disclosed_claims"] = len(receipt.DisclosedClaims)

	// What the relier may rely on, and until when, as the credential itself
	// says: the link the decision creates records these, and records them from
	// the evidence that justified it rather than from the issuer's own rows.
	if p := res.Payload; p != nil {
		signals[SignalUpstreamAssurance] = p.Assurance.OverallLevel
		signals[SignalCredentialValidUntil] = p.ValidUntil
		method, level := "UNBOUND", ""
		if p.HolderBinding != nil {
			method, level = p.HolderBinding.Method, p.HolderBinding.EnrollmentAssurance
		}
		signals[SignalHolderAssurance] = method + "/" + d.HolderVerification.ProviderClass + "/" + level
	}

	// A LINK_ONLY delivery carries no claim; a CLAIMS one that carries none was
	// disclosed nothing, and there is nothing to onboard on.
	if !d.LinkOnly && len(d.Claims) == 0 {
		return finding(verification.ResultFail, ReasonNoClaimsDelivered)
	}

	// And every claim the relier was given is the issuer's own.
	disclosures := make([]verifier.Disclosure, 0, len(d.Claims))
	for _, c := range d.Claims {
		disclosures = append(disclosures, verifier.Disclosure{Name: c.Name, Value: c.Value, Salt: c.Salt})
	}
	opened, claimReasons := verifier.OpenDisclosures(res.Payload, disclosures)
	signals["claims_opened"] = opened
	if len(claimReasons) > 0 || opened != len(d.Claims) {
		signals["claim_reasons"] = codesOf(claimReasons)
		return finding(verification.ResultFail, ReasonClaimsDoNotOpen)
	}
	// The purpose the holder consented to must be one this institution
	// onboards by reuse. A purpose the policy never named is not accepted by
	// omission.
	if !slices.Contains(purposes, d.PurposeCode) {
		return finding(verification.ResultFail, ReasonPurposeNotAccepted)
	}
	return finding(verification.ResultPass)
}

// reuseValidFor bounds the intake's freshness. §11.3 says "until authorization
// expiry"; the authorization's own expiry is checked on every path that reads
// this evidence, so this is the shorter, simpler bound of a session.
const reuseValidFor = 24 * time.Hour

// fail is a refusal reached before the delivery itself was read: what was
// evaluated is the delivery this session named.
func (i *Intake) fail(reason string, transferID uuid.UUID, signals map[string]any) verification.Finding {
	sum := sha256.Sum256([]byte("ukyc/reuse-intake/transfer|" + transferID.String()))
	return verification.Finding{Result: verification.ResultFail, ReasonCodes: []string{reason}, Signals: signals,
		Provenance: i.Provenance(), ObservedAt: time.Now().UTC(), ValidFor: reuseValidFor, InputDigest: sum[:]}
}

// unknown is no determination: the registry could not be read, so nothing about
// the delivery was decided.
func (i *Intake) unknown(reason string, transferID uuid.UUID) verification.Finding {
	f := i.fail(reason, transferID, nil)
	f.Result = verification.ResultUnknown
	f.ValidFor = time.Minute
	return f
}

func envelopeOf(d transfer.Delivery, credentialBytes []byte) verifier.Envelope {
	return verifier.Envelope{
		Signed: credentialBytes, Sig: decode(d.Credential.Sig),
		ReceiptSigned: receiptBytes(d.Receipt), ReceiptSig: decode(d.Receipt.Sig),
	}
}

// receiptBytes is a signing object in the canonical form it was signed in. It
// arrives as an object and is canonicalised again here rather than trusted as
// it came.
func receiptBytes(s portable.Signed) []byte {
	b, err := canonjson.Canonicalize(s.Signed)
	if err != nil {
		return nil
	}
	return b
}

func decode(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// codesOf strips the claim name a per-claim reason carries.
func codesOf(reasons []string) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		code, _, _ := strings.Cut(r, ":")
		if !slices.Contains(out, code) {
			out = append(out, code)
		}
	}
	return out
}

// digestOf is what was evaluated: the credential and the presentation receipt,
// which is what a second intake of the same delivery would evaluate again. No
// claim value goes into it.
func digestOf(d transfer.Delivery) []byte {
	sum := sha256.Sum256(append(append([]byte{}, d.Credential.Signed...), d.PresentationReceipt.Signed...))
	return sum[:]
}
