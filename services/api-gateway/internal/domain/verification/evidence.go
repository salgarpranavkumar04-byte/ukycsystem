package verification

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Result is what a finding says. UNKNOWN is a first-class answer — "we could
// not tell" — and nothing downstream may treat it as PASS, FAIL or zero
// (docs/phase-1/03-verification-ovd-evidence.md §13.4).
type Result string

const (
	ResultPass    Result = "PASS"
	ResultFail    Result = "FAIL"
	ResultUnknown Result = "UNKNOWN"
)

// Valid reports whether r is one of the three results.
func (r Result) Valid() bool {
	return r == ResultPass || r == ResultFail || r == ResultUnknown
}

// EvidenceType is the §13.3 catalogue. Check types use the same names: a check
// of type LIVENESS produces evidence of type LIVENESS.
type EvidenceType string

const (
	EvidenceDocumentSourceSignature EvidenceType = "DOCUMENT_SOURCE_SIGNATURE"
	EvidenceDocumentIntegrity       EvidenceType = "DOCUMENT_INTEGRITY"
	EvidenceDocumentExpiry          EvidenceType = "DOCUMENT_EXPIRY"
	EvidenceInstitutionOSV          EvidenceType = "INSTITUTION_OSV"
	EvidenceLiveness                EvidenceType = "LIVENESS"
	EvidenceIdentityMatch           EvidenceType = "IDENTITY_MATCH"
	EvidenceHolderMatch             EvidenceType = "HOLDER_MATCH"
	EvidenceBiometricAuth           EvidenceType = "BIOMETRIC_AUTH"
	EvidenceDuplicateCheck          EvidenceType = "DUPLICATE_CHECK"
	EvidenceSanctionsScreening      EvidenceType = "SANCTIONS_SCREENING"
	EvidenceCredentialAuthenticity  EvidenceType = "CREDENTIAL_AUTHENTICITY"
	EvidenceCredentialValidity      EvidenceType = "CREDENTIAL_VALIDITY"
	EvidenceCredentialReuse         EvidenceType = "CREDENTIAL_REUSE"
)

// mlDerived are the types whose result comes from a model. They must name the
// model and the weights, or a later model recall cannot find what it affected.
var mlDerived = map[EvidenceType]bool{
	EvidenceLiveness:      true,
	EvidenceIdentityMatch: true,
	EvidenceHolderMatch:   true,
}

// ProviderClass says how far a result can be trusted, independent of what it says.
type ProviderClass string

const (
	// ClassStandIn is a deterministic development fixture. Never evidence about
	// a real person.
	ClassStandIn ProviderClass = "STAND_IN"
	// ClassUnvalidatedModel is a real model without a validation report.
	ClassUnvalidatedModel ProviderClass = "UNVALIDATED_MODEL"
	// ClassValidated is a provider with a validation report on file.
	ClassValidated ProviderClass = "VALIDATED"
)

// Provenance names where a finding came from. All of it is mandatory where it
// applies; a finding without an origin is not evidence.
type Provenance struct {
	ProviderID        string
	ProviderVersion   string
	ProviderClass     ProviderClass
	ModelID           string
	ModelVersion      string
	WeightsDigest     string
	ThresholdsVersion string
}

// Validate refuses incomplete provenance before it reaches the database.
//
// The database refuses it too. This exists so the failure names the missing
// field in Go terms, at the call site that forgot it, rather than as a
// constraint violation three layers away.
func (p Provenance) Validate(t EvidenceType) error {
	var missing []string
	for name, v := range map[string]string{
		"provider id":        p.ProviderID,
		"provider version":   p.ProviderVersion,
		"thresholds version": p.ThresholdsVersion,
	} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	switch p.ProviderClass {
	case ClassStandIn, ClassUnvalidatedModel, ClassValidated:
	default:
		missing = append(missing, "a known provider class")
	}
	if mlDerived[t] {
		for name, v := range map[string]string{
			"model id":       p.ModelID,
			"model version":  p.ModelVersion,
			"weights digest": p.WeightsDigest,
		} {
			if strings.TrimSpace(v) == "" {
				missing = append(missing, name)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("verification: %s evidence is missing provenance: %s",
			t, strings.Join(sortedStrings(missing), ", "))
	}
	return nil
}

// Finding is what a completed check reports.
type Finding struct {
	Result      Result
	ReasonCodes []string
	// Signals are internal: normalised provider output, never exported to a
	// relying party.
	Signals map[string]any
	// Quality is 0-1000, or nil when the provider reports none.
	Quality    *int
	Provenance Provenance

	// InputDigest is the SHA-256 of what was evaluated — a document, a
	// capture. It is keyed before storage, so duplicate inputs are detectable
	// without the digest being reversible.
	InputDigest []byte

	CaptureID               *uuid.UUID
	ChallengeID             *uuid.UUID
	ResponseSignatureStatus string

	// ObservedAt is when the provider says it evaluated.
	ObservedAt time.Time
	// ValidFor bounds freshness from ObservedAt.
	ValidFor time.Duration
}

// validate checks a finding is complete enough to become evidence.
func (f Finding) validate(t EvidenceType) error {
	if !f.Result.Valid() {
		return fmt.Errorf("verification: %q is not PASS, FAIL or UNKNOWN", f.Result)
	}
	if err := f.Provenance.Validate(t); err != nil {
		return err
	}
	if len(f.InputDigest) != 32 {
		return fmt.Errorf("verification: input digest is %d bytes, want a SHA-256", len(f.InputDigest))
	}
	if f.Quality != nil && (*f.Quality < 0 || *f.Quality > 1000) {
		return fmt.Errorf("verification: quality %d is outside 0-1000", *f.Quality)
	}
	if f.ObservedAt.IsZero() {
		return errors.New("verification: a finding needs the time it was observed")
	}
	if f.ValidFor <= 0 {
		return errors.New("verification: a finding needs a positive freshness bound")
	}
	switch f.ResponseSignatureStatus {
	case "", "VERIFIED", "INVALID", "NOT_SIGNED":
	default:
		return fmt.Errorf("verification: %q is not a response signature status", f.ResponseSignatureStatus)
	}
	if f.Result != ResultPass && len(f.ReasonCodes) == 0 {
		// A FAIL or an UNKNOWN with no reason is an answer nobody can act on.
		return fmt.Errorf("verification: a %s finding needs at least one reason code", f.Result)
	}
	return nil
}

// ContextCredentialPresentation is the context of a credential transfer's own
// evidence: authenticity, validity, and the presenter's liveness and match.
const ContextCredentialPresentation = "CREDENTIAL_PRESENTATION"

// ContextFor maps a session to the evidence context its findings carry.
func ContextFor(sessionType, subtype string) (string, error) {
	switch {
	case sessionType == "ONBOARDING_FULL" && subtype == "INITIAL":
		return "INITIAL_KYC", nil
	case sessionType == "ONBOARDING_FULL" && subtype == "CDD_REFRESH":
		return "CDD_REFRESH", nil
	case sessionType == "ONBOARDING_REUSE":
		return "ONBOARDING_REUSE", nil
	}
	return "", fmt.Errorf("verification: no evidence context for a %s/%s session", sessionType, subtype)
}

// Reason codes the core itself writes.
const (
	// ReasonProviderUnavailable is written when every attempt failed to
	// produce a result.
	ReasonProviderUnavailable = "PROVIDER_UNAVAILABLE"
	// ReasonProviderRejectedRequest is written when a provider refused the
	// request outright — an authentication or configuration fault that
	// retrying cannot fix.
	ReasonProviderRejectedRequest = "PROVIDER_REJECTED_REQUEST"
)

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
