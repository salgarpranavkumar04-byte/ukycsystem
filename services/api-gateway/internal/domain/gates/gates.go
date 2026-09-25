// Package gates evaluates hard gates: security assertions that decide a session
// before any score is looked at.
//
// A gate is not a weighted input. A forged document signature does not lower a
// score; it ends the session. So gates are evaluated here, outside scoring, and
// their outcome cannot be overridden by a score, a manual weight or
// configuration. Policy may add gates; it can never remove one below this
// catalogue (docs/phase-1/09-scoring-and-policy-boundaries.md §28.2).
//
// Evaluate is pure: it reads a snapshot of evidence and a decision time, and
// performs no I/O, reads no clock and makes no random choice. The same input
// always gives the same answer, which is what lets a decision be explained
// later from the records alone.
//
// Phase 1A implements the onboarding gates. The transfer gates in §28.2 —
// credential authenticity and validity, holder match, consent, issuer trust,
// assurance and reliance basis — belong to Phase 1B and are deliberately absent.
package gates

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/verification"
)

// ID names a gate.
type ID string

const (
	DocSig       ID = "HG-DOC-SIG"
	DocIntegrity ID = "HG-DOC-INT"
	DocExpiry    ID = "HG-DOC-EXP"
	LiveInitial  ID = "HG-LIVE-INIT"
	IdentityMat  ID = "HG-IDMATCH"
	Capture      ID = "HG-CAPTURE"
	Provenance   ID = "HG-PROV"
	Freshness    ID = "HG-FRESH"
	ReuseIntake  ID = "HG-REUSE-INTAKE"
	// Transfer gates. The credential's own gates (HG-CRED-AUTH, HG-CRED-VALID,
	// HG-ENV, HG-ASSURANCE) and the holder's (HG-LIVE-PRES, HG-HOLDER,
	// HG-CAPTURE) are enforced as transitions at their own steps; these two are
	// the relier's policy, evaluated when it decides whether to accept at all
	// (09 §28.4, pre-disclosure).
	IssuerTrust   ID = "HG-ISSUER-TRUST"
	RelianceBasis ID = "HG-RELIANCE-BASIS"
)

// Reason codes a gate writes when it does not pass.
const (
	ReasonDocIntegrityFailed        = "DOC_INTEGRITY_FAILED"
	ReasonDocExpired                = "DOC_EXPIRED"
	ReasonLivenessFailed            = "LIVENESS_FAILED"
	ReasonIdentityMismatch          = "IDENTITY_MISMATCH"
	ReasonCaptureIntegrity          = "CAPTURE_INTEGRITY"
	ReasonProviderClassNotPermitted = "PROVIDER_CLASS_NOT_PERMITTED"
	ReasonEvidenceStale             = "EVIDENCE_STALE"
	ReasonReuseIntakeFailed         = "REUSE_INTAKE_FAILED"
	ReasonIssuerNotAccepted         = "ISSUER_NOT_ACCEPTED"
	ReasonRelianceBasisNotAccepted  = "RELIANCE_BASIS_NOT_ACCEPTED"
	ReasonProvenanceNotAccepted     = "PROVENANCE_NOT_ACCEPTED"
	// ReasonEvidenceMissing means a gate had nothing to evaluate. UNKNOWN,
	// never PASS: the absence of a failure is not a success.
	ReasonEvidenceMissing = "EVIDENCE_MISSING"
	// ReasonNoIdentityDocument means an onboarding session reached its gates
	// without a single identity document to check.
	ReasonNoIdentityDocument = "NO_IDENTITY_DOCUMENT"
	// ReasonDocSigInvalid is HG-DOC-SIG's reason when the failing evidence
	// named none of its own.
	ReasonDocSigInvalid = "DOC_SIG_INVALID"
	// ReasonUnspecified stands in for a FAIL or UNKNOWN that carried no reason.
	// The result is what matters; a missing explanation never softens it.
	ReasonUnspecified = "REASON_UNSPECIFIED"
)

// Evidence is the view of one live evidence record a gate needs.
type Evidence struct {
	ID            uuid.UUID
	Type          verification.EvidenceType
	Context       string
	Result        verification.Result
	ReasonCodes   []string
	ProviderClass verification.ProviderClass
	ValidUntil    time.Time
	// SubjectRef is what the evidence is about, for gates evaluated per
	// document. Empty for a core exhaustion record, which covers every subject
	// of its type in the session.
	SubjectRef string
	CaptureID  *uuid.UUID
}

// Input is everything the gates look at.
type Input struct {
	SessionType string
	// Env is the deployment environment, which decides which provider classes
	// may satisfy a gate.
	Env string
	// At is the decision time, taken from the database by the caller.
	At time.Time
	// Evidence is the session's live evidence: ACTIVE records only.
	Evidence []Evidence
	// IdentityDocuments are the subject references of the session's identity
	// OVDs. Each needs its own signature, integrity and expiry evidence.
	IdentityDocuments []string
}

// Outcome is one gate's verdict.
type Outcome struct {
	Gate        ID
	Result      verification.Result
	ReasonCodes []string
	// EvidenceIDs are the records the verdict rests on, so a decision can say
	// exactly which findings rejected a customer.
	EvidenceIDs []uuid.UUID
}

// Results is every gate's verdict, in catalogue order.
type Results struct {
	Outcomes []Outcome
}

// Failed reports whether any gate failed. One is enough to reject.
func (r Results) Failed() bool {
	for _, o := range r.Outcomes {
		if o.Result == verification.ResultFail {
			return true
		}
	}
	return false
}

// Unknown reports whether any gate is undecided and none has failed.
func (r Results) Unknown() bool {
	if r.Failed() {
		return false
	}
	for _, o := range r.Outcomes {
		if o.Result == verification.ResultUnknown {
			return true
		}
	}
	return false
}

// Passed reports whether every gate passed.
func (r Results) Passed() bool { return !r.Failed() && !r.Unknown() }

// ReasonCodes collects the reasons of gates with the given result, sorted and
// de-duplicated.
func (r Results) ReasonCodes(result verification.Result) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range r.Outcomes {
		if o.Result != result {
			continue
		}
		for _, code := range o.ReasonCodes {
			if !seen[code] {
				seen[code] = true
				out = append(out, code)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Session types the catalogue distinguishes.
const (
	SessionFull  = "ONBOARDING_FULL"
	SessionReuse = "ONBOARDING_REUSE"
)

// Catalogue lists the gates Evaluate runs for a session type, in order. A
// policy may add to this set and never remove from it (§28.2).
func Catalogue(sessionType string) ([]ID, error) {
	switch sessionType {
	case SessionFull:
		return []ID{DocSig, DocIntegrity, DocExpiry, LiveInitial, IdentityMat, Capture, Provenance, Freshness}, nil
	case SessionReuse:
		return []ID{ReuseIntake, Provenance, Freshness}, nil
	}
	return nil, fmt.Errorf("gates: no catalogue for session type %q", sessionType)
}

// GatedEvidence lists the evidence types the catalogue for a session type
// cannot pass without. A check plan that did not require them could never
// reach a decision other than insufficient evidence.
func GatedEvidence(sessionType string) ([]verification.EvidenceType, error) {
	switch sessionType {
	case SessionFull:
		return []verification.EvidenceType{
			verification.EvidenceDocumentSourceSignature, verification.EvidenceDocumentIntegrity,
			verification.EvidenceDocumentExpiry, verification.EvidenceLiveness, verification.EvidenceIdentityMatch,
		}, nil
	case SessionReuse:
		return []verification.EvidenceType{verification.EvidenceCredentialReuse}, nil
	}
	return nil, fmt.Errorf("gates: no catalogue for session type %q", sessionType)
}

// classPermitted is §13.6: which provider classes may satisfy a gate where.
func classPermitted(class verification.ProviderClass, env string) bool {
	switch class {
	case verification.ClassStandIn:
		return env == "dev"
	case verification.ClassUnvalidatedModel:
		return env == "dev" || env == "test"
	case verification.ClassValidated:
		return true
	}
	return false
}

// Evaluate runs the catalogue for a session.
func Evaluate(in Input) (Results, error) {
	if in.At.IsZero() {
		return Results{}, errors.New("gates: a decision time is required")
	}
	if in.Env == "" {
		return Results{}, errors.New("gates: a deployment environment is required")
	}

	var outcomes []Outcome
	switch in.SessionType {
	case SessionFull:
		outcomes = append(outcomes,
			perDocument(in, DocSig, verification.EvidenceDocumentSourceSignature, ""),
			perDocument(in, DocIntegrity, verification.EvidenceDocumentIntegrity, ReasonDocIntegrityFailed),
			perDocument(in, DocExpiry, verification.EvidenceDocumentExpiry, ReasonDocExpired),
			single(in, LiveInitial, verification.EvidenceLiveness, ReasonLivenessFailed),
			single(in, IdentityMat, verification.EvidenceIdentityMatch, ReasonIdentityMismatch),
			capture(in),
		)
	case SessionReuse:
		outcomes = append(outcomes,
			single(in, ReuseIntake, verification.EvidenceCredentialReuse, ReasonReuseIntakeFailed),
		)
	default:
		return Results{}, fmt.Errorf("gates: no catalogue for session type %q", in.SessionType)
	}

	// The two cross-cutting gates look at every record the others rested on.
	used := usedEvidence(in, outcomes)
	outcomes = append(outcomes, provenance(in, used), freshness(in, used))

	return Results{Outcomes: outcomes}, nil
}

// single evaluates a gate over the session's one live record of a type.
func single(in Input, gate ID, typ verification.EvidenceType, failReason string) Outcome {
	matching := ofType(in.Evidence, typ)
	return verdict(gate, matching, failReason)
}

// perDocument evaluates a gate once per identity document and combines them:
// any FAIL fails the gate, then any UNKNOWN makes it UNKNOWN.
func perDocument(in Input, gate ID, typ verification.EvidenceType, failReason string) Outcome {
	if len(in.IdentityDocuments) == 0 {
		return Outcome{Gate: gate, Result: verification.ResultUnknown, ReasonCodes: []string{ReasonNoIdentityDocument}}
	}

	all := ofType(in.Evidence, typ)
	var parts []Outcome
	for _, doc := range in.IdentityDocuments {
		var forDoc []Evidence
		for _, e := range all {
			// A core exhaustion record has no subject and covers every
			// document of its type.
			if e.SubjectRef == doc || e.SubjectRef == "" {
				forDoc = append(forDoc, e)
			}
		}
		parts = append(parts, verdict(gate, forDoc, failReason))
	}
	return combine(gate, parts)
}

// verdict turns a set of records into one gate outcome.
func verdict(gate ID, records []Evidence, failReason string) Outcome {
	if len(records) == 0 {
		return Outcome{Gate: gate, Result: verification.ResultUnknown, ReasonCodes: []string{ReasonEvidenceMissing}}
	}

	out := Outcome{Gate: gate, Result: verification.ResultPass}
	// The verdict follows the results, never the reasons: a FAIL that arrives
	// without a reason code is still a FAIL.
	var failed, unknown bool
	var failReasons, unknownReasons []string
	for _, e := range records {
		out.EvidenceIDs = append(out.EvidenceIDs, e.ID)
		switch e.Result {
		case verification.ResultFail:
			failed = true
			switch {
			case failReason != "":
				failReasons = append(failReasons, failReason)
			case len(e.ReasonCodes) > 0:
				failReasons = append(failReasons, e.ReasonCodes...)
			case gate == DocSig:
				failReasons = append(failReasons, ReasonDocSigInvalid)
			default:
				failReasons = append(failReasons, ReasonUnspecified)
			}
		case verification.ResultUnknown:
			unknown = true
			if len(e.ReasonCodes) > 0 {
				unknownReasons = append(unknownReasons, e.ReasonCodes...)
			} else {
				unknownReasons = append(unknownReasons, ReasonUnspecified)
			}
		case verification.ResultPass:
		default:
			// An unrecognised result is never read as a pass.
			unknown = true
			unknownReasons = append(unknownReasons, ReasonEvidenceMissing)
		}
	}

	switch {
	case failed:
		out.Result, out.ReasonCodes = verification.ResultFail, dedupe(failReasons)
	case unknown:
		out.Result, out.ReasonCodes = verification.ResultUnknown, dedupe(unknownReasons)
	}
	sortIDs(out.EvidenceIDs)
	return out
}

func combine(gate ID, parts []Outcome) Outcome {
	out := Outcome{Gate: gate, Result: verification.ResultPass}
	var failed, unknown bool
	var failReasons, unknownReasons []string
	for _, p := range parts {
		out.EvidenceIDs = append(out.EvidenceIDs, p.EvidenceIDs...)
		switch p.Result {
		case verification.ResultFail:
			failed = true
			failReasons = append(failReasons, p.ReasonCodes...)
		case verification.ResultUnknown:
			unknown = true
			unknownReasons = append(unknownReasons, p.ReasonCodes...)
		}
	}
	switch {
	case failed:
		out.Result, out.ReasonCodes = verification.ResultFail, dedupe(failReasons)
	case unknown:
		out.Result, out.ReasonCodes = verification.ResultUnknown, dedupe(unknownReasons)
	}
	out.EvidenceIDs = dedupeIDs(out.EvidenceIDs)
	return out
}

// capture checks liveness and identity match came from the same capture.
//
// Without it, a live person could pass liveness while a photograph of someone
// else passes the match: two genuine findings about two different people.
// Outside dev both records must name their capture and the captures must agree.
// In dev the stand-ins carry no capture, so a missing capture passes; captures
// that are present and differ still fail.
func capture(in Input) Outcome {
	live := ofType(in.Evidence, verification.EvidenceLiveness)
	match := ofType(in.Evidence, verification.EvidenceIdentityMatch)
	out := Outcome{Gate: Capture, Result: verification.ResultPass}
	for _, e := range append(append([]Evidence{}, live...), match...) {
		out.EvidenceIDs = append(out.EvidenceIDs, e.ID)
	}
	sortIDs(out.EvidenceIDs)

	if len(live) == 0 || len(match) == 0 {
		out.Result, out.ReasonCodes = verification.ResultUnknown, []string{ReasonEvidenceMissing}
		return out
	}

	captures := map[uuid.UUID]bool{}
	missing := false
	for _, e := range append(append([]Evidence{}, live...), match...) {
		if e.CaptureID == nil {
			missing = true
			continue
		}
		captures[*e.CaptureID] = true
	}

	switch {
	case len(captures) > 1:
		out.Result, out.ReasonCodes = verification.ResultFail, []string{ReasonCaptureIntegrity}
	case missing && in.Env != "dev":
		out.Result, out.ReasonCodes = verification.ResultFail, []string{ReasonCaptureIntegrity}
	}
	return out
}

// provenance is HG-PROV: every record a gate rested on must come from a
// provider class permitted in this environment. It is the fourth control that
// keeps stand-in evidence out of a real decision.
func provenance(in Input, used []Evidence) Outcome {
	out := Outcome{Gate: Provenance, Result: verification.ResultPass}
	for _, e := range used {
		out.EvidenceIDs = append(out.EvidenceIDs, e.ID)
		if !classPermitted(e.ProviderClass, in.Env) {
			out.Result, out.ReasonCodes = verification.ResultFail, []string{ReasonProviderClassNotPermitted}
		}
	}
	sortIDs(out.EvidenceIDs)
	return out
}

// freshness is HG-FRESH: evaluated at decision time, so a sweeper that has
// fallen behind cannot make stale evidence count.
func freshness(in Input, used []Evidence) Outcome {
	out := Outcome{Gate: Freshness, Result: verification.ResultPass}
	for _, e := range used {
		out.EvidenceIDs = append(out.EvidenceIDs, e.ID)
		if !e.ValidUntil.After(in.At) {
			out.Result, out.ReasonCodes = verification.ResultUnknown, []string{ReasonEvidenceStale}
		}
	}
	sortIDs(out.EvidenceIDs)
	return out
}

func usedEvidence(in Input, outcomes []Outcome) []Evidence {
	byID := map[uuid.UUID]Evidence{}
	for _, e := range in.Evidence {
		byID[e.ID] = e
	}
	seen := map[uuid.UUID]bool{}
	var out []Evidence
	for _, o := range outcomes {
		for _, id := range o.EvidenceIDs {
			if !seen[id] {
				seen[id] = true
				out = append(out, byID[id])
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID.String() < out[j].ID.String() })
	return out
}

func ofType(all []Evidence, typ verification.EvidenceType) []Evidence {
	var out []Evidence
	for _, e := range all {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func dedupeIDs(in []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for _, id := range in {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sortIDs(out)
	return out
}

func sortIDs(ids []uuid.UUID) {
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
}
