//go:build dev

package standin

import (
	"strings"

	"github.com/google/uuid"
)

// Fixture is one subject in the catalogue, with its outcome for each contract.
//
// Identifiers are fx-* tokens and never resemble a real PAN, Aadhaar, passport
// or phone number (§ Stand-In Providers, Rules). A fixture that looked real
// would sooner or later be mistaken for real data in a log or a screenshot.
type Fixture struct {
	Token string

	// Document source.
	Document DocumentOutcome
	// Biometric authentication, liveness and match, and screening. Empty means
	// the contract does not apply to this fixture ("—" or "not run" in the
	// catalogue); asking for it anyway is a misuse of the fixture.
	BiometricAuth Outcome
	Liveness      Signal
	Match         Signal
	Screening     Outcome
	// Capture is what the capture itself is like at transfer time: whether the
	// challenge was in it, whether one face was in it throughout, and whether
	// the match was computed over the frames liveness was (§17.2, HG-CAPTURE).
	// Empty means a well-formed capture.
	Capture CaptureIntegrity

	Purpose string
}

// Outcome is a direct yes/no/unknown answer.
type Outcome string

const (
	OutcomeNone    Outcome = ""
	OutcomePass    Outcome = "PASS"
	OutcomeFail    Outcome = "FAIL"
	OutcomeUnknown Outcome = "UNKNOWN"
)

// Signal is what a liveness or match responder reports: a score in parts per
// million and a capture quality, never a decision.
type Signal struct {
	Present bool
	PPM     int
	Quality int
}

// CaptureIntegrity is how a transfer-time capture is malformed, if it is.
type CaptureIntegrity string

const (
	CaptureWellFormed CaptureIntegrity = ""
	// CaptureUnobserved: the challenge was never in the capture — a recording
	// made before the challenge was issued.
	CaptureUnobserved CaptureIntegrity = "CHALLENGE_NOT_OBSERVED"
	// CaptureMultiFace: more than one face, for some of the capture.
	CaptureMultiFace CaptureIntegrity = "MULTIPLE_FACES"
	// CaptureSplit: the match was computed over other frames than liveness —
	// the split capture of 00 C1.
	CaptureSplit CaptureIntegrity = "FRAMES_DIFFER"
)

// DocumentOutcome describes what the document source returns.
type DocumentOutcome string

const (
	DocumentNone     DocumentOutcome = ""
	DocumentValid    DocumentOutcome = "VALID"
	DocumentTampered DocumentOutcome = "TAMPERED_SIGNATURE"
	DocumentExpired  DocumentOutcome = "EXPIRED"
	DocumentTimeout  DocumentOutcome = "TIMEOUT"
	DocumentUploaded DocumentOutcome = "CUSTOMER_UPLOADED"
)

var (
	livePass    = Signal{Present: true, PPM: 970_000, Quality: 900}
	liveSpoof   = Signal{Present: true, PPM: 120_000, Quality: 900}
	liveLowQual = Signal{Present: true, PPM: 950_000, Quality: 200}
	matchPass   = Signal{Present: true, PPM: 930_000, Quality: 900}
	matchFail   = Signal{Present: true, PPM: 210_000, Quality: 900}
	// Between the fail line and the pass line: a margin the core will not call.
	matchUnsure = Signal{Present: true, PPM: 650_000, Quality: 900}
)

// Catalogue is the fixture set: one subject per contract result class, no
// randomness anywhere.
var Catalogue = []Fixture{
	{
		Token: "fx-pass-001", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Screening: OutcomePass,
		Purpose: "Happy path",
	},
	{
		Token: "fx-docsig-fail-002", Document: DocumentTampered,
		Purpose: "Hard gate DOC_SIG_INVALID",
	},
	{
		Token: "fx-doc-expired-003", Document: DocumentExpired,
		Purpose: "Hard gate DOC_EXPIRED",
	},
	{
		Token: "fx-provider-unknown-004", Document: DocumentTimeout,
		Purpose: "UNKNOWN(PROVIDER_TIMEOUT), retries, then exhaustion",
	},
	{
		Token: "fx-spoof-005", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: liveSpoof,
		Purpose: "LIVENESS_FAILED",
	},
	{
		Token: "fx-mismatch-006", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchFail,
		Purpose: "Identity match fail",
	},
	{
		Token: "fx-lowquality-007", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: liveLowQual,
		Purpose: "UNKNOWN(LOW_QUALITY), retry, then INCONCLUSIVE",
	},
	{
		Token: "fx-osv-address-008", Document: DocumentUploaded,
		Liveness: livePass, Match: matchPass,
		Purpose: "INSTITUTION_OSV path, AL1 address",
	},
	{
		Token: "fx-duplicate-009", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Screening: OutcomePass,
		Purpose: "Duplicate lookup index, MANUAL_REVIEW",
	},
	{
		Token: "fx-sanctions-010", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Screening: OutcomeFail,
		Purpose: "Sanctions hit, policy decides",
	},

	// Fixtures 011-014 extend the design's catalogue. The backlog requires every
	// contract to produce PASS, FAIL and UNKNOWN at least once; the original ten
	// have no UNKNOWN for biometric auth, match or screening, and no FAIL for
	// biometric auth.
	{
		Token: "fx-bioauth-fail-011", Document: DocumentValid,
		BiometricAuth: OutcomeFail, Liveness: livePass, Match: matchPass,
		Purpose: "Biometric authentication FAIL",
	},
	{
		Token: "fx-bioauth-unknown-012", Document: DocumentValid,
		BiometricAuth: OutcomeUnknown, Liveness: livePass, Match: matchPass,
		Purpose: "Biometric authentication UNKNOWN",
	},
	{
		Token: "fx-match-unknown-013", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchUnsure,
		Purpose: "Identity match inconclusive between thresholds",
	},
	{
		Token: "fx-screening-unknown-014", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Screening: OutcomeUnknown,
		Purpose: "Screening list unavailable, UNKNOWN",
	},

	// Fixtures 015-017 are transfer-time capture integrity (HG-CAPTURE): a
	// capture can be of a live person and still prove nothing about who is
	// presenting the credential.
	{
		Token: "fx-unobserved-015", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Capture: CaptureUnobserved,
		Purpose: "The challenge was not in the capture: a recording",
	},
	{
		Token: "fx-multiface-016", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Capture: CaptureMultiFace,
		Purpose: "More than one face in the capture",
	},
	{
		Token: "fx-split-017", Document: DocumentValid,
		BiometricAuth: OutcomePass, Liveness: livePass, Match: matchPass, Capture: CaptureSplit,
		Purpose: "Split capture: a live person answers, another face is matched",
	},
}

// Lookup resolves a fixture from a subject reference.
//
// A subject reference names a fixture either exactly ("fx-pass-001") or as a
// prefix followed by a colon ("fx-pass-001:capture-2"), so one fixture subject
// can stand behind several captures or documents.
func Lookup(subjectRef string) (Fixture, bool) {
	token, _, _ := strings.Cut(subjectRef, ":")
	for _, f := range Catalogue {
		if f.Token == token {
			return f, true
		}
	}
	return Fixture{}, false
}

// CaptureSubject names one capture of a fixture subject.
func CaptureSubject(token string, capture uuid.UUID) string {
	return token + ":capture:" + capture.String()
}

// CaptureFrom reads the capture a subject reference names, if it names one.
func CaptureFrom(subjectRef string) *uuid.UUID {
	parts := strings.Split(subjectRef, ":")
	if len(parts) != 3 || parts[1] != "capture" {
		return nil
	}
	id, err := uuid.Parse(parts[2])
	if err != nil {
		return nil
	}
	return &id
}
