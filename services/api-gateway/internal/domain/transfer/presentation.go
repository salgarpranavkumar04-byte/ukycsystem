package transfer

import (
	"context"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// The platform's side of Provider Contract v1 (docs/phase-1/05 §19.2), as
// Phase 1 needs it: one capture, answering one challenge, evaluated twice —
// is a live person present now (§17), and are they the person this credential
// was issued to (§18).
//
// A provider decides nothing. It reports signals, the assertions the platform
// cannot make for itself, and what it is: a stand-in, an unvalidated model or
// a validated one. Thresholds, the outcome matrix and every state change are
// the platform's.

// Challenge is what the holder's page shows and what the capture must answer.
// The secret halves — the nonce and the visual code — are shown once and kept
// only as digests.
type Challenge struct {
	ChallengeID    uuid.UUID
	ServerNonce    string
	VisualCode     string
	ActiveSequence []string
	RespondBy      time.Time
	MinCaptureMS   int
	MaxCaptureMS   int
}

// Capture is one capture of the holder, answering one challenge.
type Capture struct {
	TransferID uuid.UUID
	CaptureID  uuid.UUID
	// Ref is what the channel calls the media. Phase 1 has no media pipeline:
	// in development it names a stand-in person's capture.
	Ref        string
	DurationMS int
	Challenge  Challenge
}

// Assertions are what only the provider can say about the capture itself
// (HG-CAPTURE). Without them a live person can answer the challenge while a
// photograph of someone else is matched: the split capture of 00 C1.
type Assertions struct {
	// ChallengeObserved: the visual code and the active sequence were seen in
	// the capture itself.
	ChallengeObserved bool
	// SingleFaceThroughout: one face, for the whole capture.
	SingleFaceThroughout bool
	// SameFramesAsLiveness: the match was computed over the frames liveness
	// was computed over. Meaningless on the liveness call, where it is true.
	SameFramesAsLiveness bool
	// FaceTrackID ties both evaluations to one tracked face.
	FaceTrackID string
}

// Probe is which face in the capture the match is of: the one liveness
// tracked, named by the platform from the liveness evaluation.
type Probe struct {
	FaceTrackID string
}

// Evaluation is a provider's answer: a finding the platform turns into
// evidence, and the assertions the hard gate needs.
type Evaluation struct {
	Finding    verification.Finding
	Assertions Assertions
}

// PresentationProvider evaluates transfer-time captures. Phase 1 has only
// stand-ins: the liveness engine's adapter is P1.12, and until it is
// conformance-tested no result of it may leave a development environment
// (provider class, HG-PROV).
type PresentationProvider interface {
	// Liveness answers §17: was a live person present for this challenge?
	Liveness(ctx context.Context, c Capture) (Evaluation, error)
	// Match answers §18, and is called only when liveness passed: is the
	// person in this capture the person the reference was enrolled from? It is
	// 1:1 against material handed to it per call, and never a search. The
	// probe names the face liveness tracked, so the match is of that face and
	// not of another one in the same frames (contract P5).
	Match(ctx context.Context, c Capture, probe Probe, reference biometricref.Material) (Evaluation, error)
}

// ReferenceSource hands the platform the issuer's enrolled template for one
// match. It is the narrow port biometricref.References fills; the transfer
// never reads an institution's biometric tables itself.
type ReferenceSource interface {
	ForCredential(ctx context.Context, credentialID uuid.UUID, basisRef string) (biometricref.Material, error)
}
