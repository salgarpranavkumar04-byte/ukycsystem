//go:build dev

package standin

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// The stand-in for transfer-time capture evaluation (Provider Contract v1,
// docs/phase-1/05 §19.2): liveness for a presentation, and a 1:1 match against
// a template handed to it per call. It keeps nothing, searches nothing, and
// decides nothing — the core applies the thresholds and the outcome matrix.
//
// The two halves are split as everywhere else in this package: a responder
// that signs what it saw, and a core half that verifies the signature and the
// echoed challenge before believing any of it.

// PresenceID is recorded as the provider on presentation findings.
const PresenceID = "standin-presence"

// presenceResponse is what the responder signs.
type presenceResponse struct {
	Fixture     string   `json:"fixture"`
	ChallengeID string   `json:"challenge_id"`
	CaptureID   string   `json:"capture_id"`
	Nonce       string   `json:"nonce"`
	Signal      string   `json:"signal"`
	SignalPPM   int      `json:"signal_ppm"`
	Quality     int      `json:"quality"`
	VisualCode  string   `json:"visual_code"`
	Sequence    []string `json:"sequence"`
	SingleFace  bool     `json:"single_face_throughout"`
	SameFrames  bool     `json:"same_frames_as_liveness"`
	FaceTrackID string   `json:"face_track_id"`
	ObservedAt  string   `json:"observed_at"`
}

// Presence implements transfer.PresentationProvider from the fixture
// catalogue. The fixture behind the capture says what the capture is like.
type Presence struct {
	responder  *responder
	verifier   verifier
	thresholds verification.Thresholds
}

// NewPresence builds the stand-in. It refuses outside dev, like every other.
func NewPresence(env string, thresholds verification.Thresholds) (*Presence, error) {
	if err := requireDev(env); err != nil {
		return nil, err
	}
	if err := thresholds.Validate(); err != nil {
		return nil, err
	}
	r, err := newResponder("presence", "PresenceResponse")
	if err != nil {
		return nil, err
	}
	return &Presence{responder: r, verifier: verifier{key: r.signer.RegistryKey()}, thresholds: thresholds}, nil
}

func (p *Presence) provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: PresenceID, ProviderVersion: Version, ProviderClass: verification.ClassStandIn,
		ThresholdsVersion: p.thresholds.Version, ModelID: "standin-presence-model", ModelVersion: standinModelVersion,
		WeightsDigest: standinWeightsDigest,
	}
}

// Liveness implements transfer.PresentationProvider.
func (p *Presence) Liveness(_ context.Context, c transfer.Capture) (transfer.Evaluation, error) {
	f, ok := Lookup(c.Ref)
	if !ok {
		return transfer.Evaluation{}, verification.Permanent(
			fmt.Errorf("standin: %s is not a fixture subject (%s)", c.Ref, ReasonUnknownFixture))
	}
	if !f.Liveness.Present {
		return transfer.Evaluation{}, verification.Permanent(
			fmt.Errorf("standin: fixture %s has no liveness signal", f.Token))
	}
	return p.evaluate(c, f, verification.EvidenceLiveness, "liveness_ppm", f.Liveness, true, "track-"+f.Token)
}

// Match implements transfer.PresentationProvider: one probe against one
// template, and nothing kept. The stand-in compares the fixture the capture is
// of with the fixture the template was made from, which is the only thing
// either of them says.
func (p *Presence) Match(_ context.Context, c transfer.Capture, probe transfer.Probe,
	reference biometricref.Material) (transfer.Evaluation, error) {
	f, ok := Lookup(c.Ref)
	if !ok {
		return transfer.Evaluation{}, verification.Permanent(
			fmt.Errorf("standin: %s is not a fixture subject (%s)", c.Ref, ReasonUnknownFixture))
	}
	enrolled, ok := TemplateSubject(reference.Template)
	if !ok {
		// A template this matcher cannot read is not a mismatch: it is a
		// reference of another extractor family.
		return transfer.Evaluation{}, verification.Permanent(
			fmt.Errorf("standin: the reference is %s, not %s", reference.Format, TemplateFormat))
	}
	signal := matchFail
	if enrolled == f.Token {
		signal = f.Match
		if !signal.Present {
			signal = matchPass
		}
	}
	return p.evaluate(c, f, verification.EvidenceHolderMatch, "match_ppm", signal, false, probe.FaceTrackID)
}

// evaluate is both halves: the responder answers for the fixture, and the core
// verifies what came back before interpreting it.
func (p *Presence) evaluate(c transfer.Capture, f Fixture, typ verification.EvidenceType, signalName string, signal Signal,
	liveness bool, track string) (transfer.Evaluation, error) {
	nonce := presenceNonce(c)
	wire := presenceResponse{
		Fixture: f.Token, ChallengeID: c.Challenge.ChallengeID.String(), CaptureID: c.CaptureID.String(), Nonce: nonce,
		Signal: signalName, SignalPPM: signal.PPM, Quality: signal.Quality,
		VisualCode: c.Challenge.VisualCode, Sequence: c.Challenge.ActiveSequence,
		SingleFace: f.Capture != CaptureMultiFace, SameFrames: liveness || f.Capture != CaptureSplit,
		FaceTrackID: track, ObservedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if f.Capture == CaptureUnobserved {
		// A recording made before this challenge existed: whatever it shows,
		// it does not show this challenge.
		wire.VisualCode, wire.Sequence = "", []string{}
	}
	resp, err := p.responder.sign(wire)
	if err != nil {
		return transfer.Evaluation{}, err
	}

	// ---- core half
	var got presenceResponse
	status, verifyErr := p.verifier.verify(resp, &got)
	input := sha256.Sum256([]byte("ukyc/standin-capture/v1|" + c.Ref + "|" + string(typ)))
	finding := verification.Finding{
		Provenance: p.provenance(), InputDigest: input[:], ResponseSignatureStatus: status,
		ObservedAt: time.Now().UTC().Add(-time.Second), ValidFor: time.Hour, Signals: map[string]any{},
	}
	if verifyErr != nil {
		finding.Result, finding.ReasonCodes = verification.ResultUnknown, []string{ReasonResponseSignatureInvalid}
		return transfer.Evaluation{Finding: finding}, nil
	}
	if got.Nonce != nonce || got.ChallengeID != c.Challenge.ChallengeID.String() || got.CaptureID != c.CaptureID.String() {
		// A validly signed answer to another question is a replay.
		finding.Result, finding.ReasonCodes = verification.ResultUnknown, []string{ReasonResponseInvalid}
		return transfer.Evaluation{Finding: finding}, nil
	}
	quality := got.Quality
	finding.Quality = &quality
	result, reasons, err := p.thresholds.Interpret(typ, map[string]int{got.Signal: got.SignalPPM}, got.Quality)
	if err != nil {
		return transfer.Evaluation{}, verification.Permanent(err)
	}
	finding.Result, finding.ReasonCodes = result, reasons
	finding.Signals[got.Signal] = got.SignalPPM

	// The challenge is observed only if what came back is the challenge that
	// was issued. The core compares; the provider only reports.
	observed := got.VisualCode == c.Challenge.VisualCode && slices.Equal(got.Sequence, c.Challenge.ActiveSequence)
	return transfer.Evaluation{
		Finding: finding,
		Assertions: transfer.Assertions{
			ChallengeObserved: observed, SingleFaceThroughout: got.SingleFace, SameFramesAsLiveness: got.SameFrames,
			FaceTrackID: got.FaceTrackID,
		},
	}, nil
}

// presenceNonce is what the responder echoes: derived from the challenge and
// the capture, so an answer cannot be carried to another capture.
func presenceNonce(c transfer.Capture) string {
	sum := sha256.Sum256([]byte("ukyc/standin-presence-nonce/v1|" + c.Challenge.ChallengeID.String() + "|" + c.CaptureID.String()))
	return fmt.Sprintf("%x", sum[:12])
}
