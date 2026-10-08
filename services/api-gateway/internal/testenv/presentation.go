package testenv

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// Presence stands in for a transfer-time capture provider
// (transfer.PresentationProvider). A capture names a person, as onboarding's
// does ("person:capture:<id>"), and what the provider reports follows from the
// person's name, so a test says what it means by naming the person:
//
//	spoof-…          liveness FAIL
//	unsure-…         liveness UNKNOWN
//	nochallenge-…    the challenge was not visible in the capture
//	twofaces-…       more than one face
//	split-…          the match was computed over other frames
//	othertrack-…     the match was of a face liveness never tracked
//	unsurematch-…    holder match UNKNOWN
//	providerdown-…   the provider cannot answer at all
//
// Any other person is live, and matches the reference they were enrolled from
// and no other.
type Presence struct{}

// prefix reports whether a capture's person carries a marker.
func prefix(ref, marker string) bool {
	person, _, _ := strings.Cut(ref, ":capture:")
	return strings.HasPrefix(person, marker)
}

func person(ref string) string {
	p, _, _ := strings.Cut(ref, ":capture:")
	return p
}

func (Presence) provenance() verification.Provenance {
	return verification.Provenance{
		ProviderID: "testenv-presence", ProviderVersion: "1", ProviderClass: verification.ClassStandIn,
		ThresholdsVersion: "t-v0", ModelID: "testenv-model", ModelVersion: "1", WeightsDigest: "sha256:testenv",
	}
}

func (p Presence) finding(result verification.Result, reasons ...string) verification.Finding {
	quality := 900
	return verification.Finding{
		Result: result, ReasonCodes: reasons, Provenance: p.provenance(), Quality: &quality,
		ObservedAt: time.Now().Add(-time.Second), ValidFor: time.Hour, Signals: map[string]any{},
	}
}

// Liveness implements transfer.PresentationProvider.
func (p Presence) Liveness(_ context.Context, c transfer.Capture) (transfer.Evaluation, error) {
	if prefix(c.Ref, "providerdown-") {
		return transfer.Evaluation{}, errors.New("testenv: the presence provider is not answering")
	}
	input := sha256.Sum256([]byte(c.Ref + "|liveness"))
	e := transfer.Evaluation{
		Assertions: transfer.Assertions{
			ChallengeObserved: !prefix(c.Ref, "nochallenge-"), SingleFaceThroughout: !prefix(c.Ref, "twofaces-"),
			SameFramesAsLiveness: true, FaceTrackID: "track-" + person(c.Ref),
		},
	}
	switch {
	case prefix(c.Ref, "spoof-"):
		e.Finding = p.finding(verification.ResultFail, "LIVENESS_SIGNAL_BELOW_THRESHOLD")
	case prefix(c.Ref, "unsure-"):
		e.Finding = p.finding(verification.ResultUnknown, "LOW_QUALITY")
	default:
		e.Finding = p.finding(verification.ResultPass)
	}
	e.Finding.InputDigest = input[:]
	return e, nil
}

// Match implements transfer.PresentationProvider: a 1:1 comparison against the
// template it is handed, of the face the probe names, and nothing kept.
func (p Presence) Match(_ context.Context, c transfer.Capture, probe transfer.Probe,
	reference biometricref.Material) (transfer.Evaluation, error) {
	if prefix(c.Ref, "providerdown-") {
		return transfer.Evaluation{}, errors.New("testenv: the matcher is not answering")
	}
	enrolled := strings.TrimPrefix(string(reference.Template), TemplateFormat+":")
	input := sha256.Sum256([]byte(c.Ref + "|match"))
	track := probe.FaceTrackID
	if prefix(c.Ref, "othertrack-") {
		// A match of a face liveness never tracked.
		track = "track-someone-else"
	}
	e := transfer.Evaluation{
		Assertions: transfer.Assertions{
			ChallengeObserved: true, SingleFaceThroughout: true, SameFramesAsLiveness: !prefix(c.Ref, "split-"),
			FaceTrackID: track,
		},
	}
	switch {
	case prefix(c.Ref, "unsurematch-"):
		e.Finding = p.finding(verification.ResultUnknown, "MATCH_SIGNAL_INCONCLUSIVE")
	case enrolled == person(c.Ref):
		e.Finding = p.finding(verification.ResultPass)
	default:
		e.Finding = p.finding(verification.ResultFail, "MATCH_SIGNAL_BELOW_THRESHOLD")
	}
	e.Finding.InputDigest = input[:]
	return e, nil
}
