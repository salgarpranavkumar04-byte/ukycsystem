//go:build dev

package standin

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/domain/verification"
)

func presence(t *testing.T) *Presence {
	t.Helper()
	p, err := NewPresence("dev", verification.ThresholdsV0)
	if err != nil {
		t.Fatalf("NewPresence: %v", err)
	}
	return p
}

func capture(token string) transfer.Capture {
	return transfer.Capture{
		TransferID: uuid.Must(uuid.NewV7()), CaptureID: uuid.Must(uuid.NewV7()),
		Ref: CaptureSubject(token, uuid.Must(uuid.NewV7())), DurationMS: 5000,
		Challenge: transfer.Challenge{
			ChallengeID: uuid.Must(uuid.NewV7()), ServerNonce: "nonce", VisualCode: "4K7Q",
			ActiveSequence: []string{"BLINK", "TURN_LEFT"}, MinCaptureMS: 3000, MaxCaptureMS: 15000,
		},
	}
}

func reference(token string) biometricref.Material {
	return biometricref.Material{Template: []byte(TemplateFormat + ":" + token), Format: TemplateFormat}
}

// Each fixture produces the capture it is catalogued for, at transfer time:
// liveness as the fixture's signal says, and a match that is a comparison of
// two templates and nothing else.
func TestThePresenceStandInAnswersForItsFixture(t *testing.T) {
	ctx := context.Background()
	p := presence(t)
	for _, tc := range []struct {
		token               string
		liveness, match     verification.Result
		observed, oneFace   bool
		sameFrames          bool
		skipMatch           bool
		matchAgainstFixture string
	}{
		{token: "fx-pass-001", liveness: verification.ResultPass, match: verification.ResultPass,
			observed: true, oneFace: true, sameFrames: true},
		{token: "fx-spoof-005", liveness: verification.ResultFail, observed: true, oneFace: true, sameFrames: true,
			skipMatch: true},
		{token: "fx-lowquality-007", liveness: verification.ResultUnknown, observed: true, oneFace: true, sameFrames: true,
			skipMatch: true},
		{token: "fx-unobserved-015", liveness: verification.ResultPass, match: verification.ResultPass,
			observed: false, oneFace: true, sameFrames: true},
		{token: "fx-multiface-016", liveness: verification.ResultPass, match: verification.ResultPass,
			observed: true, oneFace: false, sameFrames: true},
		{token: "fx-split-017", liveness: verification.ResultPass, match: verification.ResultPass,
			observed: true, oneFace: true, sameFrames: false},
		{token: "fx-match-unknown-013", liveness: verification.ResultPass, match: verification.ResultUnknown,
			observed: true, oneFace: true, sameFrames: true},
	} {
		t.Run(tc.token, func(t *testing.T) {
			c := capture(tc.token)
			live, err := p.Liveness(ctx, c)
			if err != nil {
				t.Fatalf("Liveness: %v", err)
			}
			if live.Finding.Result != tc.liveness {
				t.Fatalf("liveness %s, want %s", live.Finding.Result, tc.liveness)
			}
			if live.Assertions.ChallengeObserved != tc.observed || live.Assertions.SingleFaceThroughout != tc.oneFace {
				t.Fatalf("liveness assertions %+v", live.Assertions)
			}
			if live.Finding.Provenance.ProviderClass != verification.ClassStandIn {
				t.Fatalf("a finding that is not marked a stand-in: %+v", live.Finding.Provenance)
			}
			if tc.skipMatch {
				return
			}
			matched, err := p.Match(ctx, c, transfer.Probe{FaceTrackID: live.Assertions.FaceTrackID}, reference(tc.token))
			if err != nil {
				t.Fatalf("Match: %v", err)
			}
			if matched.Finding.Result != tc.match || matched.Assertions.SameFramesAsLiveness != tc.sameFrames {
				t.Fatalf("match %s %+v, want %s", matched.Finding.Result, matched.Assertions, tc.match)
			}
			// The match is of the face liveness tracked, and says so.
			if matched.Assertions.FaceTrackID != live.Assertions.FaceTrackID {
				t.Fatalf("the match tracked %q, liveness %q", matched.Assertions.FaceTrackID, live.Assertions.FaceTrackID)
			}
		})
	}
}

// The match is a comparison, never a search: another person's template makes
// it FAIL, and a template of another extractor is not a mismatch at all.
func TestThePresenceStandInMatchesOneTemplateOnly(t *testing.T) {
	ctx := context.Background()
	p := presence(t)
	c := capture("fx-pass-001")

	other, err := p.Match(ctx, c, transfer.Probe{FaceTrackID: "track-fx-pass-001"}, reference("fx-duplicate-009"))
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if other.Finding.Result != verification.ResultFail {
		t.Fatalf("another person's template matched: %s", other.Finding.Result)
	}
	if _, err := p.Match(ctx, c, transfer.Probe{}, biometricref.Material{Template: []byte("other-format:x"),
		Format: "other-format"}); err == nil {
		t.Fatal("a template of another extractor was compared")
	}
	if _, err := p.Liveness(ctx, transfer.Capture{Ref: "not-a-fixture"}); err == nil {
		t.Fatal("a capture of nobody was evaluated")
	}
}

// A validly signed answer to another capture is a replay, not a finding: the
// core checks the echo before it believes anything.
func TestAnAnswerToAnotherCaptureIsNotAFinding(t *testing.T) {
	ctx := context.Background()
	p := presence(t)
	// The responder answers the capture it is given; the core compares the
	// echo with the capture it asked about. Here they differ.
	c := capture("fx-pass-001")
	tampered := *p
	tampered.responder = &responder{signer: p.responder.signer, typ: "PresenceResponse"}
	e, err := tampered.evaluate(transfer.Capture{
		TransferID: c.TransferID, CaptureID: uuid.Must(uuid.NewV7()), Ref: c.Ref, Challenge: c.Challenge,
	}, Fixture{Token: "fx-pass-001", Liveness: livePass}, verification.EvidenceLiveness, "liveness_ppm", livePass, true,
		"track-fx-pass-001")
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if e.Finding.Result != verification.ResultPass {
		t.Fatalf("the honest answer is %s", e.Finding.Result)
	}
	// And with another provider's key, the signature does not verify at all.
	other, err := signing.NewLocalSigner("someone-else", signing.PurposeProviderResponse, devKey("not-the-presence-provider"))
	if err != nil {
		t.Fatalf("NewLocalSigner: %v", err)
	}
	key := other.RegistryKey()
	key.KeyID = p.verifier.key.KeyID
	forged := *p
	forged.verifier = verifier{key: key}
	bad, err := forged.Liveness(ctx, c)
	if err != nil {
		t.Fatalf("Liveness: %v", err)
	}
	if bad.Finding.Result != verification.ResultUnknown || bad.Finding.ReasonCodes[0] != ReasonResponseSignatureInvalid {
		t.Fatalf("an unverifiable answer became %s %v", bad.Finding.Result, bad.Finding.ReasonCodes)
	}
}
