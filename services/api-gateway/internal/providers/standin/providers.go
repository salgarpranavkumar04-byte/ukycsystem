//go:build dev

package standin

import (
	"context"
	"fmt"
	"time"

	"ukyc/services/api-gateway/internal/domain/verification"
)

// Provider ids, recorded on checks and evidence.
const (
	BiometricAuthID = "standin-biometric-auth"
	LivenessID      = "standin-liveness"
	MatchID         = "standin-match"
	ScreeningID     = "standin-screening"
)

// Model provenance for the ML-shaped stand-ins. The evidence table requires a
// model and weights for liveness and match findings; these say plainly that
// there is no model.
const (
	standinModelVersion  = "0.0.0-no-model"
	standinWeightsDigest = "sha256:none-standin-has-no-weights"
)

// wireResponse is the payload every stand-in responder signs.
type wireResponse struct {
	Fixture    string `json:"fixture"`
	CheckID    string `json:"check_id"`
	Nonce      string `json:"nonce"`
	Outcome    string `json:"outcome,omitempty"`
	Signal     string `json:"signal,omitempty"`
	SignalPPM  int    `json:"signal_ppm,omitempty"`
	Quality    int    `json:"quality"`
	ObservedAt string `json:"observed_at"`
}

// kind says how a contract answers.
type kind int

const (
	// direct contracts answer PASS, FAIL or UNKNOWN themselves: a screening
	// list either matches or it does not.
	direct kind = iota
	// signalled contracts report a score, and the core decides.
	signalled
)

// Adapter is one stand-in contract, both halves.
type Adapter struct {
	id         string
	evidence   verification.EvidenceType
	kind       kind
	signalName string
	failReason string
	modelID    string

	responder  *responder
	verifier   verifier
	thresholds verification.Thresholds

	outcome func(Fixture) Outcome
	signal  func(Fixture) Signal

	// tamperNonce is a test seam: a responder that echoes the wrong nonce.
	tamperNonce bool
}

// ID implements verification.Provider.
func (a *Adapter) ID() string { return a.id }

// Provenance implements verification.Provider.
func (a *Adapter) Provenance() verification.Provenance {
	p := verification.Provenance{
		ProviderID:        a.id,
		ProviderVersion:   Version,
		ProviderClass:     verification.ClassStandIn,
		ThresholdsVersion: thresholdsVersion,
	}
	if a.kind == signalled {
		p.ModelID = a.modelID
		p.ModelVersion = standinModelVersion
		p.WeightsDigest = standinWeightsDigest
		p.ThresholdsVersion = a.thresholds.Version
	}
	return p
}

// Evaluate implements verification.Provider.
func (a *Adapter) Evaluate(ctx context.Context, req verification.ProviderRequest) (verification.Finding, error) {
	if err := ctx.Err(); err != nil {
		return verification.Finding{}, err
	}
	if req.CheckType != a.evidence {
		// Routing a check to the wrong provider is a configuration fault.
		return verification.Finding{}, verification.Permanent(
			fmt.Errorf("standin: %s handles %s checks, not %s", a.id, a.evidence, req.CheckType))
	}

	fixture, ok := Lookup(req.SubjectRef)
	if !ok {
		return verification.Finding{}, verification.Permanent(
			fmt.Errorf("standin: %s is not a fixture subject (%s)", req.SubjectRef, ReasonUnknownFixture))
	}

	// ---- provider half
	nonce := nonceFor(req)
	wire := wireResponse{
		Fixture:    fixture.Token,
		CheckID:    req.CheckID.String(),
		Nonce:      nonce,
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
	}
	switch a.kind {
	case direct:
		o := a.outcome(fixture)
		if o == OutcomeNone {
			return verification.Finding{}, verification.Permanent(
				fmt.Errorf("standin: fixture %s has no %s outcome", fixture.Token, a.evidence))
		}
		wire.Outcome = string(o)
		wire.Quality = 1000
	case signalled:
		s := a.signal(fixture)
		if !s.Present {
			return verification.Finding{}, verification.Permanent(
				fmt.Errorf("standin: fixture %s has no %s signal", fixture.Token, a.evidence))
		}
		wire.Signal, wire.SignalPPM, wire.Quality = a.signalName, s.PPM, s.Quality
	}
	if a.tamperNonce {
		wire.Nonce = "not-the-nonce-we-sent"
	}

	resp, err := a.responder.sign(wire)
	if err != nil {
		return verification.Finding{}, err
	}

	// ---- core half
	prov := a.Provenance()

	var got wireResponse
	status, verifyErr := a.verifier.verify(resp, &got)
	if verifyErr != nil {
		return unknownFinding(prov, req, string(a.evidence), ReasonResponseSignatureInvalid), nil
	}
	if got.Nonce != nonce || got.CheckID != req.CheckID.String() {
		// A validly signed response to a different request is a replay. The
		// signature proves who sent it, not that it answers this question.
		f := unknownFinding(prov, req, string(a.evidence), ReasonResponseInvalid)
		f.ResponseSignatureStatus = status
		return f, nil
	}
	observed, err := time.Parse(time.RFC3339, got.ObservedAt)
	if err != nil {
		f := unknownFinding(prov, req, string(a.evidence), ReasonResponseInvalid)
		f.ResponseSignatureStatus = status
		return f, nil
	}

	quality := got.Quality
	finding := verification.Finding{
		Provenance:              prov,
		InputDigest:             inputDigestFor(req, string(a.evidence)),
		ResponseSignatureStatus: status,
		ObservedAt:              observed.Add(-time.Second),
		ValidFor:                24 * time.Hour,
		Quality:                 &quality,
		Signals:                 map[string]any{},
	}

	// A subject naming a capture ("fx-pass-001:capture:<uuid>") ties the finding
	// to it, so liveness and match on one capture can be shown to be one capture.
	finding.CaptureID = CaptureFrom(req.SubjectRef)

	switch a.kind {
	case direct:
		finding.Result = verification.Result(got.Outcome)
		switch finding.Result {
		case verification.ResultFail:
			finding.ReasonCodes = []string{a.failReason}
		case verification.ResultUnknown:
			finding.ReasonCodes = []string{verification.ReasonInconclusiveSignal}
		case verification.ResultPass:
		default:
			f := unknownFinding(prov, req, string(a.evidence), ReasonResponseInvalid)
			f.ResponseSignatureStatus = status
			return f, nil
		}
	case signalled:
		result, reasons, err := a.thresholds.Interpret(a.evidence, map[string]int{got.Signal: got.SignalPPM}, got.Quality)
		if err != nil {
			return verification.Finding{}, verification.Permanent(err)
		}
		finding.Result, finding.ReasonCodes = result, reasons
		finding.Signals[got.Signal] = got.SignalPPM
	}
	return finding, nil
}

func newAdapter(env, label string, a *Adapter) (*Adapter, error) {
	if err := requireDev(env); err != nil {
		return nil, err
	}
	resp, err := newResponder(label, "StandInResponse")
	if err != nil {
		return nil, err
	}
	a.responder = resp
	a.verifier = verifier{key: resp.signer.RegistryKey()}
	if a.kind == signalled {
		if err := a.thresholds.Validate(); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// NewBiometricAuth is the UIDAI-like biometric authentication stand-in.
//
// Initial KYC only, never at transfer: a relying institution asking for
// national-identifier authentication at transfer would be collecting the very
// identifier reuse exists to avoid collecting.
func NewBiometricAuth(env string) (*Adapter, error) {
	return newAdapter(env, "biometric-auth", &Adapter{
		id: BiometricAuthID, evidence: verification.EvidenceBiometricAuth, kind: direct,
		failReason: "BIOMETRIC_AUTH_FAILED",
		outcome:    func(f Fixture) Outcome { return f.BiometricAuth },
	})
}

// NewScreening is the sanctions-list stand-in: a fixed tiny list, exact match.
func NewScreening(env string) (*Adapter, error) {
	return newAdapter(env, "screening", &Adapter{
		id: ScreeningID, evidence: verification.EvidenceSanctionsScreening, kind: direct,
		failReason: "SANCTIONS_MATCH",
		outcome:    func(f Fixture) Outcome { return f.Screening },
	})
}

// NewLiveness is the liveness stand-in. It reports a score; the core's
// thresholds decide.
func NewLiveness(env string, thresholds verification.Thresholds) (*Adapter, error) {
	return newAdapter(env, "liveness", &Adapter{
		id: LivenessID, evidence: verification.EvidenceLiveness, kind: signalled,
		signalName: "liveness_ppm", modelID: "standin-liveness", thresholds: thresholds,
		signal: func(f Fixture) Signal { return f.Liveness },
	})
}

// NewIdentityMatch is the 1:1 match stand-in for live capture against the OVD
// photo. It reports a score; the core's thresholds decide.
func NewIdentityMatch(env string, thresholds verification.Thresholds) (*Adapter, error) {
	return newAdapter(env, "identity-match", &Adapter{
		id: MatchID, evidence: verification.EvidenceIdentityMatch, kind: signalled,
		signalName: "match_ppm", modelID: "standin-match", thresholds: thresholds,
		signal: func(f Fixture) Signal { return f.Match },
	})
}

// All builds every evidence-producing stand-in, for wiring a development
// worker in one call.
func All(env string, thresholds verification.Thresholds) (verification.ProviderSet, error) {
	var providers []verification.Provider
	for _, build := range []func() (*Adapter, error){
		func() (*Adapter, error) { return NewBiometricAuth(env) },
		func() (*Adapter, error) { return NewScreening(env) },
		func() (*Adapter, error) { return NewLiveness(env, thresholds) },
		func() (*Adapter, error) { return NewIdentityMatch(env, thresholds) },
	} {
		a, err := build()
		if err != nil {
			return nil, err
		}
		providers = append(providers, a)
	}
	return verification.NewProviderSet(providers...)
}
