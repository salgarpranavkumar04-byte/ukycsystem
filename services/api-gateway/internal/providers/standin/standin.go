//go:build dev

// Package standin provides deterministic, development-only substitutes for
// every Phase 1 verification provider contract.
//
// Live registries and real bodies are unavailable in development, so these
// exercise each result class of each contract exactly once, from a fixed
// fixture catalogue (docs/phase-1/03-verification-ovd-evidence.md, Stand-In
// Providers). They are not a test harness for adversarial scenarios; that is
// Phase 4.
//
// # Why they cannot reach production
//
// Four independent controls, because any one of them would eventually be
// bypassed by someone in a hurry:
//
//  1. Every file carries the `dev` build tag, so a build without it contains
//     none of this code at all. internal/lintcheck asserts that.
//  2. Every constructor refuses to run unless ENV=dev.
//  3. Every finding is stamped provider_class=STAND_IN, which the evidence
//     table requires and cannot be edited afterwards.
//  4. A hard gate rejects STAND_IN evidence whenever ENV is not dev.
//
// # The two halves
//
// Each stand-in is split the way a real remote provider would be. A responder
// plays the provider: it looks up the fixture, builds a response and signs it.
// The adapter plays the core: it verifies the signature and the nonce echo,
// then interprets signals against the core's thresholds. Collapsing the two
// would test nothing about the contract that a real provider has to satisfy.
package standin

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// ErrNotDev is returned by every constructor outside ENV=dev.
var ErrNotDev = errors.New("standin: stand-in providers run only with ENV=dev")

// requireDev is the second of the four controls.
func requireDev(env string) error {
	if strings.TrimSpace(env) != "dev" {
		return fmt.Errorf("%w (ENV=%q)", ErrNotDev, env)
	}
	return nil
}

// Version is recorded as provider_version on every finding.
const Version = "standin-1.0.0"

// thresholdsVersion is recorded when no signal interpretation was involved.
const thresholdsVersion = "standin-direct"

// devKey derives a stand-in signing key from a published label.
//
// These keys are public by design: the seed is in this source file. That is
// acceptable only because nothing they sign is ever trusted outside ENV=dev,
// and it is what makes every stand-in signature reproducible across machines.
// A real provider key is never derived this way.
func devKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ukyc/standin-key/v1/" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// response is what a responder returns: the signed bytes and signature, as a
// remote provider would send them over the wire.
type response struct {
	signedBytes []byte
	signature   []byte
}

// responder plays the external provider.
type responder struct {
	signer *signing.LocalSigner
	typ    string
}

func newResponder(label, typ string) (*responder, error) {
	signer, err := signing.NewLocalSigner("standin-"+label, signing.PurposeProviderResponse, devKey(label))
	if err != nil {
		return nil, err
	}
	return &responder{signer: signer, typ: typ}, nil
}

func (r *responder) sign(payload any) (response, error) {
	sig, err := signing.Sign(r.signer, signing.CtxProviderResponse, signing.Header{Typ: r.typ}, payload)
	if err != nil {
		return response{}, fmt.Errorf("standin: sign response: %w", err)
	}
	return response{signedBytes: sig.SignedBytes, signature: sig.Bytes}, nil
}

// verifier plays the core side of the signature check.
type verifier struct {
	key signing.Key
}

// verify checks a response and decodes its payload.
//
// A response failing verification is not a finding about the customer: it is
// UNKNOWN(RESPONSE_SIGNATURE_INVALID), and it raises the question of whether the
// provider itself is compromised (§13.4).
func (v verifier) verify(resp response, into any) (status string, err error) {
	obj, err := signing.Verify(v.key, signing.CtxProviderResponse, resp.signedBytes, resp.signature)
	if err != nil {
		return "INVALID", err
	}
	if err := json.Unmarshal(obj.Payload, into); err != nil {
		return "INVALID", fmt.Errorf("standin: decode verified payload: %w", err)
	}
	return "VERIFIED", nil
}

// Reason codes stand-ins write.
const (
	ReasonResponseSignatureInvalid = "RESPONSE_SIGNATURE_INVALID"
	ReasonResponseInvalid          = "RESPONSE_INVALID"
	ReasonUnknownFixture           = "UNKNOWN_FIXTURE"
)

// nonceFor derives the nonce a request carries. Deterministic per check, so a
// retried request is recognisable, and echoed by the responder so a response
// cannot be replayed onto a different request.
func nonceFor(req verification.ProviderRequest) string {
	sum := sha256.Sum256([]byte("ukyc/standin-nonce/v1|" + req.CheckID.String()))
	return fmt.Sprintf("%x", sum[:12])
}

// inputDigestFor is the digest of what was notionally evaluated.
func inputDigestFor(req verification.ProviderRequest, what string) []byte {
	sum := sha256.Sum256([]byte("ukyc/standin-input/v1|" + what + "|" + req.SubjectRef))
	return sum[:]
}

// unknownFinding builds an UNKNOWN finding the adapter produces itself.
func unknownFinding(p verification.Provenance, req verification.ProviderRequest, what string, reasons ...string) verification.Finding {
	return verification.Finding{
		Result:                  verification.ResultUnknown,
		ReasonCodes:             reasons,
		Provenance:              p,
		InputDigest:             inputDigestFor(req, what),
		ResponseSignatureStatus: "INVALID",
		ObservedAt:              time.Now(),
		ValidFor:                time.Hour,
	}
}

// waitOrDone blocks until ctx ends. Used by the fixture that simulates a
// provider that never answers.
func waitOrDone(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}
