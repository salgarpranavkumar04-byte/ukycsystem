package biometricref

import (
	"context"
	"errors"

	"ukyc/services/api-gateway/internal/domain/verification"
)

// Template is what an extractor derives from a live capture, for enrollment.
type Template struct {
	Bytes         []byte
	Format        string
	QualityPPM    int
	ModelID       string
	ModelVersion  string
	ProviderClass verification.ProviderClass
}

// TemplateExtractor derives an enrollment template from a capture that passed
// liveness and identity match at initial KYC (docs/phase-1/05 §19; P1.12). In
// development a stand-in implements it; the liveness engine's adapter will.
// Without one, no reference is enrolled.
type TemplateExtractor interface {
	Extract(ctx context.Context, captureSubject string) (Template, error)
}

// ErrNoTemplate is an extractor finding nothing to enroll in the capture: an
// outcome, not an outage, so onboarding goes on without a reference.
var ErrNoTemplate = errors.New("biometricref: no template can be extracted from this capture")
