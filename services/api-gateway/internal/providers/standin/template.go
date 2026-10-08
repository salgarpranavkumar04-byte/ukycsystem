//go:build dev

package standin

import (
	"context"
	"fmt"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// TemplateFormat names the stand-in's template: the fixture subject, in the
// clear inside the envelope it is sealed in, so the stand-in matcher can tell
// one fixture person from another. There is no face in it.
const TemplateFormat = "standin-template-v1"

// TemplateExtractor stands in for template extraction at initial KYC
// (biometricref.TemplateExtractor): a fixture whose liveness signal is present
// yields a template naming the fixture, at that signal's quality.
type TemplateExtractor struct{}

// NewTemplateExtractor refuses to build outside dev.
func NewTemplateExtractor(env string) (*TemplateExtractor, error) {
	if err := requireDev(env); err != nil {
		return nil, err
	}
	return &TemplateExtractor{}, nil
}

// Extract implements biometricref.TemplateExtractor.
func (TemplateExtractor) Extract(_ context.Context, captureSubject string) (biometricref.Template, error) {
	f, ok := Lookup(captureSubject)
	if !ok || !f.Liveness.Present || CaptureFrom(captureSubject) == nil {
		return biometricref.Template{}, fmt.Errorf("%w: %q is not a fixture capture", biometricref.ErrNoTemplate, captureSubject)
	}
	return biometricref.Template{
		Bytes:  []byte(TemplateFormat + ":" + f.Token),
		Format: TemplateFormat, QualityPPM: f.Liveness.Quality * 1000,
		ModelID: "standin-template-extractor", ModelVersion: standinModelVersion,
		ProviderClass: verification.ClassStandIn,
	}, nil
}

// TemplateSubject reads the fixture a stand-in template names.
func TemplateSubject(template []byte) (string, bool) {
	const prefix = TemplateFormat + ":"
	if len(template) <= len(prefix) || string(template[:len(prefix)]) != prefix {
		return "", false
	}
	return string(template[len(prefix):]), true
}
