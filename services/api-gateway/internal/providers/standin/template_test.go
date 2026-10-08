//go:build dev

package standin

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/biometricref"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// A fixture capture yields a stand-in template naming the fixture, at its
// liveness signal's quality; anything else yields none, as an outcome rather
// than an outage.
func TestTheStandInExtractsAFixtureTemplate(t *testing.T) {
	x, err := NewTemplateExtractor("dev")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tmpl, err := x.Extract(ctx, CaptureSubject("fx-pass-001", uuid.New()))
	if err != nil {
		t.Fatal(err)
	}
	if subject, ok := TemplateSubject(tmpl.Bytes); !ok || subject != "fx-pass-001" {
		t.Fatalf("template names %q", subject)
	}
	if tmpl.Format != TemplateFormat || tmpl.QualityPPM != 900_000 || tmpl.ProviderClass != verification.ClassStandIn {
		t.Fatalf("template %+v", tmpl)
	}
	low, err := x.Extract(ctx, CaptureSubject("fx-lowquality-007", uuid.New()))
	if err != nil || low.QualityPPM != 200_000 {
		t.Fatalf("a low-quality capture: %+v, %v", low, err)
	}
	for _, subject := range []string{"fx-pass-001", "fx-docsig-fail-002:capture:" + uuid.NewString(), "someone:capture:" + uuid.NewString()} {
		if _, err := x.Extract(ctx, subject); !errors.Is(err, biometricref.ErrNoTemplate) {
			t.Errorf("%q: %v, want ErrNoTemplate", subject, err)
		}
	}
	if _, ok := TemplateSubject([]byte("another-format:fx-pass-001")); ok {
		t.Error("a template of another format named a subject")
	}
}
