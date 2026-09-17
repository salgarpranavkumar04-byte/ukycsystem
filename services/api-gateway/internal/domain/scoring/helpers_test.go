package scoring_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/gates"
	"ukyc/services/api-gateway/internal/domain/scoring"
	"ukyc/services/api-gateway/internal/domain/verification"
)

var (
	fixedSession     = uuid.MustParse("01920000-0000-7000-8000-000000000001")
	fixedInstitution = uuid.MustParse("01920000-0000-7000-8000-000000000002")
	decisionTime     = time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)
)

// evidenceID derives a stable id, so golden inputs do not change run to run.
func evidenceID(n int) uuid.UUID {
	return uuid.MustParse("01920000-0000-7000-8000-" + padded(n))
}

func padded(n int) string {
	const digits = "000000000000"
	s := []byte(digits)
	for i := len(s) - 1; n > 0 && i >= 0; i-- {
		s[i] = byte('0' + n%10)
		n /= 10
	}
	return string(s)
}

// passingGates is a complete, all-passing FULL onboarding.
func passingGates() gates.Input {
	ev := func(n int, typ verification.EvidenceType, subject string) gates.Evidence {
		return gates.Evidence{
			ID: evidenceID(100 + n), Type: typ, Context: "INITIAL_KYC", Result: verification.ResultPass,
			ProviderClass: verification.ClassStandIn, ValidUntil: decisionTime.Add(time.Hour), SubjectRef: subject,
		}
	}
	return gates.Input{
		SessionType: gates.SessionFull, Env: "dev", At: decisionTime,
		IdentityDocuments: []string{"ovd-1"},
		Evidence: []gates.Evidence{
			ev(1, verification.EvidenceDocumentSourceSignature, "ovd-1"),
			ev(2, verification.EvidenceDocumentIntegrity, "ovd-1"),
			ev(3, verification.EvidenceDocumentExpiry, "ovd-1"),
			ev(4, verification.EvidenceLiveness, "capture-1"),
			ev(5, verification.EvidenceIdentityMatch, "capture-1"),
		},
	}
}

func evaluate(t testing.TB, in gates.Input) gates.Results {
	t.Helper()
	r, err := gates.Evaluate(in)
	if err != nil {
		t.Fatalf("gates.Evaluate: %v", err)
	}
	return r
}

// validInput is a scoring input the stub accepts.
func validInput(t testing.TB) scoring.Input {
	t.Helper()
	g := passingGates()
	return scoring.BuildInput(g, evaluate(t, g), fixedInstitution, fixedSession, scoring.StubModelVersion)
}

func canonical(t testing.TB, v any) []byte {
	t.Helper()
	b, err := canonjson.Marshal(v)
	if err != nil {
		t.Fatalf("canonjson.Marshal: %v", err)
	}
	return b
}

func testKeyring(t testing.TB, label string) *digest.Keyring {
	t.Helper()
	pad := func(p string) []byte { return []byte(label + "-" + p + "-key-0123456789abcdefghijklmnop") }
	k, err := digest.NewKeyring(1, map[string][]byte{
		digest.PurposeEvent: pad("event"), digest.PurposeAudit: pad("audit"),
		digest.PurposeIndex: pad("index"), digest.PurposeScoring: pad("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return k
}

func registry(t testing.TB, engines ...scoring.Engine) *scoring.Registry {
	t.Helper()
	r, err := scoring.NewRegistry(engines...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return r
}

// spy wraps an engine and counts calls.
type spy struct {
	scoring.Engine
	calls atomic.Int64
}

func (s *spy) Score(ctx context.Context, in scoring.Input) (scoring.Result, error) {
	s.calls.Add(1)
	return s.Engine.Score(ctx, in)
}

// fakeEngine lets a test decide what an engine does.
type fakeEngine struct {
	version string
	schema  string
	score   func(ctx context.Context, in scoring.Input) (scoring.Result, error)
}

func (f fakeEngine) ModelVersion() string         { return f.version }
func (f fakeEngine) FeatureSchemaVersion() string { return f.schema }
func (f fakeEngine) Score(ctx context.Context, in scoring.Input) (scoring.Result, error) {
	return f.score(ctx, in)
}
