//go:build dev

package e2e_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/providers/standin"
)

// Logs are a PII-free surface (docs/phase-1/11-events-audit-data-model-cache.md
// §31.2). The PII lint polices the log calls in source; this polices what a
// running service actually wrote, which is where a wrapped error or a value
// passed through by accident shows up.

// Values shaped like personal data. The fixtures never produce these — their
// identifiers are fx-* tokens — so a match is something that should not be
// there, whether or not it came from a fixture.
var piiShapes = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Aadhaar-shaped number", regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`)},
	{"PAN-shaped identifier", regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`)},
	{"mobile number", regexp.MustCompile(`(?:\+91[ -]?)?\b[6-9]\d{9}\b`)},
	{"email address", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)},
	{"passport-shaped number", regexp.MustCompile(`\b[A-Z][0-9]{7}\b`)},
	// A bare calendar date is how a date of birth or a document's validity
	// appears. Timestamps carry a time and are removed before this runs.
	{"bare date", regexp.MustCompile(`\b(?:19|20)\d{2}-\d{2}-\d{2}\b`)},
}

// Identifiers and timestamps are structural and removed before the shapes are
// matched: a UUID's last group can be twelve digits, and a timestamp holds a date.
var (
	uuidShape      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	timestampShape = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:\d{2})`)
)

// Log attribute keys that name personal data, as in scripts/lint-pii.py.
var deniedKeyFragments = []string{
	"name", "dob", "birth", "phone", "mobile", "email", "address", "pan", "aadhaar", "passport",
	"document_number", "template", "embedding", "image", "frame", "similarity", "distance", "subject",
}

// Keys that contain a denied fragment and are not personal data.
var allowedKeys = map[string]bool{}

// scanLogs returns every problem in a JSON log capture.
func scanLogs(logs string) []string {
	var problems []string
	tokens := fixtureIdentifiers()
	for n, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			// Free text is what a structured-logging rule exists to prevent: it
			// is where a formatted value slips through.
			problems = append(problems, fmt.Sprintf("line %d is not structured JSON: %.80s", n+1, line))
			continue
		}
		for _, key := range keysOf(entry, "") {
			if allowedKeys[key] {
				continue
			}
			for _, frag := range deniedKeyFragments {
				if strings.Contains(strings.ToLower(key), frag) {
					problems = append(problems, fmt.Sprintf("line %d has the key %q (matched %q)", n+1, key, frag))
				}
			}
		}
		delete(entry, "time")
		values := strings.Join(valuesOf(entry), "\n")
		for _, token := range tokens {
			if strings.Contains(values, token) {
				problems = append(problems, fmt.Sprintf("line %d names the fixture identifier %q", n+1, token))
			}
		}
		values = timestampShape.ReplaceAllString(uuidShape.ReplaceAllString(values, "<id>"), "<time>")
		for _, shape := range piiShapes {
			if m := shape.re.FindString(values); m != "" {
				problems = append(problems, fmt.Sprintf("line %d holds a %s", n+1, shape.name))
			}
		}
	}
	return problems
}

// requireCleanLogs fails the test on any problem, and on a capture too small to
// have proved anything.
func requireCleanLogs(t *testing.T, logs string, minLines int) {
	t.Helper()
	if n := strings.Count(strings.TrimSpace(logs), "\n") + 1; logs == "" || n < minLines {
		t.Fatalf("the capture has %d log lines, want at least %d: a scan of nothing proves nothing", n, minLines)
	}
	if problems := scanLogs(logs); len(problems) > 0 {
		t.Fatalf("the service logs are not PII-free:\n  %s", strings.Join(problems, "\n  "))
	}
}

// fixtureIdentifiers is everything the stand-ins know a subject by.
func fixtureIdentifiers() []string {
	var out []string
	for _, f := range standin.Catalogue {
		out = append(out, f.Token, "DOC-"+f.Token)
	}
	return out
}

func keysOf(v map[string]any, prefix string) []string {
	var out []string
	for k, inner := range v {
		out = append(out, prefix+k)
		if m, ok := inner.(map[string]any); ok {
			out = append(out, keysOf(m, prefix+k+".")...)
		}
	}
	sort.Strings(out)
	return out
}

func valuesOf(v any) []string {
	switch x := v.(type) {
	case map[string]any:
		var out []string
		for _, inner := range x {
			out = append(out, valuesOf(inner)...)
		}
		return out
	case []any:
		var out []string
		for _, inner := range x {
			out = append(out, valuesOf(inner)...)
		}
		return out
	case string:
		return []string{x}
	default:
		return []string{fmt.Sprint(x)}
	}
}

// The scan is only worth something if it would catch what it looks for.
func TestTheLogScanCatchesWhatItLooksFor(t *testing.T) {
	clean := `{"time":"2026-09-18T11:35:24.16432+05:30","level":"INFO","msg":"job moved items","job":"session-driver","moved":2}
{"time":"2026-09-18T06:00:08.958729Z","level":"WARN","msg":"check failed","check_id":"01a0b319-d1fe-7a87-a77f-123456789012","error_code":"PROVIDER_UNAVAILABLE"}`
	if problems := scanLogs(clean); len(problems) > 0 {
		t.Fatalf("clean lines were flagged: %v", problems)
	}
	for _, planted := range []string{
		`{"level":"INFO","msg":"fetched","ref":"fx-pass-001"}`,
		`{"level":"INFO","msg":"fetched","doc":"DOC-fx-sanctions-010-PAN"}`,
		`{"level":"INFO","msg":"x","id":"2345 6789 0123"}`,
		`{"level":"INFO","msg":"x","ref":"ABCDE1234F"}`,
		`{"level":"INFO","msg":"x","contact":"+91 9876543210"}`,
		`{"level":"INFO","msg":"x","contact":"someone@example.org"}`,
		`{"level":"INFO","msg":"x","doc":"K1234567"}`,
		`{"level":"INFO","msg":"x","born":"1990-01-31"}`,
		`{"level":"INFO","msg":"x","legal_name":"<redacted>"}`,
		`{"level":"INFO","msg":"x","err":{"subject_ref":"<redacted>"}}`,
		`provider said: bad document for subject`,
	} {
		if problems := scanLogs(planted); len(problems) == 0 {
			t.Errorf("the scan missed: %s", planted)
		}
	}
}
