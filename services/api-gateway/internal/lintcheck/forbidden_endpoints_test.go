package lintcheck_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// forbidden is docs/phase-1/12-api-contract.md §34.3: endpoints that must never
// exist, because each one would turn the platform into something the design
// exists not to be. Matched against "METHOD /path" for every operation.
var forbidden = []struct {
	pattern *regexp.Regexp
	why     string
}{
	{regexp.MustCompile(`^GET .*/(relationships|institutions|graph|neighbors)(/|$)`), "graph enumeration (00 C7)"},
	{regexp.MustCompile(`^GET /(api/v1/)?customers/[^/]+/all-institutions`), "cross-institution person lookup"},
	{regexp.MustCompile(`(?i)(search|lookup|find).*(name|dob|birth|document[-_]?number|phone|email|face|image)`), "correlation search"},
	{regexp.MustCompile(`^POST /(api/v1/)?consents$`), "institution-callable consent (00 C5)"},
	{regexp.MustCompile(`^POST /(api/v1/)?credential-transfer-sessions/[^/]+/consent$`), "institution-callable transfer consent (00 C5)"},
	{regexp.MustCompile(`^POST .*/(liveness|holder-match)$`), "split capture (00 C1)"},
	{regexp.MustCompile(`^POST /(api/v1/)?reliance-links$`), "unilateral reliance links"},
	{regexp.MustCompile(`^GET /(api/v1/)?credentials$`), "credential enumeration"},
	{regexp.MustCompile(`^GET /(api/v1/)?trust/status-lists/[^/]+/[^/]+/[^/]+$`), "status-list index oracle"},
	{regexp.MustCompile(`(?i)/(signals|similarity|templates?)(/|$)`), "biometric oracle"},
	{regexp.MustCompile(`^POST /(api/v1/)?verification-sessions/[^/]+/checks$`), "client-chosen check type (gate skipping)"},
}

func operations(t *testing.T, spec string) []string {
	t.Helper()
	raw, err := os.ReadFile(spec)
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	var ops []string
	for path, item := range doc.Paths {
		for method := range item {
			switch method {
			case "get", "put", "post", "delete", "patch", "head", "options", "trace":
				ops = append(ops, strings.ToUpper(method)+" "+path)
			}
		}
	}
	sort.Strings(ops)
	return ops
}

// T-API-02.
func TestTheContractHasNoForbiddenEndpoint(t *testing.T) {
	spec := filepath.Join(moduleRoot(t), "..", "..", "packages", "shared-schemas", "openapi", "ukyc.yaml")
	ops := operations(t, spec)
	if len(ops) == 0 {
		t.Fatal("the spec has no operations; the check is not reading it")
	}
	for _, op := range ops {
		for _, f := range forbidden {
			if f.pattern.MatchString(op) {
				t.Errorf("%s is forbidden: %s (docs/phase-1/12-api-contract.md §34.3)", op, f.why)
			}
		}
	}
}

// The patterns themselves must catch what §34.3 names, or the check above
// passes by matching nothing.
func TestTheForbiddenPatternsCatchTheBaselineEndpoints(t *testing.T) {
	for _, op := range []string{
		"GET /api/v1/identity-blocks/{id}/relationships",
		"GET /api/v1/customers/{id}/all-institutions",
		"GET /api/v1/customers/search-by-name",
		"POST /api/v1/consents",
		"POST /api/v1/credential-transfer-sessions/{id}/consent",
		"POST /api/v1/credential-transfer-sessions/{id}/liveness",
		"POST /api/v1/credential-transfer-sessions/{id}/holder-match",
		"POST /api/v1/reliance-links",
		"GET /api/v1/credentials",
		"GET /api/v1/trust/status-lists/{issuer}/{list}/{index}",
		"GET /api/v1/evidence/{id}/signals",
		"POST /api/v1/verification-sessions/{id}/checks",
	} {
		matched := false
		for _, f := range forbidden {
			matched = matched || f.pattern.MatchString(op)
		}
		if !matched {
			t.Errorf("no forbidden pattern catches %s", op)
		}
	}
	// And the onboarding consent route the contract does allow is not caught.
	for _, op := range []string{"POST /api/v1/verification-sessions/{session_id}/consents", "GET /healthz"} {
		for _, f := range forbidden {
			if f.pattern.MatchString(op) {
				t.Errorf("%s is permitted by §34 but matches %q", op, f.why)
			}
		}
	}
}
