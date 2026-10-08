// Package lintcheck proves the architectural boundaries in .golangci.yml are
// enforced rather than merely declared.
//
// A depguard rule that is never violated looks identical to a depguard rule
// with a typo in its path glob. The only way to tell them apart is to violate
// each one deliberately and watch the build fail, which is what this does:
// it writes a file that breaks a rule, runs golangci-lint, checks the rule
// fired by name, and removes the file again.
package lintcheck_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// violation is one deliberate breach of a depguard rule.
type violation struct {
	// rule is the name in .golangci.yml, which must appear in the output.
	rule string
	// dir is the package directory, relative to the module root.
	dir string
	// pkg is the Go package name that directory must declare.
	pkg string
	// body is the file contents, minus the package clause.
	body string
	// why explains what the rule protects, so a failure here reads as a
	// security regression rather than a lint annoyance.
	why string
}

func violations() []violation {
	return []violation{
		{
			rule: "verifier-isolation",
			dir:  "internal/verifier",
			pkg:  "verifier",
			body: `
import (
	_ "github.com/jackc/pgx/v5"

	_ "ukyc/services/api-gateway/internal/db"
	_ "ukyc/services/api-gateway/internal/domain/institution"
)
`,
			why: "the verifier must run on credential bytes and a registry snapshot alone, " +
				"or 'Bank B verifies independently' is not testable (ADR-008)",
		},
		{
			rule: "keyprovider-only-secrets",
			dir:  "internal/crypto/canonjson",
			pkg:  "canonjson",
			body: `
import "os"

var _ = os.Getenv
`,
			why: "only internal/crypto/keyprovider may read key material from disk (ADR-010)",
		},
		{
			rule: "domain-no-concrete-providers",
			dir:  "internal/domain/institution",
			pkg:  "institution",
			body: `
import _ "ukyc/services/api-gateway/internal/providers"
`,
			why: "domain services depend on provider interfaces, never concrete adapters, " +
				"so stand-ins and real providers stay swappable (ADR-013)",
		},
	}
}

// fixture is a package the violations need to import but which does not exist
// yet. internal/providers arrives in Sprint 1.2; the rule guarding it is
// written now, so the test supplies a stub to point at.
var fixtures = map[string]string{
	"internal/providers": "package providers\n",
}

const violationFile = "zz_depguard_violation_test_fixture.go"

// fixtureTag hides the planted violations from every build but the lint run
// below. Without it they sat in the live tree while other packages' tests ran
// in parallel, and the verifier's isolation test — which asks `go list` what
// the verifier depends on — saw a planted import of the domain and reported
// the verifier depending on pgx, redis and internal/db. It failed only inside
// full runs, which is exactly when the two tests overlap.
const fixtureTag = "depguardfixture"

func TestEachDepguardRuleFailsTheBuildWhenViolated(t *testing.T) {
	lint, err := exec.LookPath("golangci-lint")
	if err != nil {
		t.Skip("Skipping depguard negative test: golangci-lint is not on PATH")
	}

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".golangci.yml")); err != nil {
		t.Fatalf("no .golangci.yml at %s: %v", root, err)
	}

	// Everything written here is removed again, including on failure.
	var written []string
	var createdDirs []string
	t.Cleanup(func() {
		for _, path := range written {
			_ = os.Remove(path)
		}
		// Deepest first, and only if empty, so nothing pre-existing is removed.
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = os.Remove(createdDirs[i])
		}
	})

	mkdir := func(rel string) string {
		dir := filepath.Join(root, rel)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("create %s: %v", rel, err)
			}
			createdDirs = append(createdDirs, dir)
		}
		return dir
	}

	for rel, content := range fixtures {
		dir := mkdir(rel)
		path := filepath.Join(dir, "doc.go")
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
			written = append(written, path)
		}
	}

	for _, v := range violations() {
		dir := mkdir(v.dir)
		path := filepath.Join(dir, violationFile)
		content := "//go:build " + fixtureTag + "\n\n" +
			"// Code written by a test to prove a depguard rule fires. Removed automatically.\n" +
			"package " + v.pkg + "\n" + v.body
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		written = append(written, path)
	}

	ctx, cancel := timeout(t, 5*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, lint, "run", "--no-config=false", "--build-tags", fixtureTag, "./...")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()

	if err == nil {
		t.Fatalf("golangci-lint passed with every depguard rule deliberately violated:\n%s", out)
	}

	output := string(out)
	for _, v := range violations() {
		if !strings.Contains(output, v.rule) {
			t.Errorf("rule %q did not fire.\nIt protects: %s.\nA rule that never fires is "+
				"indistinguishable from one whose path glob no longer matches.\nOutput:\n%s",
				v.rule, v.why, output)
		}
	}
}

func TestTheRepositoryIsCleanOfViolationFixtures(t *testing.T) {
	// If the test above is killed part-way, a violating file could survive and
	// break the real build. This catches that on the next run.
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}

	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() && info.Name() == violationFile {
			t.Errorf("a depguard violation fixture was left behind at %s; remove it", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}
