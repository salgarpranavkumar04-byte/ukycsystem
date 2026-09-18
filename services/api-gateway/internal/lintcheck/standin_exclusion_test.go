package lintcheck_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// moduleRoot is where go list resolves ./... paths from. Test binaries run in
// their own package directory.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	return root
}

// The first of the four controls that keep stand-in providers out of a real
// deployment: without the dev build tag, these packages compile to nothing —
// the stand-ins, the wiring that installs them, and the entry point that runs
// that wiring.
func TestAStandardBuildContainsNoStandInCode(t *testing.T) {
	for _, pkg := range []string{"./internal/providers/standin/", "./internal/devwiring/", "./cmd/api-gateway-dev/"} {
		cmd := exec.Command("go", "list", "-f", "{{len .GoFiles}}", pkg)
		cmd.Dir = moduleRoot(t)
		out, err := cmd.CombinedOutput()
		// go list reports an error when build constraints exclude every file,
		// which is exactly the outcome wanted.
		if err == nil && strings.TrimSpace(string(out)) != "0" {
			t.Fatalf("a build without the dev tag includes %s files from %s", strings.TrimSpace(string(out)), pkg)
		}
		if err != nil && !strings.Contains(string(out), "build constraints exclude all Go files") {
			t.Fatalf("unexpected go list failure for %s: %v\n%s", pkg, err, out)
		}
	}
}

func TestTheServiceBinaryDoesNotImportStandIns(t *testing.T) {
	// Even with the dev tag set, the gateway binary must not link stand-ins
	// in by import. A development wiring that needs them does so explicitly,
	// in a dev-only entry point, not through the service's own dependency graph.
	for _, tags := range []string{"", "dev"} {
		args := []string{"list", "-deps"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		args = append(args, "./cmd/api-gateway")

		cmd := exec.Command("go", args...)
		cmd.Dir = moduleRoot(t)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps (tags=%q): %v\n%s", tags, err, out)
		}
		if strings.Contains(string(out), "internal/providers/standin") {
			t.Fatalf("cmd/api-gateway depends on the stand-in package with tags=%q", tags)
		}
		// The development wiring is how a stand-in reaches a running service.
		if strings.Contains(string(out), "internal/devwiring") {
			t.Fatalf("cmd/api-gateway depends on the development wiring with tags=%q", tags)
		}
		// The test stack wires scripted providers and a fake document source;
		// it is support for tests, never part of the service.
		if strings.Contains(string(out), "internal/testenv") {
			t.Fatalf("cmd/api-gateway depends on internal/testenv with tags=%q", tags)
		}
	}
}
