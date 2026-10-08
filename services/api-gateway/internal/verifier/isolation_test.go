package verifier_test

import (
	"bytes"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const verifierPkg = "ukyc/services/api-gateway/internal/verifier"

// anchors are packages the verifier certainly depends on. They are how the test
// knows the listing it got is about the verifier at all.
var anchors = []string{
	"ukyc/services/api-gateway/internal/portable",
	"ukyc/services/api-gateway/internal/snapshot",
	"ukyc/services/api-gateway/internal/crypto/signing",
}

var forbidden = []string{
	"ukyc/services/api-gateway/internal/domain", "ukyc/services/api-gateway/internal/db",
	"ukyc/services/api-gateway/internal/kernel", "ukyc/services/api-gateway/internal/httpapi",
	"github.com/jackc/pgx", "github.com/redis/go-redis",
}

// T-SIG-16: the verifier runs on credential bytes, a snapshot and status-list
// bytes alone. depguard refuses a direct import of the domain or the database;
// this refuses one reached through any dependency.
//
// # Why this test checks its own answer
//
// It shells out to `go list`, and a subprocess can fail in ways that are not a
// failure of the thing under test. This test has twice reported the verifier
// depending on pgx, redis and the domain — a set belonging to some much larger
// package — while `go list` run by hand on the same tree reported the
// verifier's five dependencies and nothing else. Both times it happened inside
// a full `go test ./...`, never alone, and it has never reproduced on demand.
//
// An unexplained red test teaches people to re-run until it is green, and the
// day it is right nobody believes it. So the listing is now validated before it
// is trusted: it must name the verifier and the packages the verifier certainly
// uses. A listing that does not is not evidence about the verifier, and the
// test says so with everything it saw, rather than reporting a dependency that
// is not there.
func TestTheVerifierReachesNoDomainOrDatabase(t *testing.T) {
	deps, err := listDeps(t)
	if err != nil {
		t.Fatalf("%v", err)
	}
	for _, d := range deps {
		for _, bad := range forbidden {
			if strings.HasPrefix(d, bad) {
				t.Errorf("the verifier depends on %s", d)
			}
		}
	}
}

// listDeps returns the verifier's dependencies, or an error describing why the
// listing cannot be believed.
func listDeps(t *testing.T) ([]string, error) {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", verifierPkg)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, &listError{why: "go list failed: " + err.Error(), stdout: stdout.String(), stderr: stderr.String()}
	}
	deps, err := believable(stdout.String())
	if err != nil {
		return nil, &listError{why: err.Error(), stdout: stdout.String(), stderr: stderr.String()}
	}
	return deps, nil
}

// believable turns go list's output into a dependency list, or says why the
// output is not one. Separated from the subprocess so it can be tested against
// the listings that have actually gone wrong.
func believable(out string) ([]string, error) {
	var deps []string
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// A package path has no spaces. Anything else is a message that landed
		// on stdout, and parsing it as a dependency is how "go: downloading
		// github.com/jackc/pgx/v5" becomes a dependency on pgx.
		if strings.ContainsAny(line, " \t") {
			// "go: downloading github.com/jackc/pgx/v5 v5.7.6" parsed as
			// dependencies is how a download message becomes a dependency.
			return nil, errors.New("a line of the listing is not a package path: " + line)
		}
		deps = append(deps, line)
	}
	switch {
	case len(deps) < 10:
		return nil, errors.New("only a handful of dependencies listed; the check is not reading them")
	case !slices.Contains(deps, verifierPkg):
		return nil, errors.New("the listing does not include the verifier, so it is not about the verifier")
	}
	for _, a := range anchors {
		if !slices.Contains(deps, a) {
			return nil, errors.New("the listing is missing " + a + ", which the verifier certainly uses, " +
				"so it is not a listing of the verifier's dependencies")
		}
	}
	return deps, nil
}

// listError carries everything the subprocess said, so a failure can be told
// apart from a dependency that is really there.
type listError struct{ why, stdout, stderr string }

func (e *listError) Error() string {
	return "the dependency listing cannot be believed: " + e.why +
		"\n--- go list stdout ---\n" + e.stdout +
		"\n--- go list stderr ---\n" + e.stderr
}

// The guard is only worth having if it fires. These are the two shapes that
// have actually gone wrong: a listing belonging to some other, much larger
// package, and a toolchain message parsed as a package path.
func TestAnUnbelievableListingIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"another package's dependencies", strings.Join([]string{
			"errors", "fmt", "strings", "sync", "time", "context", "net/http", "database/sql",
			"github.com/jackc/pgx/v5", "github.com/redis/go-redis/v9",
			"ukyc/services/api-gateway/internal/db",
			"ukyc/services/api-gateway/internal/kernel/fsm",
			"ukyc/services/api-gateway/internal/domain/institution",
		}, "\n")},
		{"a download message on stdout", strings.Join([]string{
			"errors", "fmt", "strings", "sync", "time", "context", "net/http", "crypto/sha256",
			"go: downloading github.com/jackc/pgx/v5 v5.7.6",
			"ukyc/services/api-gateway/internal/portable",
		}, "\n")},
		{"nothing at all", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := believable(tc.out); err == nil {
				t.Fatal("an unbelievable listing was accepted as the verifier's dependencies")
			}
		})
	}
}

// And a real listing is believed.
func TestARealListingIsBelieved(t *testing.T) {
	out := append([]string{"errors", "fmt", "strings", "sync", "time", "context", "crypto/ed25519",
		"encoding/json", "bytes", "slices"}, append(anchors, verifierPkg,
		"ukyc/services/api-gateway/internal/crypto/canonjson")...)
	deps, err := believable(strings.Join(out, "\n"))
	if err != nil {
		t.Fatalf("a real listing was refused: %v", err)
	}
	if !slices.Contains(deps, verifierPkg) {
		t.Fatal("the verifier is missing from the parsed listing")
	}
}
