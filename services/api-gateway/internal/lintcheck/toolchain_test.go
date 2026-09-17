package lintcheck_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The Docker build image must run the Go version go.mod requires. CI's test
// jobs read the version from go.mod, but the Dockerfile names its own; when
// they drifted, every test passed and the image build failed, because the
// official image refuses to fetch a newer toolchain. There is no Docker on the
// development machine, so this is the only local signal.
func TestTheDockerBuildImageMatchesGoMod(t *testing.T) {
	root := moduleRoot(t)
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(b)
	}

	goMod := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(read(filepath.Join(root, "go.mod")))
	if goMod == nil {
		t.Fatal("go.mod has no go directive")
	}
	image := regexp.MustCompile(`(?m)^FROM golang:(\d+\.\d+)`).FindStringSubmatch(read(filepath.Join(root, "Dockerfile")))
	if image == nil {
		t.Fatal("the Dockerfile has no golang build image")
	}
	if image[1] != goMod[1] {
		t.Fatalf("Dockerfile builds with golang:%s but go.mod requires go %s", image[1], goMod[1])
	}

	work := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(read(filepath.Join(root, "..", "..", "go.work")))
	if work == nil || work[1] != goMod[1] {
		t.Fatalf("go.work declares go %v but go.mod requires go %s", work, goMod[1])
	}
}
