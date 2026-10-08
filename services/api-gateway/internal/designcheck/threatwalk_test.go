package designcheck_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const threatFile = "docs/phase-1/14-threat-and-privacy-model.md"

var (
	threatRow = regexp.MustCompile(`^\|\s*(TH-[0-9]{2})\s*[| ]`)
	// walkRow matches the walk-through's rows, which carry a mark.
	walkRow = regexp.MustCompile(`^\|\s*(TH-[0-9]{2})[^|]*\|\s*(IMPLEMENTED|PARTIAL|DEFERRED)`)
)

// Gate 1B requires every threat to be marked implemented, partial or deferred
// against the code. A threat row with no mark is the failure this catches: it
// reads as covered because it is in the model, while nobody has looked.
func TestEveryThreatIsMarkedAgainstTheCode(t *testing.T) {
	root := repoRoot(t)
	body := read(t, filepath.Join(root, threatFile))

	threats := map[string]bool{}
	marks := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		if m := walkRow.FindStringSubmatch(line); m != nil {
			if existing, seen := marks[m[1]]; seen {
				t.Errorf("%s is marked twice (%s, %s)", m[1], existing, m[2])
			}
			marks[m[1]] = m[2]
			continue
		}
		if m := threatRow.FindStringSubmatch(line); m != nil {
			threats[m[1]] = true
		}
	}
	if len(threats) == 0 {
		t.Fatalf("no threat rows found in %s", threatFile)
	}

	var unmarked []string
	for th := range threats {
		if _, ok := marks[th]; !ok {
			unmarked = append(unmarked, th)
		}
	}
	if len(unmarked) > 0 {
		sort.Strings(unmarked)
		t.Errorf("%v appear in the threat model and in no walk-through row. "+
			"Gate 1B asks for every threat to be marked against the implemented controls; "+
			"a new threat needs a mark, not just a row.", unmarked)
	}
	for th := range marks {
		if !threats[th] {
			t.Errorf("%s is marked but is not a threat in the model", th)
		}
	}
	// A deferred row must name the phase that finishes it, so "deferred" can
	// never mean "dropped".
	for _, line := range strings.Split(body, "\n") {
		m := walkRow.FindStringSubmatch(line)
		if m == nil || m[2] == "IMPLEMENTED" {
			continue
		}
		if !strings.Contains(line, "Phase ") && !strings.Contains(line, "P1.") {
			t.Errorf("%s is %s and names no phase that finishes it", m[1], m[2])
		}
	}
}

// The walk-through cites tests by name. A citation that no longer resolves is
// worse than none: it is a claim of coverage that cannot be checked.
func TestTheThreatWalkThroughCitesTestsThatExist(t *testing.T) {
	root := repoRoot(t)
	body := read(t, filepath.Join(root, threatFile))
	source := goSource(t, root)

	cited := regexp.MustCompile("`(Test[A-Za-z0-9]+|T-[A-Z]{2,4}-[0-9]{2})`")
	seen := map[string]bool{}
	for _, m := range cited.FindAllStringSubmatch(body, -1) {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		if !strings.Contains(source, name) {
			t.Errorf("the threat model cites %s, which no file under services/ mentions", name)
		}
	}
	if len(seen) == 0 {
		t.Fatal("the walk-through cites no tests at all")
	}
}

// goSource is every Go file under services/, concatenated. The walk-through
// cites both test names and identifiers, and either is enough to resolve.
func goSource(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(filepath.Join(root, "services"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b.Write(content)
		return nil
	})
	if err != nil {
		t.Fatalf("walking services/: %v", err)
	}
	return b.String()
}
