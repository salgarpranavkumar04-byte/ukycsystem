package designcheck_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// matrixFile holds §39, the failure and recovery matrix: one row per failure
// mode, the last column naming the test that covers it.
const matrixFile = "docs/phase-1/13-end-to-end-flows.md"

// strategyFile holds §42, which states what each T-FR row must assert.
const strategyFile = "docs/phase-1/15-testing-strategy.md"

// testID matches the identifiers the design uses for tests: T-FR-01, T-SIG-06,
// T-KC-14 and so on.
var testID = regexp.MustCompile(`\bT-[A-Z]{2,4}-[0-9]{2}\b`)

var matrixRow = regexp.MustCompile(`^\|\s*F([0-9]+)\s*\|`)

// outsideTheSuite names the rows whose coverage is deliberately not a Go test
// in this module, with the reason. A row may only appear here, never be absent:
// the point of the check is that no failure mode is quietly uncovered.
var outsideTheSuite = map[int]string{
	38: "PostgreSQL unavailable: the /healthz 503 integration test from Phase 0, " +
		"which stops the container rather than asserting on a state machine",
}

type row struct {
	n        int
	failure  string
	coverage string
}

func TestEveryFailureModeNamesATestThatExists(t *testing.T) {
	root := repoRoot(t)
	rows := failureMatrix(t, root)
	if len(rows) < 40 {
		t.Fatalf("the failure matrix has %d rows; it had 40 when this check was written — "+
			"rows are not meant to disappear", len(rows))
	}
	ids := testIDsInSource(t, root)

	for _, r := range rows {
		if r.coverage == "" {
			t.Errorf("F%d (%s) names no coverage", r.n, r.failure)
			continue
		}
		named := testID.FindAllString(r.coverage, -1)
		if len(named) == 0 {
			reason, ok := outsideTheSuite[r.n]
			if !ok {
				t.Errorf("F%d (%s) has coverage %q, which names no test identifier. "+
					"Either name one, or record the row in outsideTheSuite with its reason.",
					r.n, r.failure, r.coverage)
				continue
			}
			t.Logf("F%d is covered outside this suite: %s", r.n, reason)
			continue
		}
		for _, id := range named {
			if _, ok := ids[id]; !ok {
				t.Errorf("F%d (%s) is covered by %s, and no test in services/ mentions %s. "+
					"Either the test was renamed or deleted, or the failure mode is untested.",
					r.n, r.failure, id, id)
			}
		}
	}
}

// The matrix is only as trustworthy as its numbering: a row deleted from the
// middle would otherwise leave the count intact and go unnoticed.
func TestTheFailureMatrixIsNumberedWithoutGaps(t *testing.T) {
	rows := failureMatrix(t, repoRoot(t))
	for i, r := range rows {
		if r.n != i+1 {
			t.Fatalf("row %d of the matrix is F%d; the rows must run F1..F%d without a gap",
				i+1, r.n, len(rows))
		}
	}
}

// Every failure row the strategy's own §42 table names must also appear in the
// matrix, so the two documents cannot drift apart.
func TestTheStrategysFailureRowsAreAllInTheMatrix(t *testing.T) {
	root := repoRoot(t)
	matrix := map[string]bool{}
	for _, r := range failureMatrix(t, root) {
		for _, id := range testID.FindAllString(r.coverage, -1) {
			matrix[id] = true
		}
	}

	body := read(t, filepath.Join(root, strategyFile))
	var missing []string
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "| T-FR-") {
			continue
		}
		id := testID.FindString(line)
		if id != "" && !matrix[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("the testing strategy names %v, which no row of the failure matrix claims; "+
			"a failure-path test that belongs to no failure mode is a sign one of the two is stale", missing)
	}
}

// failureMatrix parses the `| F… |` rows of §39.
func failureMatrix(t *testing.T, root string) []row {
	t.Helper()
	var rows []row
	for _, line := range strings.Split(read(t, filepath.Join(root, matrixFile)), "\n") {
		m := matrixRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("row %q: %v", line, err)
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) < 3 {
			t.Fatalf("F%d has %d cells; the matrix needs at least an id, a failure and its coverage", n, len(cells))
		}
		rows = append(rows, row{n: n, failure: cells[1], coverage: cells[len(cells)-1]})
	}
	if len(rows) == 0 {
		t.Fatalf("no `| F… |` rows found in %s — has §39 moved?", matrixFile)
	}
	return rows
}

// testIDsInSource collects every test identifier mentioned anywhere in the Go
// source. A comment is enough: these identifiers live in the design, and a test
// claims one by naming it.
func testIDsInSource(t *testing.T, root string) map[string]struct{} {
	t.Helper()
	ids := map[string]struct{}{}
	services := filepath.Join(root, "services")
	err := filepath.WalkDir(services, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		// The generated contract is not a test, and it carries enough prose to
		// match identifiers it does not cover.
		if strings.Contains(path, string(filepath.Separator)+"generated"+string(filepath.Separator)) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, id := range testID.FindAllString(string(b), -1) {
			ids[id] = struct{}{}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking %s: %v", services, err)
	}
	if len(ids) == 0 {
		t.Fatalf("no test identifiers found under %s at all — the walk is looking in the wrong place", services)
	}
	return ids
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return string(b)
}

// repoRoot walks up from the test's directory to the directory holding the
// design documents, so the test does not care where it is run from.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for range 10 {
		if _, err := os.Stat(filepath.Join(dir, matrixFile)); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not find %s above the working directory", matrixFile)
	return ""
}
