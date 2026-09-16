package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func sampleRecord(auditType string) Record {
	return Record{
		TenantID:        "tnt-1",
		AuditID:         "aud-1",
		EventID:         "evt-1",
		AuditType:       auditType,
		ActorType:       "GOVERNANCE",
		ActorID:         "prin-1",
		TargetType:      "institution",
		TargetID:        "inst-1",
		Outcome:         OutcomeSuccess,
		ReasonCodes:     []string{"OK"},
		PayloadHMAC:     []byte("0123456789abcdef0123456789abcdef"),
		AuditKeyVersion: 1,
		OccurredAt:      time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC),
	}
}

// buildChain produces a valid chain of n links.
func buildChain(t *testing.T, n int) []Link {
	t.Helper()

	links := make([]Link, 0, n)
	prev := Genesis()

	for i := 1; i <= n; i++ {
		r := sampleRecord("EVENT_" + string(rune('A'+i-1)))
		h, err := ComputeHash(prev, int64(i), r)
		if err != nil {
			t.Fatalf("ComputeHash: %v", err)
		}
		links = append(links, Link{Seq: int64(i), Record: r, PrevHash: prev, RecordHash: h})
		prev = h
	}
	return links
}

func TestValidChainVerifies(t *testing.T) {
	if err := VerifyChain(Genesis(), buildChain(t, 5)); err != nil {
		t.Fatalf("VerifyChain rejected a valid chain: %v", err)
	}
}

func TestHashIsDeterministic(t *testing.T) {
	r := sampleRecord("X")
	a, err := ComputeHash(Genesis(), 1, r)
	if err != nil {
		t.Fatalf("ComputeHash: %v", err)
	}
	b, err := ComputeHash(Genesis(), 1, r)
	if err != nil {
		t.Fatalf("ComputeHash: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("the same record hashed to two different values")
	}
}

func TestReasonCodeOrderDoesNotAffectTheHash(t *testing.T) {
	// Reason codes are a set. If order mattered, an identical record built by a
	// different code path would appear to be a different record.
	r1 := sampleRecord("X")
	r1.ReasonCodes = []string{"A", "B", "C"}
	r2 := sampleRecord("X")
	r2.ReasonCodes = []string{"C", "A", "B"}

	h1, _ := ComputeHash(Genesis(), 1, r1)
	h2, _ := ComputeHash(Genesis(), 1, r2)
	if !bytes.Equal(h1, h2) {
		t.Fatal("reason code order changed the hash")
	}
}

func TestFieldBoundariesAreUnambiguous(t *testing.T) {
	// Length prefixing exists so text cannot be moved across a field boundary
	// to produce the same encoding. With naive concatenation these two records
	// would hash identically.
	r1 := sampleRecord("X")
	r1.ActorType = "AB"
	r1.ActorID = "C"

	r2 := sampleRecord("X")
	r2.ActorType = "A"
	r2.ActorID = "BC"

	h1, _ := ComputeHash(Genesis(), 1, r1)
	h2, _ := ComputeHash(Genesis(), 1, r2)
	if bytes.Equal(h1, h2) {
		t.Fatal("two different records hashed identically; field boundaries are ambiguous")
	}
}

func TestTimeZoneDoesNotAffectTheHash(t *testing.T) {
	// The same instant must hash the same however it was constructed.
	loc := time.FixedZone("IST", 5*3600+1800)
	r1 := sampleRecord("X")
	r2 := sampleRecord("X")
	r2.OccurredAt = r1.OccurredAt.In(loc)

	h1, _ := ComputeHash(Genesis(), 1, r1)
	h2, _ := ComputeHash(Genesis(), 1, r2)
	if !bytes.Equal(h1, h2) {
		t.Fatal("the same instant in another location hashed differently")
	}
}

func TestVerifyDetectsAnAlteredRecord(t *testing.T) {
	links := buildChain(t, 5)
	links[2].Record.Outcome = OutcomeDenied // rewrite history

	err := VerifyChain(Genesis(), links)
	if err == nil {
		t.Fatal("VerifyChain accepted an altered record")
	}
	if !strings.Contains(err.Error(), "seq 3") || !strings.Contains(err.Error(), "altered") {
		t.Fatalf("error does not identify the altered record: %v", err)
	}
}

func TestVerifyDetectsARemovedRecord(t *testing.T) {
	links := buildChain(t, 5)
	spliced := append(append([]Link{}, links[:2]...), links[3:]...) // drop seq 3

	if err := VerifyChain(Genesis(), spliced); err == nil {
		t.Fatal("VerifyChain accepted a chain with a record removed")
	}
}

func TestVerifyDetectsAnInsertedRecord(t *testing.T) {
	links := buildChain(t, 3)

	forged := sampleRecord("FORGED")
	h, _ := ComputeHash(links[2].RecordHash, 4, forged)
	// Inserted in the middle, correctly hashed against the wrong predecessor.
	inserted := Link{Seq: 4, Record: forged, PrevHash: links[2].RecordHash, RecordHash: h}
	spliced := append([]Link{links[0], links[1], inserted}, links[2])

	if err := VerifyChain(Genesis(), spliced); err == nil {
		t.Fatal("VerifyChain accepted a chain with a record inserted out of order")
	}
}

func TestVerifyDetectsATruncatedPrefix(t *testing.T) {
	// Starting from genesis, a chain whose first record is not seq 1 means
	// earlier records were dropped.
	links := buildChain(t, 5)

	if err := VerifyChain(Genesis(), links[2:]); err == nil {
		t.Fatal("VerifyChain accepted a chain missing its beginning")
	}
}

func TestVerifyFromATrustedCheckpoint(t *testing.T) {
	// Verifying a later segment against a previously exported record hash is
	// how an institution checks new records without re-reading the whole chain.
	links := buildChain(t, 6)

	if err := VerifyChain(links[2].RecordHash, links[3:]); err != nil {
		t.Fatalf("segment verification from a checkpoint failed: %v", err)
	}
	if err := VerifyChain(links[1].RecordHash, links[3:]); err == nil {
		t.Fatal("segment verified against the wrong checkpoint")
	}
}

func TestComputeHashRejectsInvalidInput(t *testing.T) {
	good := sampleRecord("X")

	cases := map[string]struct {
		prev []byte
		seq  int64
		rec  func(Record) Record
	}{
		"short prev hash": {prev: []byte("too short"), seq: 1, rec: func(r Record) Record { return r }},
		"zero sequence":   {prev: Genesis(), seq: 0, rec: func(r Record) Record { return r }},
		"bad outcome": {prev: Genesis(), seq: 1, rec: func(r Record) Record {
			r.Outcome = "MAYBE"
			return r
		}},
		"missing payload hmac": {prev: Genesis(), seq: 1, rec: func(r Record) Record {
			r.PayloadHMAC = nil
			return r
		}},
		"missing key version": {prev: Genesis(), seq: 1, rec: func(r Record) Record {
			r.AuditKeyVersion = 0
			return r
		}},
		"missing audit type": {prev: Genesis(), seq: 1, rec: func(r Record) Record {
			r.AuditType = ""
			return r
		}},
		"missing actor": {prev: Genesis(), seq: 1, rec: func(r Record) Record {
			r.ActorID = ""
			return r
		}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ComputeHash(tc.prev, tc.seq, tc.rec(good)); err == nil {
				t.Fatalf("ComputeHash accepted input that %s", name)
			}
		})
	}
}

func TestGenesisIsStableAndNotZero(t *testing.T) {
	if bytes.Equal(Genesis(), make([]byte, HashSize)) {
		t.Fatal("genesis is all zeroes; it should be domain-separated")
	}
	if !bytes.Equal(Genesis(), Genesis()) {
		t.Fatal("genesis is not stable")
	}

	// A caller must not be able to change the constant for everyone else.
	g := Genesis()
	g[0] ^= 0xFF
	if bytes.Equal(g, Genesis()) {
		t.Fatal("Genesis returned an aliased slice")
	}
}
