package ids

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestPrefixesAreUniqueAcrossKinds(t *testing.T) {
	// A duplicate prefix would let one aggregate's id parse as another's,
	// defeating the point of the type parameter.
	seen := make(map[string]string, len(allKinds))
	for _, k := range allKinds {
		if prev, dup := seen[k.Prefix()]; dup {
			t.Errorf("prefix %q used by both %q and %q", k.Prefix(), prev, k.Name())
			continue
		}
		seen[k.Prefix()] = k.Name()
	}
	if len(seen) != len(allKinds) {
		t.Errorf("got %d unique prefixes, want %d", len(seen), len(allKinds))
	}
}

func TestRoundTrip(t *testing.T) {
	id := MustNew[sessionKind]()

	s := id.String()
	if !strings.HasPrefix(s, "vs_") {
		t.Fatalf("String() = %q, want a vs_ prefix", s)
	}
	if got, want := len(s), len("vs_")+encodedLen; got != want {
		t.Fatalf("len(String()) = %d, want %d", got, want)
	}

	back, err := Parse[sessionKind](s)
	if err != nil {
		t.Fatalf("Parse(%q) returned %v", s, err)
	}
	if back != id {
		t.Fatalf("round trip changed the id: got %v, want %v", back, id)
	}
	if back.UUID() != id.UUID() {
		t.Fatalf("round trip changed the underlying UUID")
	}
}

func TestParseRejectsAnotherAggregatesID(t *testing.T) {
	check := MustNew[checkKind]()

	_, err := Parse[sessionKind](check.String())
	if !errors.Is(err, ErrWrongKind) {
		t.Fatalf("parsing a check id as a session id returned %v, want ErrWrongKind", err)
	}
}

func TestParseRejectsMalformedInput(t *testing.T) {
	valid := MustNew[sessionKind]().String()

	cases := map[string]string{
		"empty":           "",
		"no prefix":       strings.TrimPrefix(valid, "vs_"),
		"empty body":      "vs_",
		"body too short":  "vs_01J9F8M2K3P4Q5R6S7T8V9W0X",
		"body too long":   "vs_01J9F8M2K3P4Q5R6S7T8V9W0XYZ",
		"invalid char":    "vs_01J9F8M2K3P4Q5R6S7T8V9W0X!",
		"underscore only": "_",
		"prefix only sep": "vs__",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse[sessionKind](in); err == nil {
				t.Fatalf("Parse(%q) succeeded, want an error", in)
			}
		})
	}
}

func TestParseAcceptsCrockfordAmbiguousCharacters(t *testing.T) {
	// Crockford folds I and L to 1 and O to 0 so a human transcribing an id
	// off a screen does not produce a spurious "not found".
	id := MustNew[sessionKind]()
	body := strings.TrimPrefix(id.String(), "vs_")

	swapped := strings.NewReplacer("1", "I", "0", "O").Replace(body)
	if swapped == body {
		t.Skip("generated id contains no 0 or 1 to fold")
	}
	back, err := Parse[sessionKind]("vs_" + swapped)
	if err != nil {
		t.Fatalf("Parse with folded characters returned %v", err)
	}
	if back != id {
		t.Fatalf("folded parse produced a different id")
	}
}

func TestTextFormSortsInGenerationOrder(t *testing.T) {
	// UUIDv7 is time-ordered and base32 preserves that order, which is what
	// makes these usable as primary keys without a separate sort column.
	const n = 50
	made := make([]string, 0, n)
	for i := 0; i < n; i++ {
		made = append(made, MustNew[sessionKind]().String())
	}

	sorted := append([]string(nil), made...)
	sort.Strings(sorted)

	for i := range made {
		if made[i] != sorted[i] {
			t.Fatalf("ids are not lexicographically time-ordered at position %d", i)
		}
	}
}

func TestZeroValue(t *testing.T) {
	var id SessionID
	if !id.IsZero() {
		t.Fatal("zero value should report IsZero")
	}
	if _, err := id.MarshalText(); err == nil {
		t.Fatal("marshalling a zero id should fail rather than emit a placeholder")
	}
	v, err := id.Value()
	if err != nil {
		t.Fatalf("Value() on zero id returned %v", err)
	}
	if v != nil {
		t.Fatalf("Value() on zero id = %v, want nil so the column stays NULL", v)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	type payload struct {
		Session SessionID `json:"session_id"`
		Check   CheckID   `json:"check_id"`
	}
	in := payload{Session: MustNew[sessionKind](), Check: MustNew[checkKind]()}

	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal returned %v", err)
	}
	if !strings.Contains(string(b), `"vs_`) || !strings.Contains(string(b), `"chk_`) {
		t.Fatalf("JSON does not carry the prefixed text form: %s", b)
	}

	var out payload
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("Unmarshal returned %v", err)
	}
	if out != in {
		t.Fatalf("JSON round trip changed the payload")
	}
}

func TestJSONRejectsCrossAggregateValue(t *testing.T) {
	// A caller sending a check id where a session id belongs is a bug we want
	// surfaced at the boundary, not silently accepted.
	body := []byte(`{"session_id":"` + MustNew[checkKind]().String() + `"}`)

	var out struct {
		Session SessionID `json:"session_id"`
	}
	if err := json.Unmarshal(body, &out); !errors.Is(err, ErrWrongKind) {
		t.Fatalf("Unmarshal returned %v, want ErrWrongKind", err)
	}
}

func TestSQLValueAndScan(t *testing.T) {
	id := MustNew[blockKind]()

	v, err := id.Value()
	if err != nil {
		t.Fatalf("Value() returned %v", err)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("Value() = %T, want string", v)
	}
	if _, err := uuid.Parse(s); err != nil {
		t.Fatalf("Value() is not a UUID the database will accept: %v", err)
	}

	for name, src := range map[string]any{
		"string": s,
		"bytes":  []byte(s),
		"array":  [16]byte(id.UUID()),
	} {
		t.Run(name, func(t *testing.T) {
			var back BlockID
			if err := back.Scan(src); err != nil {
				t.Fatalf("Scan(%s) returned %v", name, err)
			}
			if back != id {
				t.Fatalf("Scan(%s) produced a different id", name)
			}
		})
	}

	var nullID BlockID
	if err := nullID.Scan(nil); err != nil {
		t.Fatalf("Scan(nil) returned %v", err)
	}
	if !nullID.IsZero() {
		t.Fatal("Scan(nil) should leave the id zero")
	}
	if err := nullID.Scan(42); err == nil {
		t.Fatal("Scan of an unsupported type should fail")
	}
}

func TestFromUUIDPreservesValue(t *testing.T) {
	u := uuid.New()
	id := FromUUID[blockKind](u)
	if id.UUID() != u {
		t.Fatal("FromUUID changed the value")
	}
}

func TestEncodeDecodeIsExhaustiveOverByteValues(t *testing.T) {
	// Byte-level coverage catches shift and padding errors that random UUIDs
	// would only find intermittently.
	for _, b := range [][16]byte{
		{},
		{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		{0x01},
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01},
		{0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		s := encode(b)
		if len(s) != encodedLen {
			t.Fatalf("encode(%x) produced %d characters, want %d", b, len(s), encodedLen)
		}
		back, err := decode(s)
		if err != nil {
			t.Fatalf("decode(%q) returned %v", s, err)
		}
		if back != b {
			t.Fatalf("round trip of %x produced %x", b, back)
		}
	}
}

func TestDecodeRejectsOutOfRangeText(t *testing.T) {
	// 26 base32 characters can express 130 bits; anything above 128 must not
	// silently truncate into a valid-looking id.
	if _, err := decode("ZZZZZZZZZZZZZZZZZZZZZZZZZZ"); err == nil {
		t.Fatal("decode accepted a value larger than 128 bits")
	}
}
