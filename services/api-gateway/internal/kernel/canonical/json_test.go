package canonical

import (
	"math"
	"testing"
)

func TestKeyOrderDoesNotAffectTheEncoding(t *testing.T) {
	// The same payload built by two code paths must digest identically, which
	// is the whole reason this function exists.
	a, err := JSON(map[string]any{"b": 2, "a": 1, "c": 3})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	b, err := JSON(map[string]any{"c": 3, "a": 1, "b": 2})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if string(a) != string(b) {
		t.Fatalf("key order changed the encoding: %s vs %s", a, b)
	}
	if want := `{"a":1,"b":2,"c":3}`; string(a) != want {
		t.Fatalf("got %s, want %s", a, want)
	}
}

func TestNoTrailingNewlineAndNoHTMLEscaping(t *testing.T) {
	// encoding/json escapes <, > and & by default. A digest that depends on
	// that choice would break the moment anything else canonicalises the value.
	got, err := JSON(map[string]any{"purpose": "a<b&c>d"})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if want := `{"purpose":"a<b&c>d"}`; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestNestedValuesAreDeterministic(t *testing.T) {
	v := map[string]any{
		"outer": map[string]any{"z": 1, "a": []any{map[string]any{"y": 1, "x": 2}}},
	}
	a, err := JSON(v)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	want := `{"outer":{"a":[{"x":2,"y":1}],"z":1}}`
	if string(a) != want {
		t.Fatalf("got %s, want %s", a, want)
	}
}

func TestNonFiniteNumbersAreRejected(t *testing.T) {
	// Encoding these as null would make two different payloads digest the same.
	for name, v := range map[string]any{
		"NaN":        map[string]any{"x": math.NaN()},
		"+Inf":       map[string]any{"x": math.Inf(1)},
		"-Inf":       map[string]any{"x": math.Inf(-1)},
		"in array":   map[string]any{"x": []any{math.NaN()}},
		"float32":    map[string]any{"x": float32(math.Inf(1))},
		"bare value": math.NaN(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := JSON(v); err == nil {
				t.Fatal("JSON accepted a value that cannot be represented")
			}
		})
	}
}
