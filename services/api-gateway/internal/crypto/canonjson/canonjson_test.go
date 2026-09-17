package canonjson

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The published RFC 8785 conformance vectors, taken verbatim from the reference
// implementation's testdata (github.com/cyberphone/json-canonicalization, the
// repository RFC 8785 cites). Embedded rather than read from disk so this
// package needs no filesystem access — see the depguard rule in .golangci.yml.
//
//go:embed testdata/jcs/*.json
var jcsVectors embed.FS

func TestPublishedJCSVectors(t *testing.T) {
	names := []string{"arrays", "french", "structures", "unicode", "values", "weird"}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			input, err := jcsVectors.ReadFile("testdata/jcs/input-" + name + ".json")
			if err != nil {
				t.Fatalf("read input: %v", err)
			}
			want, err := jcsVectors.ReadFile("testdata/jcs/output-" + name + ".json")
			if err != nil {
				t.Fatalf("read expected output: %v", err)
			}
			// The published outputs have no trailing newline, but a checkout can
			// acquire one.
			want = bytes.TrimRight(want, "\n")

			got, err := CanonicalizeWith(input, RFC8785)
			if err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("canonical form does not match the published vector\n got: %s\nwant: %s", got, want)
			}

			// Canonicalising the canonical form must be a no-op, or the function
			// is not idempotent and a verifier could disagree with a signer.
			again, err := CanonicalizeWith(got, RFC8785)
			if err != nil {
				t.Fatalf("re-canonicalise: %v", err)
			}
			if !bytes.Equal(again, got) {
				t.Fatalf("canonicalisation is not idempotent\nonce: %s\ntwice: %s", got, again)
			}
		})
	}
}

func TestTheNumberVectorIsRejectedByTheStrictProfile(t *testing.T) {
	// values.json is the published float suite. Under the profile this system
	// actually signs with, every one of those numbers is refused before it can
	// reach the serialiser — which is the point of forbidding floats rather than
	// trusting their serialisation.
	input, err := jcsVectors.ReadFile("testdata/jcs/input-values.json")
	if err != nil {
		t.Fatalf("read input: %v", err)
	}
	if _, err := Canonicalize(input); err == nil {
		t.Fatal("the strict profile accepted a document full of floats")
	}
}

func TestKeysSortByUTF16CodeUnitNotByByte(t *testing.T) {
	// U+1F602 encodes in UTF-16 as a surrogate pair starting at 0xD83D, so it
	// sorts below U+FB33; its UTF-8 bytes sort above them. Byte ordering gets
	// this backwards, and the published weird.json vector contains the case.
	doc := []byte(`{"דּ":"dalet","😂":"smiley","€":"euro"}`)

	got, err := CanonicalizeWith(doc, RFC8785)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}

	want := "{\"€\":\"euro\",\"\U0001F602\":\"smiley\",\"דּ\":\"dalet\"}"
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestStringEscaping(t *testing.T) {
	cases := map[string]struct {
		in   string
		want string
	}{
		"quote":                           {`{"k":"a\"b"}`, `{"k":"a\"b"}`},
		"backslash":                       {`{"k":"a\\b"}`, `{"k":"a\\b"}`},
		"short forms":                     {`{"k":"\b\f\n\r\t"}`, `{"k":"\b\f\n\r\t"}`},
		"nul":                             {`{"k":"\u0000"}`, `{"k":"\u0000"}`},
		"unit separator, hex lower-cased": {`{"k":"\u001F"}`, `{"k":"\u001f"}`},
		"control with a short form":       {`{"k":"\u000A"}`, `{"k":"\n"}`},
		"solidus unescaped":               {`{"k":"a\/b"}`, `{"k":"a/b"}`},
		"del is literal":                  {"{\"k\":\"\x7f\"}", "{\"k\":\"\x7f\"}"},
		"c1 is literal":                   {"{\"k\":\"\u0080\"}", "{\"k\":\"\u0080\"}"},
		"astral literal":                  {`{"k":"😂"}`, "{\"k\":\"\U0001F602\"}"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.in))
			if err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestNoNormalisationIsApplied(t *testing.T) {
	// "A" + combining ring and the precomposed "Å" are different documents, and
	// must stay different. Normalising on verify would make several byte
	// sequences verify as one payload.
	decomposed, err := Canonicalize([]byte(`{"k":"Å"}`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	precomposed, err := Canonicalize([]byte(`{"k":"Å"}`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if bytes.Equal(decomposed, precomposed) {
		t.Fatal("canonicalisation normalised Unicode; a verifier must not")
	}
}

// ---------------------------------------------------------------- strict rules

func TestDuplicateKeysAreRejected(t *testing.T) {
	// encoding/json keeps the last silently. A signer and a verifier disagreeing
	// about which one counts is a signature bypass.
	for name, doc := range map[string]string{
		"top level":   `{"a":1,"a":2}`,
		"nested":      `{"outer":{"a":1,"a":2}}`,
		"in array":    `[{"a":1,"a":2}]`,
		"escaped key": `{"a":1,"\u0061":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Canonicalize([]byte(doc)); err == nil {
				t.Fatalf("Canonicalize accepted %s", doc)
			} else if !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("error does not name the duplicate: %v", err)
			}
		})
	}
}

func TestFloatsAreRejectedByTheStrictProfile(t *testing.T) {
	for name, doc := range map[string]string{
		"decimal":           `{"k":1.5}`,
		"integral float":    `{"k":56.0}`,
		"exponent":          `{"k":1e30}`,
		"negative exponent": `{"k":2e-3}`,
		"in array":          `{"k":[1,2.5]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Canonicalize([]byte(doc)); err == nil {
				t.Fatalf("the strict profile accepted %s", doc)
			}
		})
	}
}

func TestIntegersAreBoundedBy2To53(t *testing.T) {
	ok := fmt.Sprintf(`{"k":%d}`, int64(MaxSafeInteger))
	if _, err := Canonicalize([]byte(ok)); err != nil {
		t.Fatalf("2^53-1 was rejected: %v", err)
	}
	if _, err := Canonicalize([]byte(fmt.Sprintf(`{"k":%d}`, -int64(MaxSafeInteger)))); err != nil {
		t.Fatalf("-(2^53-1) was rejected: %v", err)
	}

	for name, doc := range map[string]string{
		"just over":  fmt.Sprintf(`{"k":%d}`, int64(MaxSafeInteger)+1),
		"just under": fmt.Sprintf(`{"k":%d}`, -int64(MaxSafeInteger)-1),
		"huge":       `{"k":99999999999999999999999}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Canonicalize([]byte(doc)); err == nil {
				t.Fatalf("Canonicalize accepted %s", doc)
			}
		})
	}
}

func TestNullIsRejectedByTheStrictProfile(t *testing.T) {
	// One encoding per value: an absent optional field is omitted, not null.
	for _, doc := range []string{`{"k":null}`, `{"k":[null]}`, `null`} {
		if _, err := Canonicalize([]byte(doc)); err == nil {
			t.Errorf("the strict profile accepted %s", doc)
		}
	}
	if _, err := CanonicalizeWith([]byte(`{"k":null}`), RFC8785); err != nil {
		t.Errorf("plain JCS rejected null: %v", err)
	}
}

func TestUnpairedSurrogatesAreRejected(t *testing.T) {
	// Go replaces these with U+FFFD, which would map several distinct documents
	// onto one canonical form.
	for name, doc := range map[string]string{
		"lone high":      `{"k":"\uD83D"}`,
		"lone low":       `{"k":"\uDE02"}`,
		"high then text": `{"k":"\uD83Dabc"}`,
		"high then high": `{"k":"\uD83D\uD83D"}`,
		"reversed pair":  `{"k":"\uDE02\uD83D"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Canonicalize([]byte(doc)); err == nil {
				t.Fatalf("Canonicalize accepted %s", doc)
			}
		})
	}

	// A correctly formed pair must still work, and an escaped backslash before
	// one must not be mistaken for the start of an escape.
	for _, doc := range []string{`{"k":"😂"}`, `{"k":"\\uD83D"}`} {
		if _, err := Canonicalize([]byte(doc)); err != nil {
			t.Errorf("Canonicalize rejected %s: %v", doc, err)
		}
	}
}

func TestInvalidUTF8IsRejected(t *testing.T) {
	doc := []byte(`{"k":"` + "\xff\xfe" + `"}`)
	if _, err := Canonicalize(doc); err == nil {
		t.Fatal("Canonicalize accepted invalid UTF-8")
	}
}

func TestNestingIsBounded(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 40) + `1` + strings.Repeat(`}`, 40)
	if _, err := Canonicalize([]byte(deep)); err == nil {
		t.Fatal("Canonicalize accepted a document nested past the limit")
	}

	// Arrays count too, or the limit is trivially bypassed.
	deepArray := strings.Repeat(`[`, 40) + `1` + strings.Repeat(`]`, 40)
	if _, err := Canonicalize([]byte(deepArray)); err == nil {
		t.Fatal("Canonicalize accepted an array nested past the limit")
	}

	shallow := strings.Repeat(`{"a":`, 10) + `1` + strings.Repeat(`}`, 10)
	if _, err := Canonicalize([]byte(shallow)); err != nil {
		t.Fatalf("Canonicalize rejected a document within the limit: %v", err)
	}
}

func TestDocumentSizeIsBounded(t *testing.T) {
	big := `{"k":"` + strings.Repeat("a", DefaultMaxBytes) + `"}`
	if _, err := Canonicalize([]byte(big)); err == nil {
		t.Fatal("Canonicalize accepted a document over the size limit")
	}
}

func TestTrailingContentIsRejected(t *testing.T) {
	for _, doc := range []string{`{"a":1} {"b":2}`, `{"a":1}garbage`, `{"a":1}{`} {
		if _, err := Canonicalize([]byte(doc)); err == nil {
			t.Errorf("Canonicalize accepted %q", doc)
		}
	}
	// Whitespace after the document is not trailing content.
	if _, err := Canonicalize([]byte("{\"a\":1}\n  ")); err != nil {
		t.Errorf("Canonicalize rejected trailing whitespace: %v", err)
	}
}

func TestMalformedJSONIsRejected(t *testing.T) {
	for _, doc := range []string{``, `{`, `{"a"}`, `{"a":}`, `[1,]`, `{'a':1}`, `{"a":01}`} {
		if _, err := Canonicalize([]byte(doc)); err == nil {
			t.Errorf("Canonicalize accepted %q", doc)
		}
	}
}

// ---------------------------------------------------------------- properties

func TestCanonicalizeIsIdempotentAndOrderIndependent(t *testing.T) {
	a, err := Canonicalize([]byte(`{"b":2,"a":1,"c":{"z":1,"y":2}}`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	b, err := Canonicalize([]byte(`{"c":{"y":2,"z":1},"a":1,"b":2}`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("key order changed the canonical form:\n%s\n%s", a, b)
	}

	again, err := Canonicalize(a)
	if err != nil {
		t.Fatalf("re-canonicalise: %v", err)
	}
	if !bytes.Equal(again, a) {
		t.Fatal("canonicalisation is not idempotent")
	}
}

func TestArrayOrderIsPreserved(t *testing.T) {
	// Arrays are sequences, not sets. Sorting them would change the document.
	got, err := Canonicalize([]byte(`{"k":[3,1,2]}`))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if want := `{"k":[3,1,2]}`; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestIsCanonical(t *testing.T) {
	canonical := []byte(`{"a":1,"b":"x"}`)
	ok, err := IsCanonical(canonical)
	if err != nil {
		t.Fatalf("IsCanonical: %v", err)
	}
	if !ok {
		t.Fatal("a canonical document was not recognised as one")
	}

	for _, doc := range []string{
		`{"b":"x","a":1}`,   // wrong key order
		`{ "a":1,"b":"x" }`, // whitespace
		"{\"a\":1,\n\"b\":\"x\"}",
	} {
		ok, err := IsCanonical([]byte(doc))
		if err != nil {
			t.Fatalf("IsCanonical(%s): %v", doc, err)
		}
		if ok {
			t.Errorf("%s was reported as canonical", doc)
		}
	}
}

func TestMarshalMatchesCanonicalizingTheEncoding(t *testing.T) {
	v := map[string]any{"b": 2, "a": "x", "c": []any{1, 2}}

	viaValue, err := Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	viaBytes, err := Canonicalize(encoded)
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}

	if !bytes.Equal(viaValue, viaBytes) {
		t.Fatalf("Marshal and Canonicalize disagree:\n%s\n%s", viaValue, viaBytes)
	}
}

func TestMarshalRejectsFloatValues(t *testing.T) {
	// A Go float reaching a signed document is a bug worth failing on, not
	// rounding away.
	if _, err := Marshal(map[string]any{"score": 0.87}); err == nil {
		t.Fatal("Marshal accepted a float")
	}
}

func TestECMAScriptNumberFormatting(t *testing.T) {
	// The cases RFC 8785 §3.2.2.3 singles out, via the published values vector.
	cases := map[string]string{
		"333333333.33333329":            "333333333.3333333",
		"1E30":                          "1e+30",
		"4.50":                          "4.5",
		"2e-3":                          "0.002",
		"0.000000000000000000000000001": "1e-27",
		"56.0":                          "56",
		"-0.0":                          "0",
		"1e21":                          "1e+21",
		"1e-7":                          "1e-7",
		"0.000001":                      "0.000001",
		"-1.5":                          "-1.5",
	}

	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			got, err := CanonicalizeWith([]byte(`{"k":`+in+`}`), RFC8785)
			if err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			if expected := `{"k":` + want + `}`; string(got) != expected {
				t.Fatalf("got %s, want %s", got, expected)
			}
		})
	}
}
