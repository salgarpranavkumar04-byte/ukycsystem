// Package canonjson produces one byte-exact representation per JSON document,
// following RFC 8785 (JSON Canonicalization Scheme).
//
// Everything this system signs is signed over these bytes. A verifier
// re-canonicalises what it received and byte-compares before checking any
// signature, so a document that encodes the same values two ways is rejected
// rather than silently accepted (docs/phase-1/06-signatures-trust-registry-keys.md
// §20.1).
//
// # The strict profile
//
// Plain RFC 8785 is not enough on its own. Strict, the default profile, also:
//
//   - rejects duplicate object keys, which encoding/json silently resolves by
//     keeping the last. Two parsers disagreeing about what a document says is
//     the classic signature-bypass;
//   - rejects floating-point numbers and bounds integers by 2^53, because
//     cross-language agreement on float serialisation is exactly what JCS's
//     number rules are trying to paper over, and a signed artefact cannot
//     afford the residual risk;
//   - rejects null, so an absent optional field has one encoding — omission —
//     rather than two;
//   - rejects invalid UTF-8 and unpaired surrogates, which Go would otherwise
//     replace with U+FFFD, mapping several inputs onto one canonical form;
//   - bounds nesting depth and document size, so canonicalising hostile input
//     cannot exhaust memory.
//
// Normalisation is deliberately absent. Unicode strings are NFC-normalised at
// assembly time by whoever builds the document; a verifier must never normalise,
// because doing so would make several byte sequences verify as "the same"
// payload.
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Profile is the set of rules applied while decoding.
type Profile struct {
	// AllowFloats permits non-integer numbers. Off in Strict.
	AllowFloats bool
	// AllowNulls permits null values. Off in Strict.
	AllowNulls bool
	// MaxDepth bounds nesting. Zero means the default.
	MaxDepth int
	// MaxBytes bounds the input. Zero means the default.
	MaxBytes int
}

// Defaults from §20.1.
const (
	DefaultMaxDepth = 16
	DefaultMaxBytes = 64 * 1024
)

// MaxSafeInteger is 2^53 - 1: the largest integer every JSON implementation
// agrees on. Anything larger belongs in a string.
const MaxSafeInteger = 1<<53 - 1

// Strict is the uKYC profile: RFC 8785 plus the rules in §20.1.
var Strict = Profile{MaxDepth: DefaultMaxDepth, MaxBytes: DefaultMaxBytes}

// RFC8785 is plain JCS, with floats and nulls allowed. It exists so the
// published conformance vectors can be run against this implementation; nothing
// in the system signs or verifies under it.
var RFC8785 = Profile{
	AllowFloats: true,
	AllowNulls:  true,
	MaxDepth:    DefaultMaxDepth,
	MaxBytes:    DefaultMaxBytes,
}

func (p Profile) withDefaults() Profile {
	if p.MaxDepth <= 0 {
		p.MaxDepth = DefaultMaxDepth
	}
	if p.MaxBytes <= 0 {
		p.MaxBytes = DefaultMaxBytes
	}
	return p
}

// Canonicalize returns the canonical form of data under the strict profile.
func Canonicalize(data []byte) ([]byte, error) {
	return CanonicalizeWith(data, Strict)
}

// CanonicalizeWith returns the canonical form of data under a given profile.
func CanonicalizeWith(data []byte, profile Profile) ([]byte, error) {
	p := profile.withDefaults()

	if len(data) > p.MaxBytes {
		return nil, fmt.Errorf("canonjson: document is %d bytes, limit is %d", len(data), p.MaxBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("canonjson: document is not valid UTF-8")
	}
	if err := rejectUnpairedSurrogates(data); err != nil {
		return nil, err
	}

	value, err := parse(data, p)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	if err := write(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Marshal canonicalises a Go value. Convenience for code that builds a document
// in memory; the bytes are identical to canonicalising its JSON encoding.
func Marshal(v any) ([]byte, error) {
	return MarshalWith(v, Strict)
}

// MarshalWith canonicalises a Go value under a given profile.
func MarshalWith(v any, profile Profile) ([]byte, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonjson: encode value: %w", err)
	}
	return CanonicalizeWith(encoded, profile)
}

// IsCanonical reports whether data is already in canonical form. This is the
// check a verifier runs before touching a signature: a document that is not
// byte-identical to its own canonical form is rejected outright, because
// signing one encoding and presenting another is the attack.
func IsCanonical(data []byte) (bool, error) {
	canonical, err := Canonicalize(data)
	if err != nil {
		return false, err
	}
	return bytes.Equal(data, canonical), nil
}

// ---------------------------------------------------------------- parsing

// value is a parsed document. Objects keep their members in a slice so that
// duplicate detection happens during parsing rather than being lost to a map.
type value struct {
	kind    kind
	str     string
	num     json.Number
	boolean bool
	members []member
	items   []value
}

type kind uint8

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

type member struct {
	key string
	val value
}

func parse(data []byte, p Profile) (value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	v, err := parseValue(dec, p, 1)
	if err != nil {
		return value{}, err
	}

	// Trailing content is not a second document; it is a sign the producer and
	// the consumer disagree about where this one ends.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return value{}, errors.New("canonjson: trailing content after the document")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, p Profile, depth int) (value, error) {
	if depth > p.MaxDepth {
		return value{}, fmt.Errorf("canonjson: nesting deeper than %d levels", p.MaxDepth)
	}

	tok, err := dec.Token()
	if err != nil {
		return value{}, fmt.Errorf("canonjson: malformed JSON: %w", err)
	}

	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return parseObject(dec, p, depth)
		case '[':
			return parseArray(dec, p, depth)
		default:
			return value{}, fmt.Errorf("canonjson: unexpected %q", t)
		}
	case string:
		return value{kind: kindString, str: t}, nil
	case json.Number:
		if err := checkNumber(t, p); err != nil {
			return value{}, err
		}
		return value{kind: kindNumber, num: t}, nil
	case bool:
		return value{kind: kindBool, boolean: t}, nil
	case nil:
		if !p.AllowNulls {
			return value{}, errors.New("canonjson: null is not permitted; omit the field instead")
		}
		return value{kind: kindNull}, nil
	default:
		return value{}, fmt.Errorf("canonjson: unexpected token %T", tok)
	}
}

func parseObject(dec *json.Decoder, p Profile, depth int) (value, error) {
	obj := value{kind: kindObject}
	seen := make(map[string]struct{})

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return value{}, fmt.Errorf("canonjson: malformed object: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return value{}, fmt.Errorf("canonjson: object key is %T, not a string", keyTok)
		}
		if _, dup := seen[key]; dup {
			// encoding/json would keep the last silently. Two parsers
			// disagreeing about a signed document is the whole problem.
			return value{}, fmt.Errorf("canonjson: duplicate object key %q", key)
		}
		seen[key] = struct{}{}

		val, err := parseValue(dec, p, depth+1)
		if err != nil {
			return value{}, err
		}
		obj.members = append(obj.members, member{key: key, val: val})
	}

	if _, err := dec.Token(); err != nil { // consume '}'
		return value{}, fmt.Errorf("canonjson: unterminated object: %w", err)
	}
	return obj, nil
}

func parseArray(dec *json.Decoder, p Profile, depth int) (value, error) {
	arr := value{kind: kindArray, items: []value{}}

	for dec.More() {
		item, err := parseValue(dec, p, depth+1)
		if err != nil {
			return value{}, err
		}
		arr.items = append(arr.items, item)
	}

	if _, err := dec.Token(); err != nil { // consume ']'
		return value{}, fmt.Errorf("canonjson: unterminated array: %w", err)
	}
	return arr, nil
}

func checkNumber(n json.Number, p Profile) error {
	s := n.String()

	if p.AllowFloats {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return fmt.Errorf("canonjson: %q is not a number: %w", s, err)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("canonjson: %v cannot be represented in JSON", f)
		}
		return nil
	}

	if strings.ContainsAny(s, ".eE") {
		return fmt.Errorf("canonjson: %q is a floating-point number; "+
			"use an integer or carry the value as a string", s)
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("canonjson: %q is not an integer this profile accepts: %w", s, err)
	}
	if i > MaxSafeInteger || i < -MaxSafeInteger {
		return fmt.Errorf("canonjson: integer %d is outside ±2^53; carry it as a string", i)
	}
	return nil
}

// rejectUnpairedSurrogates finds \uD800-\uDFFF escapes that do not form a pair.
//
// Go's decoder turns those into U+FFFD, which maps several distinct inputs onto
// one canonical form — a document could then be altered without changing its
// canonical bytes.
func rejectUnpairedSurrogates(data []byte) error {
	s := string(data)
	for i := 0; i+5 < len(s); i++ {
		if s[i] != '\\' || s[i+1] != 'u' {
			continue
		}
		// A backslash that is itself escaped does not start an escape.
		if escaped(s, i) {
			continue
		}
		cu, err := strconv.ParseUint(s[i+2:i+6], 16, 32)
		if err != nil {
			continue // malformed escapes are the decoder's to report
		}
		switch {
		case cu >= 0xD800 && cu <= 0xDBFF: // high surrogate: needs a low one next
			if i+11 >= len(s) || s[i+6] != '\\' || s[i+7] != 'u' {
				return fmt.Errorf("canonjson: unpaired high surrogate \\u%04X", cu)
			}
			low, err := strconv.ParseUint(s[i+8:i+12], 16, 32)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return fmt.Errorf("canonjson: high surrogate \\u%04X is not followed by a low surrogate", cu)
			}
			i += 11
		case cu >= 0xDC00 && cu <= 0xDFFF: // low surrogate with no high one before it
			return fmt.Errorf("canonjson: unpaired low surrogate \\u%04X", cu)
		}
	}
	return nil
}

// escaped reports whether the backslash at i is itself escaped.
func escaped(s string, i int) bool {
	backslashes := 0
	for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
		backslashes++
	}
	return backslashes%2 == 1
}

// ---------------------------------------------------------------- writing

func write(buf *bytes.Buffer, v value) error {
	switch v.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if v.boolean {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNumber:
		s, err := formatNumber(v.num)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case kindString:
		writeString(buf, v.str)
	case kindArray:
		buf.WriteByte('[')
		for i, item := range v.items {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := write(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case kindObject:
		members := append([]member(nil), v.members...)
		sort.SliceStable(members, func(i, j int) bool {
			return lessUTF16(members[i].key, members[j].key)
		})

		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeString(buf, m.key)
			buf.WriteByte(':')
			if err := write(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	}
	return nil
}

// lessUTF16 orders keys by UTF-16 code unit, as RFC 8785 §3.2.3 requires.
//
// Not byte order: a code point above U+FFFF encodes in UTF-16 as a surrogate
// pair starting at 0xD800, so it sorts *below* U+E000–U+FFFF, while its UTF-8
// bytes sort above them. The published "weird.json" vector contains exactly
// that case, and byte ordering fails it.
func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))

	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

const hexDigits = "0123456789abcdef"

// writeString escapes per RFC 8785 §3.2.2.2: quote and backslash, the five
// short forms, and \u00xx for the remaining C0 controls. Everything else,
// including DEL and C1 controls, is written literally as UTF-8.
func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[(r>>4)&0xF])
				buf.WriteByte(hexDigits[r&0xF])
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

// formatNumber serialises a number the way ECMAScript's Number::toString does,
// which is what RFC 8785 §3.2.2.3 specifies.
//
// Integers within ±2^53 — the only numbers the strict profile allows — take the
// first branch and are written as-is. The rest of this exists so the published
// conformance vectors can be run.
func formatNumber(n json.Number) (string, error) {
	s := n.String()

	if !strings.ContainsAny(s, ".eE") {
		i, err := strconv.ParseInt(s, 10, 64)
		if err == nil && i <= MaxSafeInteger && i >= -MaxSafeInteger {
			return strconv.FormatInt(i, 10), nil
		}
	}

	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return "", fmt.Errorf("canonjson: %q is not a number: %w", s, err)
	}
	return formatECMAScript(f)
}

// formatECMAScript implements ECMA-262 Number::toString(x) for base 10.
func formatECMAScript(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("canonjson: %v cannot be represented in JSON", f)
	}
	if f == 0 {
		// Covers -0, which ECMAScript renders as "0".
		return "0", nil
	}

	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}

	// Shortest round-trip digits, as "d.dddde±dd".
	shortest := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponent, found := strings.Cut(shortest, "e")
	if !found {
		return "", fmt.Errorf("canonjson: cannot decompose %v", f)
	}
	exp10, err := strconv.Atoi(exponent)
	if err != nil {
		return "", fmt.Errorf("canonjson: cannot read the exponent of %v: %w", f, err)
	}

	digits := strings.Replace(mantissa, ".", "", 1)
	k := len(digits) // number of significant digits
	n := exp10 + 1   // value is 0.digits × 10^n

	switch {
	case k <= n && n <= 21:
		// Integral: digits followed by the zeros the exponent implies.
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		// Decimal point inside the digits.
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		// Leading zeros after the point.
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	}

	// Exponential form.
	var b strings.Builder
	b.WriteString(sign)
	b.WriteString(digits[:1])
	if k > 1 {
		b.WriteByte('.')
		b.WriteString(digits[1:])
	}
	b.WriteByte('e')
	if n-1 >= 0 {
		b.WriteByte('+')
	} else {
		b.WriteByte('-')
	}
	b.WriteString(strconv.Itoa(abs(n - 1)))
	return b.String(), nil
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
