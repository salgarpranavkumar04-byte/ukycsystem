// Package canonical renders a value as bytes deterministically, so that two
// parties hashing the same value get the same digest.
//
// This is the seam every keyed digest goes through. Story P1.2/S1 replaces the
// body of JSON with RFC 8785 (JCS) and brings its test vectors; callers do not
// change when it does. See docs/phase-1/06-signatures-trust-registry-keys.md §20.
package canonical

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
)

// JSON returns a deterministic JSON encoding of v.
//
// What it guarantees today: object keys are sorted (encoding/json sorts map
// keys), there is no insignificant whitespace, and HTML escaping is off, so the
// same value always produces the same bytes.
//
// What it does not yet guarantee: RFC 8785 number formatting and string escapes.
// That gap matters only across implementations — both sides of every comparison
// in Phase 1A run this same function, and nothing signed by this code leaves the
// system until P1.2 lands the real thing.
//
// Non-finite floats are rejected rather than silently encoded, because JSON
// cannot represent them and a digest over "null" would hide the loss.
func JSON(v any) ([]byte, error) {
	if err := checkFinite(v); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("canonical: encode: %w", err)
	}
	// Encode appends a newline; a digest should cover the value, not the framing.
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// checkFinite walks the decoded-JSON shapes for NaN and ±Inf.
func checkFinite(v any) error {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return fmt.Errorf("canonical: %v cannot be represented in JSON", t)
		}
	case float32:
		return checkFinite(float64(t))
	case map[string]any:
		for _, e := range t {
			if err := checkFinite(e); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range t {
			if err := checkFinite(e); err != nil {
				return err
			}
		}
	}
	return nil
}
