package verification

import (
	"fmt"
	"sort"
)

// Providers return signals, not decisions (docs/phase-1/03-verification-ovd-evidence.md
// §13.5, ADR-013). A liveness engine reports how live a capture looked; whether
// that is enough is the core's call, made against a versioned thresholds file.
//
// Keeping the line there is what lets the same engine serve two institutions
// with different risk appetites, lets thresholds change without redeploying a
// model, and makes "why was this customer rejected" answerable with a version
// number rather than a model's internal constant.

// ThresholdRule turns one signal into a result.
//
// Signals are integers in parts per million, never floats: they end up in
// canonical, signed and hashed records, where a float has more than one
// encoding.
type ThresholdRule struct {
	// Signal is the key in the provider's signals map.
	Signal string
	// PassAtOrAbove is the lowest signal value that passes.
	PassAtOrAbove int
	// FailBelow is the value under which the result is FAIL. Values between
	// FailBelow and PassAtOrAbove are UNKNOWN(INCONCLUSIVE_SIGNAL): a margin
	// the core refuses to call either way.
	FailBelow int
	// MinQuality is the capture quality (0-1000) below which the signal is not
	// trusted at all and the result is UNKNOWN(LOW_QUALITY).
	MinQuality int
	// FailReason is the reason code a FAIL carries.
	FailReason string
}

// Thresholds is a versioned set of rules. Its version is recorded on every
// finding it produces, so a stored result can always be explained.
type Thresholds struct {
	Version string
	Rules   map[EvidenceType]ThresholdRule
}

// Reason codes the interpreter writes.
const (
	ReasonLowQuality         = "LOW_QUALITY"
	ReasonInconclusiveSignal = "INCONCLUSIVE_SIGNAL"
)

// ThresholdsV0 is the initial thresholds file.
//
// These values are **unvalidated**. They were chosen to make the stand-in
// fixtures land in each result class, not derived from any measured error
// rate, and must not be read as a statement about what a real liveness or
// match model should accept. Phase 3 replaces them with calibrated values
// carrying an EER report.
var ThresholdsV0 = Thresholds{
	Version: "thresholds-v0-unvalidated",
	Rules: map[EvidenceType]ThresholdRule{
		EvidenceLiveness: {
			Signal: "liveness_ppm", PassAtOrAbove: 850_000, FailBelow: 400_000,
			MinQuality: 500, FailReason: "LIVENESS_FAILED",
		},
		EvidenceIdentityMatch: {
			Signal: "match_ppm", PassAtOrAbove: 800_000, FailBelow: 500_000,
			MinQuality: 500, FailReason: "IDENTITY_MISMATCH",
		},
		EvidenceHolderMatch: {
			Signal: "match_ppm", PassAtOrAbove: 800_000, FailBelow: 500_000,
			MinQuality: 500, FailReason: "HOLDER_MISMATCH",
		},
	},
}

// Validate refuses a thresholds file that could produce a nonsensical result.
func (t Thresholds) Validate() error {
	if t.Version == "" {
		return fmt.Errorf("verification: a thresholds file needs a version")
	}
	types := make([]string, 0, len(t.Rules))
	for typ := range t.Rules {
		types = append(types, string(typ))
	}
	sort.Strings(types)

	for _, name := range types {
		r := t.Rules[EvidenceType(name)]
		switch {
		case r.Signal == "":
			return fmt.Errorf("verification: %s rule names no signal", name)
		case r.FailBelow < 0 || r.PassAtOrAbove > 1_000_000:
			return fmt.Errorf("verification: %s thresholds are outside 0-1000000", name)
		case r.FailBelow > r.PassAtOrAbove:
			// A value could then be both below the fail line and above the pass
			// line, and the result would depend on which check ran first.
			return fmt.Errorf("verification: %s fails below %d but passes from %d", name, r.FailBelow, r.PassAtOrAbove)
		case r.MinQuality < 0 || r.MinQuality > 1000:
			return fmt.Errorf("verification: %s minimum quality is outside 0-1000", name)
		case r.FailReason == "":
			return fmt.Errorf("verification: %s rule has no reason code for a failure", name)
		}
	}
	return nil
}

// Interpret turns a provider's signals into a result.
//
// Quality is checked first: a low-quality capture's liveness score is not a
// low liveness score, it is no score at all, and treating it as a FAIL would
// reject a real person for holding the phone badly.
func (t Thresholds) Interpret(typ EvidenceType, signals map[string]int, quality int) (Result, []string, error) {
	r, ok := t.Rules[typ]
	if !ok {
		return "", nil, fmt.Errorf("verification: thresholds %s have no rule for %s", t.Version, typ)
	}
	if quality < r.MinQuality {
		return ResultUnknown, []string{ReasonLowQuality}, nil
	}

	value, present := signals[r.Signal]
	if !present {
		// A provider that omits the signal the rule reads has not answered the
		// question. That is UNKNOWN, never a zero that happens to fail.
		return ResultUnknown, []string{ReasonInconclusiveSignal}, nil
	}

	switch {
	case value >= r.PassAtOrAbove:
		return ResultPass, nil, nil
	case value < r.FailBelow:
		return ResultFail, []string{r.FailReason}, nil
	default:
		return ResultUnknown, []string{ReasonInconclusiveSignal}, nil
	}
}
