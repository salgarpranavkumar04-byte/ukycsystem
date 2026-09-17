package verification

import "testing"

func TestThresholdsV0IsInternallyConsistent(t *testing.T) {
	if err := ThresholdsV0.Validate(); err != nil {
		t.Fatalf("the shipped thresholds file is invalid: %v", err)
	}
}

func TestInterpretMapsEachBandToOneResult(t *testing.T) {
	r := ThresholdsV0.Rules[EvidenceLiveness]

	cases := []struct {
		name    string
		value   int
		quality int
		want    Result
		reason  string
	}{
		{"exactly at pass", r.PassAtOrAbove, 900, ResultPass, ""},
		{"well above pass", 1_000_000, 900, ResultPass, ""},
		{"just below pass", r.PassAtOrAbove - 1, 900, ResultUnknown, ReasonInconclusiveSignal},
		{"exactly at fail line", r.FailBelow, 900, ResultUnknown, ReasonInconclusiveSignal},
		{"just below fail line", r.FailBelow - 1, 900, ResultFail, r.FailReason},
		{"zero", 0, 900, ResultFail, r.FailReason},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reasons, err := ThresholdsV0.Interpret(EvidenceLiveness, map[string]int{r.Signal: tc.value}, tc.quality)
			if err != nil {
				t.Fatalf("Interpret: %v", err)
			}
			if got != tc.want {
				t.Fatalf("value %d gave %s, want %s", tc.value, got, tc.want)
			}
			if tc.reason != "" && (len(reasons) != 1 || reasons[0] != tc.reason) {
				t.Fatalf("value %d gave reasons %v, want [%s]", tc.value, reasons, tc.reason)
			}
		})
	}
}

func TestLowQualityIsUnknownEvenWithAPassingSignal(t *testing.T) {
	// A low-quality capture's score is not a score. Passing it would accept a
	// capture nobody could see; failing it would reject a real person.
	r := ThresholdsV0.Rules[EvidenceLiveness]
	for _, value := range []int{1_000_000, 0} {
		got, reasons, err := ThresholdsV0.Interpret(EvidenceLiveness, map[string]int{r.Signal: value}, r.MinQuality-1)
		if err != nil {
			t.Fatalf("Interpret: %v", err)
		}
		if got != ResultUnknown || len(reasons) != 1 || reasons[0] != ReasonLowQuality {
			t.Fatalf("low quality with signal %d gave %s %v, want UNKNOWN(LOW_QUALITY)", value, got, reasons)
		}
	}
}

func TestAMissingSignalIsUnknownNotAZero(t *testing.T) {
	got, reasons, err := ThresholdsV0.Interpret(EvidenceLiveness, map[string]int{"something_else": 1}, 900)
	if err != nil {
		t.Fatalf("Interpret: %v", err)
	}
	if got != ResultUnknown || reasons[0] != ReasonInconclusiveSignal {
		t.Fatalf("a missing signal gave %s %v; it must never be read as zero and failed", got, reasons)
	}
}

func TestInterpretRefusesATypeWithNoRule(t *testing.T) {
	if _, _, err := ThresholdsV0.Interpret(EvidenceSanctionsScreening, map[string]int{}, 900); err == nil {
		t.Fatal("a signal was interpreted for an evidence type with no rule")
	}
}

func TestValidateRejectsNonsensicalThresholds(t *testing.T) {
	base := ThresholdRule{Signal: "s", PassAtOrAbove: 800_000, FailBelow: 400_000, MinQuality: 500, FailReason: "X"}

	cases := map[string]func(ThresholdRule) ThresholdRule{
		"fail line above pass line": func(r ThresholdRule) ThresholdRule { r.FailBelow = 900_000; return r },
		"no signal":                 func(r ThresholdRule) ThresholdRule { r.Signal = ""; return r },
		"pass above a million":      func(r ThresholdRule) ThresholdRule { r.PassAtOrAbove = 1_000_001; return r },
		"negative fail line":        func(r ThresholdRule) ThresholdRule { r.FailBelow = -1; return r },
		"quality over 1000":         func(r ThresholdRule) ThresholdRule { r.MinQuality = 1001; return r },
		"no failure reason":         func(r ThresholdRule) ThresholdRule { r.FailReason = ""; return r },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			th := Thresholds{Version: "t", Rules: map[EvidenceType]ThresholdRule{EvidenceLiveness: mutate(base)}}
			if err := th.Validate(); err == nil {
				t.Fatalf("a thresholds file with %s was accepted", name)
			}
		})
	}

	if err := (Thresholds{Rules: map[EvidenceType]ThresholdRule{EvidenceLiveness: base}}).Validate(); err == nil {
		t.Fatal("an unversioned thresholds file was accepted")
	}
}
