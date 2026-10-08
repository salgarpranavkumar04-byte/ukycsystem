package credential

import "testing"

// TH-19: what counts as a spike. The judgement is the whole policy, so it is
// tested on its own rather than through a database.
func TestWhatCountsAsARevocationSpike(t *testing.T) {
	w := &RevocationWatch{floor: 10, ratio: 3}
	for _, tc := range []struct {
		name          string
		recent, prior int
		spike         bool
		why           string
	}{
		{"a quiet window", 2, 1, false, ""},
		{"busy but below the floor", 9, 0, false, ""},
		{"at the floor, out of nowhere", 10, 0, true, ReasonFirstActivity},
		{"a large issuer's ordinary day", 100, 90, false, ""},
		{"a large issuer emptying its book", 400, 90, true, ReasonRevocationSpike},
		{"exactly the ratio is not past it", 30, 10, false, ""},
		{"one past the ratio", 31, 10, true, ReasonRevocationSpike},
		{"fewer than before", 12, 50, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spike, why := w.judge(issuerRevocations{recent: tc.recent, prior: tc.prior})
			if spike != tc.spike {
				t.Fatalf("recent %d prior %d: spike %v, want %v", tc.recent, tc.prior, spike, tc.spike)
			}
			if spike && why != tc.why {
				t.Fatalf("recorded as %s, want %s", why, tc.why)
			}
		})
	}
}

// A large issuer is not judged by a small one's yardstick, and the reverse.
// This is the property a single platform-wide threshold cannot have.
func TestAnIssuerIsJudgedAgainstItself(t *testing.T) {
	w := &RevocationWatch{floor: 10, ratio: 3}
	big := issuerRevocations{recent: 200, prior: 150}
	small := issuerRevocations{recent: 60, prior: 5}
	if spike, _ := w.judge(big); spike {
		t.Fatal("a large issuer's ordinary window was called a spike")
	}
	if spike, _ := w.judge(small); !spike {
		t.Fatal("a small issuer revoking twelve times its usual was not noticed")
	}
}

// A watch that would fire on everything is a configuration mistake.
func TestAnImpossibleWatchIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name         string
		floor, ratio int
	}{
		{"no floor", 0, 3},
		{"no ratio", 10, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewRevocationWatch(nil, nil, 0, tc.floor, tc.ratio, nil); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
