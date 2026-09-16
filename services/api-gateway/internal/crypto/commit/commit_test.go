package commit_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/commit"
)

func TestCommitAndVerifyRoundTrip(t *testing.T) {
	c, salt, err := commit.New("date_of_birth", "1990-04-17")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if len(c.Digest) != commit.Size {
		t.Fatalf("commitment is %d bytes, want %d", len(c.Digest), commit.Size)
	}
	if len(salt) != commit.SaltSize {
		t.Fatalf("salt is %d bytes, want %d", len(salt), commit.SaltSize)
	}

	if err := commit.Verify(c, commit.Disclosure{Name: "date_of_birth", Value: "1990-04-17", Salt: salt}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestTheCommitmentDoesNotContainTheValue(t *testing.T) {
	c, _, err := commit.New("document_number", "P1234567")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if bytes.Contains(c.Digest, []byte("P1234567")) {
		t.Fatal("the commitment contains the claim value")
	}
}

func TestAWrongValueOrSaltFails(t *testing.T) {
	c, salt, err := commit.New("date_of_birth", "1990-04-17")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	wrongSalt, err := commit.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}

	cases := map[string]commit.Disclosure{
		"wrong value": {Name: "date_of_birth", Value: "1990-04-18", Salt: salt},
		"wrong salt":  {Name: "date_of_birth", Value: "1990-04-17", Salt: wrongSalt},
		"wrong name":  {Name: "date_of_issue", Value: "1990-04-17", Salt: salt},
		"wrong type":  {Name: "date_of_birth", Value: 19900417, Salt: salt},
	}
	for name, d := range cases {
		t.Run(name, func(t *testing.T) {
			if err := commit.Verify(c, d); !errors.Is(err, commit.ErrMismatch) {
				t.Fatalf("got %v, want ErrMismatch", err)
			}
		})
	}
}

func TestSaltsAreFreshPerCommitment(t *testing.T) {
	// A reused salt across a credential means disclosing one claim hands over
	// the salt and makes every other commitment enumerable again.
	seen := map[string]bool{}
	digests := map[string]bool{}

	for range 200 {
		c, salt, err := commit.New("gender", "F")
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if seen[string(salt)] {
			t.Fatal("a salt repeated")
		}
		seen[string(salt)] = true

		// The same value under different salts must commit differently, or the
		// commitment itself becomes the correlation key.
		if digests[string(c.Digest)] {
			t.Fatal("the same value produced the same commitment twice")
		}
		digests[string(c.Digest)] = true
	}
}

func TestDisclosingOneClaimDoesNotOpenAnother(t *testing.T) {
	// The property the whole design rests on: a relying party given one claim
	// must not be able to recompute the commitments it was not given.
	claims := map[string]any{
		"date_of_birth": "1990-04-17",
		"gender":        "F",
		"postcode":      "411001",
	}
	commitments, salts, err := commit.Set(claims)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}

	byName := map[string]commit.Commitment{}
	for _, c := range commitments {
		byName[c.Name] = c
	}

	// Disclose date_of_birth: its salt is now known.
	disclosedSalt := salts["date_of_birth"]

	// Try every plausible gender value against the gender commitment using the
	// salt we were given. This is the enumeration a shared salt would enable.
	for _, guess := range []string{"F", "M", "X", "female", "male"} {
		err := commit.Verify(byName["gender"], commit.Disclosure{
			Name: "gender", Value: guess, Salt: disclosedSalt,
		})
		if err == nil {
			t.Fatalf("the gender commitment opened with another claim's salt and the guess %q", guess)
		}
	}

	// And the whole undisclosed postcode space, using the disclosed salt.
	for _, guess := range []string{"411001", "110001", "560001"} {
		err := commit.Verify(byName["postcode"], commit.Disclosure{
			Name: "postcode", Value: guess, Salt: disclosedSalt,
		})
		if err == nil {
			t.Fatalf("the postcode commitment opened with another claim's salt and the guess %q", guess)
		}
	}
}

func TestAValueCannotBeMovedToAnotherClaimName(t *testing.T) {
	// The name is canonicalised with the value, so "the customer is 34" cannot
	// be re-presented as a commitment to a different field holding 34.
	salt, err := commit.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}

	a, err := commit.Commit("age", 34, salt)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	b, err := commit.Commit("years_at_address", 34, salt)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("the same value under two claim names committed identically")
	}
}

func TestCommitIsDeterministic(t *testing.T) {
	// A verifier recomputes the commitment, so it must match every time.
	salt, err := commit.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}
	value := map[string]any{"line1": "12 Some Road", "city": "Pune"}

	a, err := commit.Commit("address", value, salt)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	b, err := commit.Commit("address", map[string]any{"city": "Pune", "line1": "12 Some Road"}, salt)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("a structured claim committed differently depending on key order")
	}
}

func TestCommitRejectsUnusableInput(t *testing.T) {
	salt, err := commit.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}

	if _, err := commit.Commit("", "x", salt); err == nil {
		t.Error("Commit accepted an empty claim name")
	}
	if _, err := commit.Commit("name", nil, salt); err == nil {
		t.Error("Commit accepted a nil value")
	}
	for _, size := range []int{0, 8, 15, 17, 32} {
		if _, err := commit.Commit("name", "x", make([]byte, size)); err == nil {
			t.Errorf("Commit accepted a %d-byte salt", size)
		}
	}
	// A float would not canonicalise under the strict profile.
	if _, err := commit.Commit("score", 0.87, salt); err == nil {
		t.Error("Commit accepted a float value")
	}
}

func TestSetReturnsOneSaltPerClaimAndSortedCommitments(t *testing.T) {
	claims := map[string]any{"c": 3, "a": 1, "b": 2}
	commitments, salts, err := commit.Set(claims)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}

	if len(commitments) != 3 || len(salts) != 3 {
		t.Fatalf("%d commitments and %d salts for 3 claims", len(commitments), len(salts))
	}
	for i := 1; i < len(commitments); i++ {
		if commitments[i-1].Name >= commitments[i].Name {
			t.Fatalf("commitments are not sorted: %v", commitments)
		}
	}

	// Every salt distinct: one per claim is the whole point.
	seen := map[string]bool{}
	for name, salt := range salts {
		if seen[string(salt)] {
			t.Fatalf("claim %q shares a salt with another claim", name)
		}
		seen[string(salt)] = true
	}

	for _, c := range commitments {
		if err := commit.Verify(c, commit.Disclosure{Name: c.Name, Value: claims[c.Name], Salt: salts[c.Name]}); err != nil {
			t.Fatalf("claim %q does not verify: %v", c.Name, err)
		}
	}
}

func TestSaltEncodingRoundTrip(t *testing.T) {
	salt, err := commit.NewSalt()
	if err != nil {
		t.Fatalf("NewSalt: %v", err)
	}

	encoded := commit.EncodeSalt(salt)
	if strings.ContainsAny(encoded, "+/=") {
		t.Fatalf("encoded salt %q is not base64url without padding", encoded)
	}

	back, err := commit.DecodeSalt(encoded)
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	if !bytes.Equal(back, salt) {
		t.Fatal("the salt did not survive a round trip")
	}

	if _, err := commit.DecodeSalt("!!!"); err == nil {
		t.Error("DecodeSalt accepted non-base64url")
	}
	if _, err := commit.DecodeSalt(commit.EncodeSalt(make([]byte, 8))); err == nil {
		t.Error("DecodeSalt accepted a short salt")
	}
}

func TestVerifyRejectsAMalformedCommitment(t *testing.T) {
	_, salt, err := commit.New("x", "y")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	short := commit.Commitment{Name: "x", Digest: make([]byte, 8)}
	if err := commit.Verify(short, commit.Disclosure{Name: "x", Value: "y", Salt: salt}); err == nil {
		t.Fatal("Verify accepted a truncated commitment")
	}
}
