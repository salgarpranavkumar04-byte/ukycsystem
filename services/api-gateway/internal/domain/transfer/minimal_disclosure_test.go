package transfer_test

import (
	"slices"
	"testing"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/domain/credential"
	"ukyc/services/api-gateway/internal/domain/transfer"
	"ukyc/services/api-gateway/internal/portable"
)

// R-23, accepted as unit-test evidence (OD-26). Every Phase 1B end-to-end run
// has a credential with one claim, so nothing there was ever withheld. These
// tests give the two selection points — what is authorized, and what is opened
// for delivery — a credential with several claims and a relier that asks for a
// strict subset, and check the rest stays sealed.

type multiClaim struct {
	payload  portable.Payload
	openings []credential.ClaimOpening
	byName   map[string]commit.Commitment
}

func newMultiClaim(t *testing.T, levels map[string]string) multiClaim {
	t.Helper()
	values := map[string]any{
		"full_name": "Asha Rao", "date_of_birth": "1990-04-17",
		"document_number": "X1234567", "document_type": "PASSPORT",
	}
	commitments, salts, err := commit.Set(values)
	if err != nil {
		t.Fatalf("commit.Set: %v", err)
	}
	m := multiClaim{byName: map[string]commit.Commitment{}}
	m.payload.Assurance.OverallLevel = "AL2"
	for _, c := range commitments {
		level := "AL2"
		if l, ok := levels[c.Name]; ok {
			level = l
		}
		m.byName[c.Name] = c
		m.payload.Assurance.Claims = append(m.payload.Assurance.Claims, portable.ClaimAssurance{
			Name: c.Name, Level: level, Commitment: commit.EncodeDigest(c.Digest),
		})
		m.openings = append(m.openings, credential.ClaimOpening{
			Name: c.Name, Value: values[c.Name].(string), Salt: commit.EncodeSalt(salts[c.Name]),
		})
	}
	return m
}

func TestOnlyTheRequestedSubsetIsDisclosed(t *testing.T) {
	m := newMultiClaim(t, nil)
	requested := []string{"date_of_birth", "document_type"}

	authorized, ok := transfer.DisclosableClaims(m.payload, requested, "AL2")
	if !ok || !slices.Equal(authorized, requested) {
		t.Fatalf("authorized %v (%v), want exactly %v", authorized, ok, requested)
	}

	delivered, err := transfer.SelectDisclosed(m.openings, authorized)
	if err != nil {
		t.Fatalf("SelectDisclosed: %v", err)
	}
	if len(delivered) != len(requested) {
		t.Fatalf("delivered %d claims, want %d", len(delivered), len(requested))
	}
	for _, c := range delivered {
		if !slices.Contains(requested, c.Name) {
			t.Fatalf("delivered %s, which was not requested", c.Name)
		}
		// What is delivered opens its own commitment: the relier can check it.
		salt, err := commit.DecodeSalt(c.Salt)
		if err != nil {
			t.Fatal(err)
		}
		if err := commit.Verify(m.byName[c.Name], commit.Disclosure{Name: c.Name, Value: c.Value, Salt: salt}); err != nil {
			t.Fatalf("delivered %s does not open its commitment: %v", c.Name, err)
		}
	}
	// And what is withheld cannot be opened with anything that was delivered.
	for _, withheld := range []string{"full_name", "document_number"} {
		for _, c := range delivered {
			salt, _ := commit.DecodeSalt(c.Salt)
			for _, guess := range []string{"Asha Rao", "X1234567", c.Value} {
				if commit.Verify(m.byName[withheld], commit.Disclosure{Name: withheld, Value: guess, Salt: salt}) == nil {
					t.Fatalf("%s opened with %s's salt", withheld, c.Name)
				}
			}
		}
	}
}

func TestAClaimBelowTheReliersAssuranceRefusesTheRequest(t *testing.T) {
	m := newMultiClaim(t, map[string]string{"date_of_birth": "AL1"})
	if got, ok := transfer.DisclosableClaims(m.payload, []string{"date_of_birth", "document_type"}, "AL2"); ok {
		t.Fatalf("a claim below the minimum assurance was authorized: %v", got)
	}
	// Not asking for it is fine: the weaker claim is simply not disclosed.
	if got, ok := transfer.DisclosableClaims(m.payload, []string{"document_type"}, "AL2"); !ok || !slices.Equal(got, []string{"document_type"}) {
		t.Fatalf("got %v (%v), want [document_type]", got, ok)
	}
}

func TestAClaimTheCredentialDoesNotHoldIsNeverInvented(t *testing.T) {
	m := newMultiClaim(t, nil)
	got, ok := transfer.DisclosableClaims(m.payload, []string{"address", "document_type"}, "AL2")
	if !ok || !slices.Equal(got, []string{"document_type"}) {
		t.Fatalf("got %v (%v), want [document_type]", got, ok)
	}
	if got, _ := transfer.DisclosableClaims(m.payload, []string{"address"}, "AL2"); len(got) != 0 {
		t.Fatalf("a request for nothing the credential holds authorized %v", got)
	}
	if _, err := transfer.SelectDisclosed(m.openings, []string{"address"}); err == nil {
		t.Fatal("an authorization for a claim the credential does not open delivered something")
	}
}

func TestALinkOnlyRequestOpensNothing(t *testing.T) {
	m := newMultiClaim(t, nil)
	got, ok := transfer.DisclosableClaims(m.payload, nil, "AL2")
	if !ok || len(got) != 0 {
		t.Fatalf("got %v (%v), want nothing", got, ok)
	}
	if delivered, err := transfer.SelectDisclosed(m.openings, nil); err != nil || len(delivered) != 0 {
		t.Fatalf("delivered %v, %v; want nothing", delivered, err)
	}
}
