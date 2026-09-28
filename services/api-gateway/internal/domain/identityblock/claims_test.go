package identityblock_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/digest"
	"ukyc/services/api-gateway/internal/domain/identityblock"
)

func keyring(t testing.TB, version int, label string) *digest.Keyring {
	t.Helper()
	pad := func(p string) []byte { return []byte(label + "-" + p + "-key-0123456789abcdefghijklmnopqr") }
	k, err := digest.NewKeyring(version, map[string][]byte{
		digest.PurposeEvent: pad("event"), digest.PurposeAudit: pad("audit"),
		digest.PurposeIndex: pad("index"), digest.PurposeScoring: pad("scoring"),
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return k
}

func sampleClaims() identityblock.Claims {
	return identityblock.Claims{
		LegalName: "Ananya Rao", DateOfBirth: "1990-04-12", Address: "12 Lake Road", Nationality: "IN",
		OVDReferences: []identityblock.OVDReference{
			{OVDID: uuid.MustParse("01920000-0000-7000-8000-00000000b001"), DocumentType: "PASSPORT",
				NumberMasked: "4821", IssuingAuthority: "MEA", ExpiresOn: "2031-01-01", Primary: true},
			{OVDID: uuid.MustParse("01920000-0000-7000-8000-00000000b002"), DocumentType: "PAN",
				NumberMasked: "123F", IssuingAuthority: "ITD"},
		},
	}
}

func sampleSubject() identityblock.LookupSubject {
	return identityblock.LookupSubject{
		LegalName: "Ananya Rao", DateOfBirth: "1990-04-12",
		PrimaryDocumentType: "PASSPORT", PrimaryDocumentNumber: "Z1234821",
	}
}

func TestMalformedClaimsAreRefused(t *testing.T) {
	cases := map[string]func(*identityblock.Claims){
		"no primary document":     func(c *identityblock.Claims) { c.OVDReferences[0].Primary = false },
		"two primary documents":   func(c *identityblock.Claims) { c.OVDReferences[1].Primary = true },
		"an unmasked number":      func(c *identityblock.Claims) { c.OVDReferences[0].NumberMasked = "Z1234821" },
		"a malformed birth date":  func(c *identityblock.Claims) { c.DateOfBirth = "12/04/1990" },
		"a malformed expiry":      func(c *identityblock.Claims) { c.OVDReferences[0].ExpiresOn = "soon" },
		"no subject":              func(c *identityblock.Claims) { c.LegalName = "" },
		"a document listed twice": func(c *identityblock.Claims) { c.OVDReferences[1].OVDID = c.OVDReferences[0].OVDID },
		"a document without type": func(c *identityblock.Claims) { c.OVDReferences[1].DocumentType = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := sampleClaims()
			mutate(&c)
			if err := c.Validate(); !errors.Is(err, identityblock.ErrInvalidClaims) {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
	// A claim set with no documents is well-formed: whether a block may hold
	// one depends on how it came to exist, which the version request knows —
	// a block onboarded by reuse holds claims the holder disclosed and no
	// documents of its own.
	noDocuments := sampleClaims()
	noDocuments.OVDReferences = nil
	if err := noDocuments.Validate(); err != nil {
		t.Fatalf("claims without documents refused: %v", err)
	}
	if err := sampleClaims().Validate(); err != nil {
		t.Fatalf("valid claims refused: %v", err)
	}
	stand := identityblock.Claims{SubjectToken: "fixture-subject-7", OVDReferences: sampleClaims().OVDReferences}
	if err := stand.Validate(); err != nil {
		t.Fatalf("stand-in claims with a subject token refused: %v", err)
	}
}

func TestClaimNamesCarryNoValues(t *testing.T) {
	c := sampleClaims()
	names := c.Names()
	want := []string{"address", "date_of_birth", "legal_name", "nationality", "ovd_references"}
	if !slices.Equal(names, want) {
		t.Fatalf("names %v, want %v", names, want)
	}
	joined := strings.Join(names, " ")
	for _, value := range []string{c.LegalName, c.DateOfBirth, c.Address, "4821"} {
		if strings.Contains(joined, value) {
			t.Fatalf("claim names contain the value %q", value)
		}
	}
}

// §7.2: the index finds the institution's own duplicates and nothing else.
func TestTheLookupIndexIsInstitutionScoped(t *testing.T) {
	keys := keyring(t, 1, "platform")
	bankA, bankB := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())

	a1, v, err := identityblock.LookupIndex(keys, bankA, sampleSubject())
	if err != nil || v != 1 || len(a1) != 32 {
		t.Fatalf("LookupIndex: %x %d %v", a1, v, err)
	}
	a2, _, _ := identityblock.LookupIndex(keys, bankA, sampleSubject())
	if !bytes.Equal(a1, a2) {
		t.Fatal("the same subject indexed differently at the same institution; duplicates would go undetected")
	}
	b1, _, _ := identityblock.LookupIndex(keys, bankB, sampleSubject())
	if bytes.Equal(a1, b1) {
		t.Fatal("two institutions computed the same index for one person: a cross-institution correlation key")
	}

	// Typing differences are not different people.
	typed := sampleSubject()
	typed.LegalName, typed.PrimaryDocumentNumber = "  ananya   RAO ", "z-123 4821"
	if got, _, _ := identityblock.LookupIndex(keys, bankA, typed); !bytes.Equal(got, a1) {
		t.Fatal("case, spacing or separators changed the index")
	}
	// Compatibility forms fold: full-width letters are the same letters.
	wide := sampleSubject()
	wide.PrimaryDocumentNumber = "Ｚ１２３４８２１"
	if got, _, _ := identityblock.LookupIndex(keys, bankA, wide); !bytes.Equal(got, a1) {
		t.Fatal("full-width digits changed the index")
	}

	for name, mutate := range map[string]func(*identityblock.LookupSubject){
		"another document number": func(s *identityblock.LookupSubject) { s.PrimaryDocumentNumber = "Z1234822" },
		"another birth date":      func(s *identityblock.LookupSubject) { s.DateOfBirth = "1990-04-13" },
		"another document type":   func(s *identityblock.LookupSubject) { s.PrimaryDocumentType = "PAN" },
	} {
		s := sampleSubject()
		mutate(&s)
		if got, _, _ := identityblock.LookupIndex(keys, bankA, s); bytes.Equal(got, a1) {
			t.Fatalf("%s produced the same index", name)
		}
	}

	if _, _, err := identityblock.LookupIndex(keys, bankA, identityblock.LookupSubject{LegalName: "X", PrimaryDocumentType: "PAN"}); err == nil {
		t.Fatal("an index was computed without a document number")
	}
}

func TestFingerprintsDistinguishMaterialChange(t *testing.T) {
	keys := keyring(t, 1, "platform")
	inst := uuid.Must(uuid.NewV7())
	base, err := identityblock.Fingerprint(keys, inst, sampleClaims())
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}

	cases := []struct {
		name     string
		mutate   func(*identityblock.Claims)
		changed  []string
		material bool
	}{
		{"nothing", func(*identityblock.Claims) {}, []string{}, false},
		{"reordered documents", func(c *identityblock.Claims) {
			c.OVDReferences[0], c.OVDReferences[1] = c.OVDReferences[1], c.OVDReferences[0]
		}, []string{}, false},
		{"the same documents re-verified under new record ids", func(c *identityblock.Claims) {
			c.OVDReferences[0].OVDID, c.OVDReferences[1].OVDID = uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
		}, []string{}, false},
		{"a new address", func(c *identityblock.Claims) { c.Address = "3 Hill Street" }, []string{"address"}, false},
		{"a renewed secondary document", func(c *identityblock.Claims) { c.OVDReferences[1].ExpiresOn = "2040-01-01" },
			[]string{"ovd_references"}, false},
		{"a new date of birth", func(c *identityblock.Claims) { c.DateOfBirth = "1991-04-12" }, []string{"date_of_birth"}, true},
		{"a new legal name", func(c *identityblock.Claims) { c.LegalName = "Ananya Iyer" }, []string{"legal_name"}, true},
		{"a different primary document", func(c *identityblock.Claims) { c.OVDReferences[0].NumberMasked = "9999" },
			[]string{"ovd_references", "primary_ovd"}, true},
		{"a claim removed", func(c *identityblock.Claims) { c.Nationality = "" }, []string{"nationality"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := sampleClaims()
			tc.mutate(&c)
			next, err := identityblock.Fingerprint(keys, inst, c)
			if err != nil {
				t.Fatalf("Fingerprint: %v", err)
			}
			changed, material := identityblock.Diff(base, next)
			if !slices.Equal(changed, tc.changed) || material != tc.material {
				t.Fatalf("changed %v material %v, want %v %v", changed, material, tc.changed, tc.material)
			}
		})
	}

	// Fingerprints under another key version cannot be compared; a refresh
	// never under-reports because of a rotation.
	rotated, _ := identityblock.Fingerprint(keyring(t, 2, "rotated"), inst, sampleClaims())
	if changed, material := identityblock.Diff(base, rotated); !material || len(changed) == 0 {
		t.Fatalf("a key rotation hid the comparison: changed %v material %v", changed, material)
	}

	// And fingerprints, like the index, do not travel between institutions.
	other, _ := identityblock.Fingerprint(keys, uuid.Must(uuid.NewV7()), sampleClaims())
	if other.Values["date_of_birth"] == base.Values["date_of_birth"] {
		t.Fatal("a date-of-birth fingerprint is comparable across institutions")
	}
}
