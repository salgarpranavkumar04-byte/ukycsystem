package identityblock

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/digest"
)

// ClaimSchemaV1 names the claims layout below.
const ClaimSchemaV1 = "ukyc.identity-block-claims.v1"

// Claims is what an institution holds as verified about its customer.
//
// Every value lives only inside the version's envelope. Which claims are
// present is recorded in the clear; what they say is not.
type Claims struct {
	LegalName   string `json:"legal_name,omitempty"`
	DateOfBirth string `json:"date_of_birth,omitempty"`
	Address     string `json:"address,omitempty"`
	Nationality string `json:"nationality,omitempty"`
	// SubjectToken is a stand-in document's fixture subject. Stand-in
	// documents carry no names or dates of birth, by design; this is what
	// identifies the fixture person instead. Never a national identifier.
	SubjectToken  string         `json:"subject_token,omitempty"`
	OVDReferences []OVDReference `json:"ovd_references"`
}

// OVDReference points at a verified document. It never holds the full number.
type OVDReference struct {
	OVDID            uuid.UUID `json:"ovd_id"`
	DocumentType     string    `json:"document_type"`
	NumberMasked     string    `json:"number_masked"`
	IssuingAuthority string    `json:"issuing_authority"`
	ExpiresOn        string    `json:"expires_on,omitempty"`
	// Primary marks the document the lookup index is computed over.
	Primary bool `json:"primary"`
}

// Claim names, as recorded in claim_names and changed_claim_names.
const (
	ClaimLegalName     = "legal_name"
	ClaimDateOfBirth   = "date_of_birth"
	ClaimAddress       = "address"
	ClaimNationality   = "nationality"
	ClaimSubjectToken  = "subject_token"
	ClaimPrimaryOVD    = "primary_ovd"
	ClaimOVDReferences = "ovd_references"
)

// materialClaims are the changes that alter who the block says the customer
// is (§7.3). A new address is a refresh; a new date of birth is a different
// identity claim, and cascades.
var materialClaims = []string{ClaimLegalName, ClaimDateOfBirth, ClaimSubjectToken, ClaimPrimaryOVD}

// ErrInvalidClaims wraps every reason a claim set is refused.
var ErrInvalidClaims = errors.New("identityblock: invalid claims")

// Validate checks a claim set is well-formed before anything is derived from it.
func (c Claims) Validate() error {
	primaries := 0
	seen := map[uuid.UUID]bool{}
	for _, r := range c.OVDReferences {
		switch {
		case r.OVDID == uuid.Nil || r.DocumentType == "":
			return fmt.Errorf("%w: a document reference needs an id and a type", ErrInvalidClaims)
		case seen[r.OVDID]:
			return fmt.Errorf("%w: document %s referenced twice", ErrInvalidClaims, r.OVDID)
		case len([]rune(r.NumberMasked)) > 4:
			// §12.3: the last four characters at most. A longer value is a
			// document number that escaped its envelope.
			return fmt.Errorf("%w: a masked number keeps at most four characters", ErrInvalidClaims)
		case r.ExpiresOn != "" && !isDate(r.ExpiresOn):
			return fmt.Errorf("%w: document expiry must be YYYY-MM-DD", ErrInvalidClaims)
		}
		seen[r.OVDID] = true
		if r.Primary {
			primaries++
		}
	}
	// Where there are documents, exactly one of them is the primary the lookup
	// index is computed over. Whether there must be any at all depends on how
	// the block came to exist, which the version request knows and this does
	// not: a block onboarded by reuse holds claims and no documents.
	if len(c.OVDReferences) > 0 && primaries != 1 {
		return fmt.Errorf("%w: exactly one document must be primary, found %d", ErrInvalidClaims, primaries)
	}
	if c.DateOfBirth != "" && !isDate(c.DateOfBirth) {
		return fmt.Errorf("%w: date of birth must be YYYY-MM-DD", ErrInvalidClaims)
	}
	if c.LegalName == "" && c.SubjectToken == "" {
		return fmt.Errorf("%w: a block must identify its subject by legal name or stand-in subject token", ErrInvalidClaims)
	}
	return nil
}

// Names lists the claims present, sorted, without their values.
func (c Claims) Names() []string {
	var out []string
	for name, present := range map[string]bool{
		ClaimLegalName: c.LegalName != "", ClaimDateOfBirth: c.DateOfBirth != "",
		ClaimAddress: c.Address != "", ClaimNationality: c.Nationality != "",
		ClaimSubjectToken: c.SubjectToken != "", ClaimOVDReferences: len(c.OVDReferences) > 0,
	} {
		if present {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (c Claims) primary() OVDReference {
	for _, r := range c.OVDReferences {
		if r.Primary {
			return r
		}
	}
	return OVDReference{}
}

// Normalised returns the claims in canonical order, so the same facts encrypt
// and fingerprint the same way however they were assembled.
func (c Claims) Normalised() Claims {
	out := c
	out.OVDReferences = append([]OVDReference{}, c.OVDReferences...)
	sort.Slice(out.OVDReferences, func(i, j int) bool {
		return out.OVDReferences[i].OVDID.String() < out.OVDReferences[j].OVDID.String()
	})
	return out
}

// LookupSubject is what the lookup index is computed over (§7.2): normalised
// name, date of birth and the primary document's full number. The number is
// supplied here, from the decrypted document record, and is never stored in
// the claims.
type LookupSubject struct {
	LegalName             string
	DateOfBirth           string
	SubjectToken          string
	PrimaryDocumentType   string
	PrimaryDocumentNumber string
}

// lookupAttribute versions the index: a change to what it covers is a new
// attribute, never a silent change of meaning.
const lookupAttribute = "identity_block.lookup.v1"

// LookupIndex computes the institution-scoped duplicate-detection index.
//
// Two institutions computing it over the same person get unrelated values:
// the keyring derives a per-institution key. That is what keeps it an internal
// index and not a correlation key (§7.2).
//
// Stand-in documents carry a subject token instead of a name and date of birth,
// so a stand-in block and a real one for the same person would not collide.
// That is acceptable for fixtures and is why the token is part of the input.
//
// A block onboarded by reuse has no document of its own: the relier never saw
// one, and the issuer's document number is not something it may hold. Its index
// is computed over the identifying claims it does have, with the document
// fields empty. **Two blocks of different origins for one person therefore do
// not collide** — the index is not comparable across origins, and the unique
// constraint will not catch that duplicate. `LINK_ONLY` is the path that avoids
// it, and the index's cross-origin definition is an open question for the
// design (recorded in the Sprint 1.7 plan).
func LookupIndex(keys *digest.Keyring, institutionID uuid.UUID, s LookupSubject) ([]byte, int, error) {
	if (s.PrimaryDocumentType == "") != (normaliseNumber(s.PrimaryDocumentNumber) == "") {
		return nil, 0, fmt.Errorf("%w: a primary document needs both its type and its number", ErrInvalidClaims)
	}
	if s.LegalName == "" && s.SubjectToken == "" {
		return nil, 0, fmt.Errorf("%w: the lookup index needs a legal name or a stand-in subject token", ErrInvalidClaims)
	}
	encoded, err := canonjson.Marshal(map[string]string{
		"legal_name":      normaliseName(s.LegalName),
		"date_of_birth":   s.DateOfBirth,
		"subject_token":   s.SubjectToken,
		"document_type":   s.PrimaryDocumentType,
		"document_number": normaliseNumber(s.PrimaryDocumentNumber),
	})
	if err != nil {
		return nil, 0, fmt.Errorf("identityblock: encode lookup subject: %w", err)
	}
	return keys.Index(institutionID.String(), lookupAttribute, encoded)
}

// Fingerprints are keyed, institution-scoped digests of each claim, recorded on
// a version so the next refresh can tell what changed without decrypting it.
type Fingerprints struct {
	Values     map[string]string
	KeyVersion int
}

// Fingerprint computes a claim set's fingerprints.
func Fingerprint(keys *digest.Keyring, institutionID uuid.UUID, c Claims) (Fingerprints, error) {
	c = c.Normalised()
	primary := c.primary()

	values := map[string]any{
		ClaimLegalName:    normaliseName(c.LegalName),
		ClaimDateOfBirth:  c.DateOfBirth,
		ClaimAddress:      normaliseName(c.Address),
		ClaimNationality:  strings.ToUpper(c.Nationality),
		ClaimSubjectToken: c.SubjectToken,
		// The primary document by what it is, not by record id: re-verifying the
		// same passport in a refresh is not a change of identity document.
		ClaimPrimaryOVD: []string{primary.DocumentType, primary.NumberMasked, primary.IssuingAuthority},
	}
	refs := [][]string{}
	for _, r := range c.OVDReferences {
		refs = append(refs, []string{r.DocumentType, r.NumberMasked, r.IssuingAuthority, r.ExpiresOn})
	}
	sort.Slice(refs, func(i, j int) bool { return strings.Join(refs[i], "|") < strings.Join(refs[j], "|") })
	values[ClaimOVDReferences] = refs

	out := Fingerprints{Values: map[string]string{}}
	for name, v := range values {
		// A claim the block does not hold has no fingerprint, rather than a
		// fingerprint of nothing: a block onboarded by reuse holds no documents,
		// and the next refresh must not read that as a document that changed.
		if s, ok := v.(string); ok && s == "" {
			continue
		}
		if list, ok := v.([][]string); ok && len(list) == 0 {
			continue
		}
		if list, ok := v.([]string); ok && strings.Join(list, "") == "" {
			continue
		}
		encoded, err := canonjson.Marshal(v)
		if err != nil {
			return Fingerprints{}, fmt.Errorf("identityblock: encode %s: %w", name, err)
		}
		sum, version, err := keys.Index(institutionID.String(), "identity_block.claim."+name, encoded)
		if err != nil {
			return Fingerprints{}, err
		}
		out.Values[name] = base64.RawURLEncoding.EncodeToString(sum)
		out.KeyVersion = version
	}
	return out, nil
}

// Diff reports which claims changed between two fingerprint sets, and whether
// any change is material. Fingerprints under different key versions cannot be
// compared, so everything counts as changed: a refresh never under-reports.
func Diff(previous, next Fingerprints) (changed []string, material bool) {
	names := map[string]bool{}
	for n := range previous.Values {
		names[n] = true
	}
	for n := range next.Values {
		names[n] = true
	}
	for n := range names {
		if previous.KeyVersion != next.KeyVersion || previous.Values[n] != next.Values[n] {
			changed = append(changed, n)
		}
	}
	sort.Strings(changed)
	for _, n := range changed {
		if slices.Contains(materialClaims, n) {
			material = true
		}
	}
	if changed == nil {
		changed = []string{}
	}
	return changed, material
}

// normaliseName folds compatibility forms, case, punctuation and spacing, so
// "Ms. Ananya  Rao" and "ANANYA RAO" differ only by the title they carry.
func normaliseName(s string) string {
	var b strings.Builder
	for _, r := range norm.NFKC.String(s) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(unicode.ToUpper(r))
		case unicode.IsSpace(r):
			b.WriteRune(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// normaliseNumber keeps letters and digits only, upper-cased.
func normaliseNumber(s string) string {
	var b strings.Builder
	for _, r := range norm.NFKC.String(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	return b.String()
}

func isDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}
