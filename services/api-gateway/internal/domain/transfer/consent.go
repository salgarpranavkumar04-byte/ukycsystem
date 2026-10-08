package transfer

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/canonjson"

	"ukyc/services/api-gateway/internal/domain/consent"
)

// The consent artefact and the platform's catalogues
// (docs/phase-1/08-consent-authorization-revocation.md §23.3, §23.4).
//
// The text a holder reads is the platform's, rendered from its own catalogue:
// a relier cannot show one thing and record another (binding guarantee B1).
// The artefact names the provider, the recipient, the purpose, the exact
// claims and the validity, and its digest binds the capture that follows.

// ConsentTemplateVersion is the version of the text below.
const ConsentTemplateVersion = "consent-template-v1"

// ConsentLocale is the only locale Phase 1 renders.
const ConsentLocale = "en"

// Consent artefact constants (§23.3).
const (
	artefactVersion   = 1
	consentType       = "TRANSFER_DISCLOSURE"
	actionMaterialize = "MATERIALIZE_CLAIMS"
	actionLinkOnly    = "LINK_ONLY"
	frequencyOneTime  = "ONE_TIME"
	// frequencyOnUpdate is the standing permission's frequency: not a schedule,
	// but "again whenever what was verified changes".
	frequencyOnUpdate = "ON_UPDATE"
	capturedVia       = "PLATFORM_HOLDER_PAGE"
	// retentionRef names the recipient's declared retention basis. Phase 1 has
	// one catalogue entry; a per-recipient statement requires legal review.
	retentionRef = "retention/recipient-default/v1"
)

// purposeText is what each purpose code means, in plain words.
var purposeText = map[string]string{
	"ACCOUNT_OPENING":            "to open an account for you",
	"LOAN_ORIGINATION":           "to consider you for a loan",
	"INSURANCE_ONBOARDING":       "to set up an insurance policy for you",
	"LINK_EXISTING_RELATIONSHIP": "to connect the account you already hold with them",
}

// claimText names each claim as a person would say it.
var claimText = map[string]string{
	"legal_name":    "your name",
	"date_of_birth": "your date of birth",
	"address":       "your address",
	"nationality":   "your nationality",
	"subject_token": "your development test reference",
}

// SubjectBinding ties the artefact to this transfer and this holder. The
// person is proven by holder verification, never by an identifier (§23.3).
type SubjectBinding struct {
	TransferSessionID string `json:"transfer_session_id"`
	HolderSessionID   string `json:"holder_session_id"`
}

// Resource is the credential the consent is about.
type Resource struct {
	CredentialLineageID string `json:"credential_lineage_id"`
	CredentialID        string `json:"credential_id"`
	IssuerInstitutionID string `json:"issuer_institution_id"`
}

// ConsentScope is what would be disclosed.
type ConsentScope struct {
	Claims  []string `json:"claims"`
	Derived []string `json:"derived"`
}

// PolicyReference names the texts and policies in force.
type PolicyReference struct {
	ConsentTemplateVersion string `json:"consent_template_version"`
	RPPolicyVersion        string `json:"rp_policy_version"`
}

// Artefact is the consent artefact of §23.3, exactly as it is stored, digested
// and shown.
type Artefact struct {
	ArtefactVersion                int             `json:"artefact_version"`
	ConsentType                    string          `json:"consent_type"`
	SubjectBinding                 SubjectBinding  `json:"subject_binding"`
	RequesterInstitutionID         string          `json:"requester_institution_id"`
	RecipientInstitutionID         string          `json:"recipient_institution_id"`
	DataProviderInstitutionID      string          `json:"data_provider_institution_id"`
	PurposeCode                    string          `json:"purpose_code"`
	PurposeTextRef                 string          `json:"purpose_text_ref"`
	Resource                       Resource        `json:"resource"`
	Scope                          ConsentScope    `json:"scope"`
	Action                         string          `json:"action"`
	Frequency                      string          `json:"frequency"`
	ValidFrom                      string          `json:"valid_from"`
	ValidUntil                     string          `json:"valid_until"`
	RecipientRetentionStatementRef string          `json:"recipient_retention_statement_ref"`
	PolicyReference                PolicyReference `json:"policy_reference"`
	RenderedTextDigest             string          `json:"rendered_text_digest"`
	Locale                         string          `json:"locale"`
	CapturedVia                    string          `json:"captured_via"`
	RPNonceDigest                  string          `json:"rp_nonce_digest"`
}

// Canonical is the artefact as bytes: JCS, so its digest is stable.
func (a Artefact) Canonical() ([]byte, error) {
	raw, err := canonjson.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("transfer: canonicalise the consent artefact: %w", err)
	}
	return raw, nil
}

// Digest is the SHA-256 of the canonical artefact, which the capture
// challenge embeds (§17.1, control C5).
func (a Artefact) Digest() ([]byte, error) {
	raw, err := a.Canonical()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// RenderConsent renders the exact words the holder is shown, from the
// platform's catalogue and the artefact's own fields. Nothing here comes from
// the relier but the names the registry holds.
func RenderConsent(a Artefact, recipientName, providerName string) string {
	if a.ConsentType == string(consent.TypeUpdateDelivery) {
		return renderStanding(a, recipientName, providerName)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s asks to receive information about you that %s has already verified, %s.\n",
		recipientName, providerName, purposeText[a.PurposeCode])
	if a.Action == actionLinkOnly {
		b.WriteString("No details about you will be sent. They will only be told that the check was passed.\n")
	} else {
		b.WriteString("They would receive:\n")
		for _, c := range a.Scope.Claims {
			name, ok := claimText[c]
			if !ok {
				name = c
			}
			fmt.Fprintf(&b, "  - %s\n", name)
		}
	}
	b.WriteString("They will also be told that you were checked as the person this belongs to, and how strongly that was checked.\n")
	fmt.Fprintf(&b, "This permission is for this one time, and ends at %s.\n", a.ValidUntil)
	fmt.Fprintf(&b, "%s is not told that you did this.\n", providerName)
	b.WriteString("You can say no, and nothing will be sent.\n")
	return b.String()
}

// renderStanding is the standing permission's own page. It is a separate
// question from the disclosure, in the holder's own words, because it permits
// something different: not this one disclosure, but the next one and the one
// after, without the holder being asked again.
func renderStanding(a Artefact, recipientName, providerName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "If what %s has verified about you changes, %s may be sent the updated information, %s.\n",
		providerName, recipientName, purposeText[a.PurposeCode])
	b.WriteString("That would be the same information you are agreeing to send now:\n")
	for _, c := range a.Scope.Claims {
		name, ok := claimText[c]
		if !ok {
			name = c
		}
		fmt.Fprintf(&b, "  - %s\n", name)
	}
	b.WriteString("You would not be asked again each time, so this is a permission that stands.\n")
	fmt.Fprintf(&b, "It ends at %s, and you can withdraw it before then.\n", a.ValidUntil)
	fmt.Fprintf(&b, "%s is not told when this happens.\n", providerName)
	b.WriteString("You can say no to this and still send the information once.\n")
	return b.String()
}

// StandingArtefact derives the standing permission's artefact from the
// disclosure the holder is being shown: the same recipient, purpose and claims,
// a frequency of its own, and its own expiry.
func StandingArtefact(disclosure Artefact, recipientName, providerName, validUntil string) (Artefact, string, error) {
	a := disclosure
	a.ConsentType = string(consent.TypeUpdateDelivery)
	a.Frequency = frequencyOnUpdate
	a.ValidUntil = validUntil
	a.PurposeTextRef = "purpose/" + a.PurposeCode + "/standing/" + ConsentTemplateVersion
	a.RenderedTextDigest = ""
	text := renderStanding(a, recipientName, providerName)
	sum := sha256.Sum256([]byte(text))
	a.RenderedTextDigest = base64.RawURLEncoding.EncodeToString(sum[:])
	if a.Action == actionLinkOnly || len(a.Scope.Claims) == 0 {
		// Nothing would be delivered, so there is nothing to stand for.
		return Artefact{}, "", fmt.Errorf("transfer: a standing permission needs claims to deliver")
	}
	return a, text, nil
}

// NewArtefact builds the artefact for a validated transfer, with its rendered
// text digested into it.
func NewArtefact(in ArtefactInput) (Artefact, string, error) {
	action := actionMaterialize
	if in.LinkOnly {
		action = actionLinkOnly
	}
	claims := in.Claims
	if claims == nil {
		claims = []string{}
	}
	a := Artefact{
		ArtefactVersion: artefactVersion, ConsentType: consentType,
		SubjectBinding:            SubjectBinding{TransferSessionID: in.TransferID, HolderSessionID: in.HolderSessionID},
		RequesterInstitutionID:    in.RecipientInstitutionID,
		RecipientInstitutionID:    in.RecipientInstitutionID,
		DataProviderInstitutionID: in.ProviderInstitutionID,
		PurposeCode:               in.Purpose,
		PurposeTextRef:            "purpose/" + in.Purpose + "/" + ConsentTemplateVersion,
		Resource:                  Resource{CredentialLineageID: in.LineageID, CredentialID: in.CredentialID, IssuerInstitutionID: in.ProviderInstitutionID},
		Scope:                     ConsentScope{Claims: claims, Derived: []string{"HOLDER_VERIFICATION_RESULT", "ASSURANCE_METADATA"}},
		Action:                    action, Frequency: frequencyOneTime,
		ValidFrom: in.ValidFrom, ValidUntil: in.ValidUntil,
		RecipientRetentionStatementRef: retentionRef,
		PolicyReference:                PolicyReference{ConsentTemplateVersion: ConsentTemplateVersion, RPPolicyVersion: in.RPPolicyVersion},
		Locale:                         ConsentLocale, CapturedVia: capturedVia, RPNonceDigest: in.RPNonceDigest,
	}
	text := RenderConsent(a, in.RecipientName, in.ProviderName)
	sum := sha256.Sum256([]byte(text))
	a.RenderedTextDigest = base64.RawURLEncoding.EncodeToString(sum[:])
	return a, text, nil
}

// ArtefactInput is what a validated transfer knows when its consent is drafted.
type ArtefactInput struct {
	TransferID             string
	HolderSessionID        string
	RecipientInstitutionID string
	RecipientName          string
	ProviderInstitutionID  string
	ProviderName           string
	Purpose                string
	Claims                 []string
	LinkOnly               bool
	CredentialID           string
	LineageID              string
	ValidFrom              string
	ValidUntil             string
	RPPolicyVersion        string
	RPNonceDigest          string
}
