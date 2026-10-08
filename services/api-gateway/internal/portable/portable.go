// Package portable is the PortableCredential v1 format
// (docs/phase-1/04-credential-and-presentation.md §14.2): what an issuer signs
// and a relying party verifies.
//
// It is a contract, not a domain: the issuer builds these values, the isolated
// verifier parses them, and neither needs anything else from the other. So it
// imports nothing from the domain or the database.
//
// What is absent is as deliberate as what is present. A portable credential
// carries no score, tier, decision or internal reason code — no implicit global
// score (ADR-016) — and no subject reference, block id or session id, which
// would make it a cross-bank correlator. Claims appear only as salted
// commitments; a relier learns a value only when the holder discloses it.
package portable

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Schema names the payload layout new credentials are issued in; HeaderType is
// its signing header type.
//
// v2 (Phase 2B, ADR-027) commits to each document by the SHA-256 of exactly
// the bytes its issuer signed, so a relier holding the government-signed
// document can check the binding without any platform key, and may carry the
// identity block version's anchor commitment. v1 committed to a keyed digest
// only the platform could recompute; v1 credentials stay valid and readable.
const (
	SchemaV1   = "ukyc.portable-credential.v1"
	SchemaV2   = "ukyc.portable-credential.v2"
	Schema     = SchemaV2
	HeaderType = "PortableCredential"
	// SchemaVersion is provenance.credential_schema_version for Schema.
	SchemaVersion   = "2"
	SchemaVersionV1 = "1"
)

// KnownSchema reports whether a payload is a layout and version this code
// reads: each layout with its own version, never one with the other's.
func KnownSchema(p Payload) bool {
	switch p.Schema {
	case SchemaV1:
		return p.Provenance.CredentialSchemaVersion == SchemaVersionV1 && p.AnchorCommitment == ""
	case SchemaV2:
		return p.Provenance.CredentialSchemaVersion == SchemaVersion
	}
	return false
}

// SourceDocumentCommitted reports whether a payload's document commitments
// cover the SHA-256 of the issuer-signed source bytes (v2), and so can be
// checked against a government-signed document.
func SourceDocumentCommitted(p Payload) bool { return p.Schema == SchemaV2 }

// Evidence bases.
const (
	BasisDirect   = "DIRECT_VERIFICATION"
	BasisReliance = "RELIANCE"
)

// Assurance levels (§14.2): claims about method, not a risk score.
const (
	AL1 = "AL1"
	AL2 = "AL2"
	AL3 = "AL3"
)

// Payload is the signed content of a PortableCredential.
type Payload struct {
	Schema              string              `json:"schema"`
	CredentialID        string              `json:"credential_id"`
	CredentialLineageID string              `json:"credential_lineage_id"`
	Supersedes          string              `json:"supersedes,omitempty"`
	Environment         string              `json:"environment"`
	IssuedAt            string              `json:"issued_at"`
	ValidFrom           string              `json:"valid_from"`
	ValidUntil          string              `json:"valid_until"`
	EvidenceBasis       string              `json:"evidence_basis"`
	Assurance           Assurance           `json:"assurance"`
	VerificationSummary VerificationSummary `json:"verification_summary"`
	HolderBinding       *HolderBinding      `json:"holder_binding,omitempty"`
	Provenance          Provenance          `json:"provenance"`
	DocumentCommitments []string            `json:"document_commitments"`
	EvidenceCommitments []string            `json:"evidence_commitments"`
	// AnchorCommitment is the identity block version's digest (v2, Phase 2B
	// step 6): the uKYC anchor this credential was issued from.
	AnchorCommitment string    `json:"anchor_commitment,omitempty"`
	Status           StatusRef `json:"status"`
}

// Assurance is the overall level and each claim's.
type Assurance struct {
	OverallLevel string           `json:"overall_level"`
	Claims       []ClaimAssurance `json:"claims"`
}

// ClaimAssurance describes one claim: how it was verified, when, and the
// salted commitment to its value.
type ClaimAssurance struct {
	Name       string   `json:"name"`
	Level      string   `json:"level"`
	Methods    []string `json:"methods"`
	VerifiedAt string   `json:"verified_at"`
	Commitment string   `json:"commitment"`
}

// VerificationSummary is results and methods, never scores or distances.
type VerificationSummary struct {
	Document        DocumentSummary  `json:"document"`
	InitialLiveness *LivenessSummary `json:"initial_liveness,omitempty"`
	IdentityMatch   *MatchSummary    `json:"identity_match,omitempty"`
}

// DocumentSummary is the documents' result.
type DocumentSummary struct {
	Result          string   `json:"result"`
	OVDTypes        []string `json:"ovd_types"`
	ProviderClasses []string `json:"provider_classes"`
}

// LivenessSummary is the initial liveness result.
type LivenessSummary struct {
	Result        string `json:"result"`
	Context       string `json:"context"`
	ProviderClass string `json:"provider_class"`
	ObservedAt    string `json:"observed_at"`
}

// MatchSummary is the live-to-document match result.
type MatchSummary struct {
	Result        string `json:"result"`
	Method        string `json:"method"`
	ProviderClass string `json:"provider_class"`
}

// HolderBinding says how a relier's holder check is anchored.
type HolderBinding struct {
	Method              string `json:"method"`
	EnrolledAt          string `json:"enrolled_at"`
	ReferenceMaxAgeDays int    `json:"reference_max_age_days"`
	EnrollmentAssurance string `json:"enrollment_assurance"`
}

// Provenance names every version that shaped the issuance, so a relier's
// policy can refuse unvalidated ones.
type Provenance struct {
	CredentialSchemaVersion string   `json:"credential_schema_version"`
	PolicyVersion           string   `json:"policy_version"`
	ScoringEngineVersion    string   `json:"scoring_engine_version"`
	FeatureSchemaVersion    string   `json:"feature_schema_version"`
	ThresholdsVersion       string   `json:"thresholds_version"`
	ModelVersions           []string `json:"model_versions"`
}

// StatusRef is the credential's place in its issuer's status list.
type StatusRef struct {
	ListID string `json:"list_id"`
	Index  int    `json:"index"`
}

// ReceiptPayload is what the trust log signs for an issued credential
// (ctx ukyc/issuance-receipt/v1): that this digest was logged at this
// position. It says nothing about the content; Bank A's signature does.
// RegistryID binds the receipt to its trust domain, beyond §14.2's example:
// a receipt from one deployment's log cannot stand in another's.
type ReceiptPayload struct {
	RegistryID          string `json:"registry_id"`
	LogSeq              int64  `json:"log_seq"`
	CredentialDigest    string `json:"credential_digest"`
	IssuerInstitutionID string `json:"issuer_institution_id"`
	KeyID               string `json:"key_id"`
	LoggedAt            string `json:"logged_at"`
}

// ReceiptHeaderType is the receipt's signing header type.
const ReceiptHeaderType = "IssuanceReceipt"

// PresentationReceiptHeaderType is the presentation receipt's header type.
const PresentationReceiptHeaderType = "PresentationReceipt"

// PresentationReceiptPayload is what the platform signs when a transfer is
// authorized (ctx ukyc/presentation-receipt/v1, 04 §15.5): that this
// credential was presented to this audience, for this purpose, with this
// holder verification behind it.
//
// It is not an issuer signature and says nothing about whether the claims are
// true — Bank A's signature says that. It says that a relier may accept this
// presentation: a credential replayed to another institution carries no
// receipt for that institution. In Phase 1 the platform signs it; Phase 2
// replaces it with the holder's own device key over the same payload.
type PresentationReceiptPayload struct {
	PresentationID        string                `json:"presentation_id"`
	AudienceInstitutionID string                `json:"audience_institution_id"`
	RPNonceDigest         string                `json:"rp_nonce_digest"`
	PurposeCode           string                `json:"purpose_code"`
	CredentialDigest      string                `json:"credential_digest"`
	HolderVerification    HolderVerificationRef `json:"holder_verification"`
	ConsentID             string                `json:"consent_id"`
	DisclosedClaims       []string              `json:"disclosed_claims"`
	AuthorizedAt          string                `json:"authorized_at"`
	// DeviceBinding is present when the holder's own device approved this
	// presentation (P2.4). It is what lets a relier tell "the platform says
	// this happened" from "the holder's device said so", and the platform
	// cannot forge the second: it has never held the key.
	//
	// It is set once the holder channel can ask for a proof. Until then it is
	// absent rather than empty, so a relier reading a receipt is never shown a
	// binding that nothing stands behind.
	DeviceBinding *DeviceBinding `json:"device_binding,omitempty"`
}

// HolderBindingDeviceKey is the binding method a holder's own passkey gives
// (ADR-020). It sits beside ISSUER_ENROLLED_FACE_1TO1 rather than replacing
// it: OD-25 decided a device key adds to the holder check.
const HolderBindingDeviceKey = "HOLDER_DEVICE_KEY"

// DeviceBinding is what the receipt says about the holder's device key.
//
// It deliberately does not name the key. A key identifier shared between
// reliers would be a correlator across them, which is the thing the reliance
// design spends its effort avoiding; what a relier needs to know is that a
// holder-held key approved this presentation and that the device checked the
// person, not which key it was.
type DeviceBinding struct {
	Method string `json:"method"`
	// UserVerified says the device checked the person — a fingerprint, a face
	// or a PIN — rather than merely being present.
	UserVerified bool `json:"user_verified"`
	// BindingDigest is the digest the device signed over: the receipt's own
	// payload, so the signature cannot be moved to another presentation.
	BindingDigest string `json:"binding_digest"`
	AssertedAt    string `json:"asserted_at"`
}

// HolderVerificationRef is what the receipt says about the holder check: which
// capture, which evidence, and the result class. Never a score or a distance.
type HolderVerificationRef struct {
	CaptureID              string `json:"capture_id"`
	LivenessEvidenceDigest string `json:"liveness_evidence_digest"`
	MatchEvidenceDigest    string `json:"match_evidence_digest"`
	Result                 string `json:"result"`
}

// Status list encoding (08 §25.2).
const (
	StatusListHeaderType = "StatusList"
	StatusListEncoding   = "gzip+base64url"
	BitsPerEntry         = 2
	// MinStatusListSize is the herd: at least this many entries per list.
	MinStatusListSize = 131072
)

// Status values, two bits per entry.
const (
	StatusActive     = 0 // 00
	StatusSuspended  = 1 // 01
	StatusRevoked    = 2 // 10
	StatusSuperseded = 3 // 11
)

// StatusListPayload is an issuer's signed status list (ctx
// ukyc/status-list/v1): every entry of one list, so the index a relier
// checks is never revealed.
type StatusListPayload struct {
	ListID            string `json:"list_id"`
	ListVersion       int64  `json:"list_version"`
	BitsPerEntry      int    `json:"bits_per_entry"`
	Size              int    `json:"size"`
	Encoding          string `json:"encoding"`
	Bits              string `json:"bits"`
	PublishedAt       string `json:"published_at"`
	NextPublicationBy string `json:"next_publication_by"`
}

// Signed is a signing object and its detached signature, both base64url.
type Signed struct {
	// Signed is the exact JCS signing object that was signed.
	Signed json.RawMessage `json:"signed"`
	Sig    string          `json:"sig"`
}

// Envelope is a PortableCredential as transmitted: the issuer-signed object
// and its transparency receipt.
type Envelope struct {
	Signed  json.RawMessage `json:"signed"`
	Sig     string          `json:"sig"`
	Receipt Signed          `json:"receipt"`
}

// Strict decodes JSON into v, refusing fields v does not declare.
func Strict(raw []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("portable: trailing data")
	}
	return nil
}

// ParsePayload reads a payload strictly: an unknown field is refused, not
// ignored, so nothing unsigned-for can ride along.
func ParsePayload(raw []byte) (Payload, error) {
	var p Payload
	if err := Strict(raw, &p); err != nil {
		return Payload{}, fmt.Errorf("portable: payload: %w", err)
	}
	if !KnownSchema(p) {
		return Payload{}, fmt.Errorf("portable: schema %q version %q is not one this code reads", p.Schema,
			p.Provenance.CredentialSchemaVersion)
	}
	return p, nil
}

// Header types of the Phase 2B reuse artefacts (ADR-030).
const (
	ReleaseAuthorizationHeaderType = "ReleaseAuthorization"
	ReuseReceiptHeaderType         = "ReuseReceipt"
	ChangeReceiptHeaderType        = "ChangeReceipt"
)

// ReleaseAuthorizationPayload is uKYC asking an issuing institution to release
// one verification to a relier's one-time key. It names the key, never the
// relier, and binds the exact credential, document, anchor and scope; the nonce
// makes it single-use at the institution's store.
type ReleaseAuthorizationPayload struct {
	AuthorizationID  string   `json:"authorization_id"`
	RequestID        string   `json:"request_id"`
	CredentialID     string   `json:"credential_id"`
	CredentialDigest string   `json:"credential_digest"`
	DocumentDigest   string   `json:"document_digest"`
	AnchorCommitment string   `json:"anchor_commitment"`
	Claims           []string `json:"claims"`
	RecipientKey     string   `json:"recipient_key"`
	Nonce            string   `json:"nonce"`
	ExpiresAt        string   `json:"expires_at"`
}

// ReuseReceiptPayload is uKYC's signed account of a reuse: what it resolved,
// released and acted on, and the fresh presence it checked. A relier compares
// every field with what it holds.
type ReuseReceiptPayload struct {
	RequestID             string   `json:"request_id"`
	AudienceInstitutionID string   `json:"audience_institution_id"`
	IssuerInstitutionID   string   `json:"issuer_institution_id"`
	PurposeCode           string   `json:"purpose_code"`
	CredentialDigest      string   `json:"credential_digest"`
	AttestationDigest     string   `json:"attestation_digest"`
	AnchorCommitment      string   `json:"anchor_commitment"`
	DocumentDigest        string   `json:"document_digest"`
	ControlDocumentDigest string   `json:"control_document_digest"`
	ConsentArtefactDigest string   `json:"consent_artefact_digest"`
	NonceDigest           string   `json:"nonce_digest"`
	CaptureDigest         string   `json:"capture_digest"`
	Liveness              string   `json:"liveness"`
	FaceMatch             string   `json:"face_match"`
	PresenceProviderClass string   `json:"presence_provider_class"`
	ReleasedClaims        []string `json:"released_claims"`
	AuthorizationExpires  string   `json:"authorization_expires_at"`
	IssuedAt              string   `json:"issued_at"`
}

// ChangeReceiptPayload is uKYC's signed account of a change released to a
// relier (Phase 2B step 10): the credential it relied on, its successor in the
// same lineage, and what was released under the consent the relier holds. The
// relier compares every field with what it holds and what it opened.
type ChangeReceiptPayload struct {
	NoticeID                    string   `json:"notice_id"`
	AudienceInstitutionID       string   `json:"audience_institution_id"`
	IssuerInstitutionID         string   `json:"issuer_institution_id"`
	PurposeCode                 string   `json:"purpose_code"`
	PredecessorCredentialDigest string   `json:"predecessor_credential_digest"`
	CredentialDigest            string   `json:"credential_digest"`
	AttestationDigest           string   `json:"attestation_digest"`
	AnchorCommitment            string   `json:"anchor_commitment"`
	DocumentDigest              string   `json:"document_digest"`
	ConsentArtefactDigest       string   `json:"consent_artefact_digest"`
	NonceDigest                 string   `json:"nonce_digest"`
	ReleasedClaims              []string `json:"released_claims"`
	AuthorizationExpires        string   `json:"authorization_expires_at"`
	IssuedAt                    string   `json:"issued_at"`
}

// VerificationAttestationHeaderType is the attestation's header type.
const VerificationAttestationHeaderType = "VerificationAttestation"

// VerificationAttestationPayload is an institution's signed statement that it
// verified one exact government-signed document and the person it names: the
// document by its SHA-256, the government key that signed it, and the
// credential it issued on that verification.
type VerificationAttestationPayload struct {
	AttestationID       string `json:"attestation_id"`
	IssuerInstitutionID string `json:"issuer_institution_id"`
	VerificationID      string `json:"verification_id"`
	CredentialID        string `json:"credential_id"`
	CredentialDigest    string `json:"credential_digest"`
	DocumentDigest      string `json:"document_digest"`
	DocumentIssuerKeyID string `json:"document_issuer_key_id"`
	Result              string `json:"result"`
	AssuranceLevel      string `json:"assurance_level"`
	PolicyVersion       string `json:"policy_version"`
	VerifiedAt          string `json:"verified_at"`
	Environment         string `json:"environment"`
}
