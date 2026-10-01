package verifier

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
)

// What a relier checks about a delivery, beyond the credential itself (§15.10).
//
// Two questions the issuer's signature cannot answer. Was this presentation
// made to me, about this credential, with the holder present? — the platform's
// presentation receipt says so, under a key the registry certifies for nothing
// else. And are these the values the issuer committed to? — each disclosure
// opens the issuer's own commitment, or it is not the issuer's claim.
//
// Both live here, in the isolated verifier, because both are the relier's to
// check and neither may need anything of the platform's but bytes: the gateway
// runs them for its own reliers, and trustctl runs the same code from outside.

// Reasons an update is not the successor of what a relier holds (18 §G.3).
// There is no presentation receipt behind an update, so these are what tells a
// relier that the credential it was handed is its own customer's next one.
const (
	ReasonNotTheSuccessor = "NOT_THE_SUCCESSOR"
	ReasonNoPredecessor   = "SUPERSEDES_NOTHING"
	ReasonNotLater        = "NOT_LATER_IN_LINEAGE"
)

// Reason codes for a presentation receipt. They are distinct from the issuance
// receipt's above: a relier that cannot tell which receipt it was told about
// cannot act on either.
const (
	ReasonPresentationMissing           = "PRESENTATION_RECEIPT_MISSING"
	ReasonPresentationMalformed         = "PRESENTATION_RECEIPT_MALFORMED"
	ReasonPresentationNotAReceipt       = "PRESENTATION_RECEIPT_WRONG_TYPE"
	ReasonPresentationKeyNotCertified   = "PRESENTATION_KEY_NOT_CERTIFIED"
	ReasonPresentationSigMalformed      = "PRESENTATION_SIGNATURE_MALFORMED"
	ReasonPresentationSigInvalid        = "PRESENTATION_SIGNATURE_INVALID"
	ReasonPresentationOtherAudience     = "PRESENTATION_FOR_ANOTHER_AUDIENCE"
	ReasonPresentationOtherPresentation = "PRESENTATION_FOR_ANOTHER_PRESENTATION"
	ReasonPresentationOtherCredential   = "PRESENTATION_FOR_ANOTHER_CREDENTIAL"
	ReasonPresentationHolderNotVerified = "PRESENTATION_HOLDER_NOT_VERIFIED"
)

// Presentation is the receipt to check and what it must say.
type Presentation struct {
	// Signed and Sig are the receipt exactly as it was signed.
	Signed []byte
	Sig    []byte
	// Audience is this institution: the receipt must name it and no other.
	Audience string
	// PresentationID is the presentation the relier asked about.
	PresentationID string
	// Credential is the issuer-signed credential the receipt must be about.
	Credential []byte
}

// PresentationReceipt checks the platform's statement about one presentation:
// its signature under a certified presentation_binding key at this snapshot,
// its audience, the presentation it names, the credential it is about, and that
// the holder was verified. It returns the payload and the reasons it is not
// acceptable; no reasons means it is.
func PresentationReceipt(p Presentation, snap snapshot.Snapshot) (portable.PresentationReceiptPayload, []string) {
	var payload portable.PresentationReceiptPayload
	if len(p.Signed) == 0 {
		return payload, []string{ReasonPresentationMissing}
	}
	var obj signing.Object
	if err := json.Unmarshal(p.Signed, &obj); err != nil {
		return payload, []string{ReasonPresentationMalformed}
	}
	if obj.Ctx != signing.CtxPresentationReceipt || obj.Hdr.Typ != portable.PresentationReceiptHeaderType {
		return payload, []string{ReasonPresentationNotAReceipt}
	}
	// The key must be the one the root certified for presentation binding, at
	// the checkpoint this snapshot is of.
	public, ok := snap.PlatformKeyAt(string(signing.PurposePresentationBinding), obj.Hdr.KeyID, snap.Checkpoint.TreeSize)
	if !ok {
		return payload, []string{ReasonPresentationKeyNotCertified}
	}
	if len(p.Sig) == 0 {
		return payload, []string{ReasonPresentationSigMalformed}
	}
	if _, err := signing.Verify(signing.Key{KeyID: obj.Hdr.KeyID, Purpose: signing.PurposePresentationBinding,
		Algorithm: signing.Ed25519, Public: public}, signing.CtxPresentationReceipt, p.Signed, p.Sig); err != nil {
		return payload, []string{ReasonPresentationSigInvalid}
	}
	if err := json.Unmarshal(obj.Payload, &payload); err != nil {
		return payload, []string{ReasonPresentationMalformed}
	}

	var reasons []string
	if payload.AudienceInstitutionID != p.Audience {
		reasons = append(reasons, ReasonPresentationOtherAudience)
	}
	if payload.PresentationID != p.PresentationID {
		reasons = append(reasons, ReasonPresentationOtherPresentation)
	}
	sum := sha256.Sum256(p.Credential)
	if payload.CredentialDigest != base64.RawURLEncoding.EncodeToString(sum[:]) {
		reasons = append(reasons, ReasonPresentationOtherCredential)
	}
	if payload.HolderVerification.Result != "PASS" {
		reasons = append(reasons, ReasonPresentationHolderNotVerified)
	}
	return payload, reasons
}

// Reason codes for a disclosed claim, each naming the claim it is about.
const (
	ReasonClaimSaltInvalid  = "CLAIM_SALT_INVALID"
	ReasonClaimNotCommitted = "CLAIM_NOT_COMMITTED"
	ReasonClaimDoesNotOpen  = "CLAIM_DOES_NOT_OPEN"
)

// Disclosure is one claim as it was delivered: its value and the salt the
// issuer committed with.
type Disclosure struct {
	Name  string
	Value string
	Salt  string
}

// OpenDisclosures checks every disclosed claim against the issuer's own
// commitment in the credential. It returns how many opened and, for each one
// that did not, a reason naming the claim.
//
// A claim the credential does not commit to is refused rather than ignored: a
// value nobody signed is not evidence, whoever handed it over.
func OpenDisclosures(payload *portable.Payload, claims []Disclosure) (int, []string) {
	if payload == nil {
		return 0, []string{ReasonClaimNotCommitted}
	}
	committed := map[string][]byte{}
	for _, a := range payload.Assurance.Claims {
		digest, err := base64.RawURLEncoding.DecodeString(a.Commitment)
		if err != nil {
			continue
		}
		committed[a.Name] = digest
	}

	opened, reasons := 0, []string(nil)
	for _, c := range claims {
		salt, err := commit.DecodeSalt(c.Salt)
		if err != nil {
			reasons = append(reasons, ReasonClaimSaltInvalid+":"+c.Name)
			continue
		}
		digest, ok := committed[c.Name]
		if !ok {
			reasons = append(reasons, ReasonClaimNotCommitted+":"+c.Name)
			continue
		}
		if err := commit.Verify(commit.Commitment{Name: c.Name, Digest: digest},
			commit.Disclosure{Name: c.Name, Value: c.Value, Salt: salt}); err != nil {
			reasons = append(reasons, ReasonClaimDoesNotOpen+":"+c.Name)
			continue
		}
		opened++
	}
	return opened, reasons
}
