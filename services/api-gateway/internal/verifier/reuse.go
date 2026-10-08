package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/cloudflare/circl/kem"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
)

// A relier's check of a reuse (Phase 2B, ADR-030).
//
// Everything here runs on the relier's side, on what the relier holds — the
// package the issuing institution sealed to its one-time key, uKYC's reuse
// receipt, the fresh government document it pulled, its consent, nonce and
// capture, its own presence result, the issuer's status list — and a registry
// snapshot. Nothing is taken on uKYC's word. Every check must pass:
//
//	1 government signature   on the exact document the issuer verified
//	2 issuer's attestation   signed by the issuer's registered key, binding
//	                         that document's digest and the credential
//	3 exact document         SHA-256 of the received document equals the
//	                         attestation's, the credential commitment's and
//	                         the receipt's digest
//	4 issuer's credential    signature and registry receipt
//	5 claims                 each released value opens its commitment
//	6 uKYC anchor            the credential's anchor commitment equals the
//	                         one in uKYC's authenticated receipt
//	7 status                 the issuer's anchored status list says ACTIVE,
//	                         and the credential is within its validity
//	8 presence now           the relier's own liveness and face match passed,
//	                         and uKYC's receipt binds the same capture
//	+ subject continuity     the fresh document and the reused one name the
//	                         same government subject
//	+ receipt and replay     uKYC's receipt verifies under its root-certified
//	                         key and names this request, audience, consent,
//	                         nonce and expiry

// Reasons for the reuse checks: the Phase 2B failure codes. The issuing
// institution is "the issuer" here, whoever it is (Apex in the demo).
const (
	ReasonPackageUnopenable     = "PACKAGE_UNOPENABLE"
	ReasonCredentialInvalid     = "CREDENTIAL_SIGNATURE_INVALID"
	ReasonAttestationInvalid    = "ISSUER_ATTESTATION_SIGNATURE_INVALID"
	ReasonDocumentDigestBad     = "DOCUMENT_DIGEST_MISMATCH"
	ReasonSubjectDiscontinuous  = "IDENTITY_NOT_RESOLVED"
	ReasonReuseAnchorMissing    = "ANCHOR_MISMATCH"
	ReasonReuseStatus           = "CREDENTIAL_NOT_ACTIVE"
	ReasonReuseRevoked          = "CREDENTIAL_REVOKED"
	ReasonReuseCredExpired      = "CREDENTIAL_EXPIRED"
	ReasonReuseReceiptBad       = "RECEIPT_SIGNATURE_INVALID"
	ReasonReuseMismatch         = "RECEIPT_MISMATCH"
	ReasonWrongAudience         = "WRONG_AUDIENCE"
	ReasonWrongNonce            = "WRONG_NONCE"
	ReasonConsentInvalid        = "CONSENT_INVALID"
	ReasonReuseExpired          = "AUTHORIZATION_EXPIRED"
	ReasonLivenessFailed        = "LIVENESS_FAILED"
	ReasonPresenceFailed        = "FACE_DOCUMENT_MISMATCH"
	ReasonControlDocumentFailed = "CONTROL_DOCUMENT_INVALID"
)

// Presence is the relier's own presence result for its fresh capture.
type Presence struct {
	Liveness  string
	FaceMatch string
}

// ReuseInput is what the relier holds.
type ReuseInput struct {
	AudienceInstitutionID string
	// ControlDocument is the government-signed document the relier pulled
	// itself, with the person's consent, to prove control now.
	ControlDocument SourceDocument
	ConsentArtefact []byte
	Nonce           []byte
	CaptureDigest   []byte
	Presence        Presence
	OneTimeKey      kem.PrivateKey
	Package         hpke.Package
	Binding         hpke.Binding
	ReceiptSigned   []byte
	ReceiptSig      []byte
	// StatusListSigned and StatusListSig are the issuer's status list, fetched
	// by the relier from the anonymous status-list endpoint.
	StatusListSigned []byte
	StatusListSig    []byte
}

// ReuseResult is the outcome: the released claims, verified, or reasons.
type ReuseResult struct {
	Accepted          bool
	ReasonCodes       []string
	Claims            map[string]string
	IssuerInstitution string
	// Document is the exact government-signed document the issuer verified,
	// now the relier's to keep.
	Document         SourceDocument
	CredentialResult Result
}

type heldSigned struct {
	SignedBytes []byte `json:"signed_bytes"`
	Signature   []byte `json:"signature"`
	Receipt     struct {
		SignedBytes string `json:"signed_bytes"`
		Sig         string `json:"sig"`
	} `json:"receipt"`
}

type heldDocument struct {
	SignedBytes []byte `json:"signed_bytes"`
	Signature   []byte `json:"signature"`
	KeyID       string `json:"key_id"`
}

type releasedOpenings struct {
	Claims []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
		Salt  string `json:"salt"`
	} `json:"claims"`
	Documents []struct {
		Salt   string `json:"salt"`
		Digest string `json:"digest"`
	} `json:"documents"`
}

// VerifyReuse checks a reuse end to end on the relier's side.
func (v *Verifier) VerifyReuse(in ReuseInput, snap snapshot.Snapshot) ReuseResult {
	out := ReuseResult{Claims: map[string]string{}}
	fail := func(reasons ...string) ReuseResult {
		out.Accepted, out.ReasonCodes, out.Claims = false, append(out.ReasonCodes, reasons...), map[string]string{}
		return out
	}
	b64 := base64.RawURLEncoding.EncodeToString

	plain, err := hpke.Open(in.OneTimeKey, in.Package, institution.RecipientLabel, in.Binding.PresentationID, in.Binding)
	if err != nil {
		return fail(ReasonPackageUnopenable)
	}
	var (
		rel      institution.Released
		cred     heldSigned
		att      heldSigned
		doc      heldDocument
		openings releasedOpenings
	)
	if json.Unmarshal(plain, &rel) != nil || json.Unmarshal(rel.Credential, &cred) != nil ||
		json.Unmarshal(rel.Attestation, &att) != nil || json.Unmarshal(rel.SourceDocument, &doc) != nil ||
		json.Unmarshal(rel.Openings, &openings) != nil {
		return fail(ReasonPackageUnopenable)
	}
	reused := SourceDocument(doc)
	out.Document = reused
	docDigest := reused.Digest()

	// 4 — the issuer's credential and its registry receipt.
	receiptSigned, err1 := base64.RawURLEncoding.DecodeString(cred.Receipt.SignedBytes)
	receiptSig, err2 := base64.RawURLEncoding.DecodeString(cred.Receipt.Sig)
	if err1 != nil || err2 != nil {
		return fail(ReasonCredentialInvalid)
	}
	cr := v.Verify(Envelope{Signed: cred.SignedBytes, Sig: cred.Signature, ReceiptSigned: receiptSigned,
		ReceiptSig: receiptSig}, snap)
	out.CredentialResult, out.IssuerInstitution = cr, cr.IssuerInstitution
	if cr.Verdict != Valid || cr.Payload == nil {
		return fail(append([]string{ReasonCredentialInvalid}, cr.ReasonCodes...)...)
	}

	// 1 — the government's signature on the exact document the issuer
	// verified, under the trust list as it stood at the credential's receipt.
	if reason, ok := v.VerifySourceDocument(reused, snap, cr.ReceiptLogSeq); !ok {
		return fail(reason)
	}

	// 2 — the issuer's attestation, under the same registered key as its
	// credential, binding this document and this credential.
	k, ok := snap.Keys[cr.KeyID]
	if !ok {
		return fail(ReasonAttestationInvalid)
	}
	obj, err := signing.Verify(signing.Key{KeyID: k.KeyID, Purpose: signing.Purpose(k.Purpose), Algorithm: signing.Ed25519,
		Public: k.Public}, signing.CtxVerificationAttestation, att.SignedBytes, att.Signature)
	if err != nil || obj.Hdr.IssuerInstitutionID != cr.IssuerInstitution {
		return fail(ReasonAttestationInvalid)
	}
	var ap portable.VerificationAttestationPayload
	credDigest := sha256.Sum256(cred.SignedBytes)
	if portable.Strict(obj.Payload, &ap) != nil || ap.Result != "VERIFIED" ||
		ap.IssuerInstitutionID != cr.IssuerInstitution || ap.CredentialID != cr.Payload.CredentialID ||
		ap.CredentialDigest != b64(credDigest[:]) || ap.DocumentIssuerKeyID != reused.KeyID {
		return fail(ReasonAttestationInvalid)
	}

	// 3 — the exact document: the attestation's digest, and the credential's
	// commitment opened over the same bytes.
	if ap.DocumentDigest != b64(docDigest) {
		return fail(ReasonDocumentDigestBad)
	}
	bound := false
	for _, d := range openings.Documents {
		if got, err := base64.RawURLEncoding.DecodeString(d.Digest); err == nil && bytes.Equal(got, docDigest) {
			if _, ok := CheckDocumentCommitment(cr.Payload, reused, DocumentOpening{Salt: d.Salt}); ok {
				bound = true
			}
		}
	}
	if !bound {
		return fail(ReasonSourceCommitmentNotOpen)
	}

	// Subject continuity — the fresh document proves control now, and names
	// the same government subject as the document the issuer verified.
	if reason, ok := v.VerifySourceDocument(in.ControlDocument, snap, snap.Checkpoint.TreeSize); !ok {
		return fail(ReasonControlDocumentFailed, reason)
	}
	if s1, s2 := subjectOf(reused.SignedBytes), subjectOf(in.ControlDocument.SignedBytes); s1 == "" || s1 != s2 {
		return fail(ReasonSubjectDiscontinuous)
	}

	// 5 — each released value opens the issuer's commitment.
	var disclosed []Disclosure
	for _, c := range openings.Claims {
		disclosed = append(disclosed, Disclosure{Name: c.Name, Value: c.Value, Salt: c.Salt})
	}
	if opened, reasons := OpenDisclosures(cr.Payload, disclosed); opened != len(disclosed) || len(reasons) > 0 || opened == 0 {
		return fail(append([]string{ReasonClaimNotCommitted}, reasons...)...)
	}

	// 7 — status and validity.
	st := v.Status(*cr.Payload, cr.IssuerInstitution, in.StatusListSigned, in.StatusListSig, snap)
	switch {
	case st.Verdict == Valid && st.Status == StatusRevoked:
		return fail(ReasonReuseRevoked)
	case st.Verdict != Valid || st.Status != StatusActive:
		return fail(append([]string{ReasonReuseStatus}, st.ReasonCodes...)...)
	}
	if reason, err := v.Validity(*cr.Payload); err != nil {
		return fail(ReasonReuseCredExpired, reason)
	}

	// The receipt — uKYC's own key, and every field equal to what the relier
	// holds.
	robj, ok := verifyPlatformObject(snap, signing.PurposePresentationBinding, signing.CtxReuseReceipt,
		in.ReceiptSigned, in.ReceiptSig, snap.Checkpoint.TreeSize)
	if !ok {
		return fail(ReasonReuseReceiptBad)
	}
	var rr portable.ReuseReceiptPayload
	if portable.Strict(robj.Payload, &rr) != nil {
		return fail(ReasonReuseReceiptBad)
	}
	attDigest := sha256.Sum256(att.SignedBytes)
	consent := sha256.Sum256(in.ConsentArtefact)
	nonce := sha256.Sum256(in.Nonce)
	controlDigest := in.ControlDocument.Digest()
	switch {
	case rr.AudienceInstitutionID != in.AudienceInstitutionID:
		return fail(ReasonWrongAudience)
	case rr.NonceDigest != b64(nonce[:]):
		return fail(ReasonWrongNonce)
	case rr.ConsentArtefactDigest != b64(consent[:]):
		return fail(ReasonConsentInvalid)
	}
	if rr.RequestID != in.Binding.PresentationID || rr.IssuerInstitutionID != cr.IssuerInstitution || rr.CredentialDigest != b64(credDigest[:]) ||
		rr.AttestationDigest != b64(attDigest[:]) || rr.DocumentDigest != b64(docDigest) ||
		rr.ControlDocumentDigest != b64(controlDigest) || rr.ConsentArtefactDigest != b64(consent[:]) ||
		rr.NonceDigest != b64(nonce[:]) || rr.CaptureDigest != b64(in.CaptureDigest) {
		return fail(ReasonReuseMismatch)
	}
	if expires, err := time.Parse(time.RFC3339, rr.AuthorizationExpires); err != nil || v.cfg.Now().After(expires.Add(v.cfg.Tolerance)) {
		return fail(ReasonReuseExpired)
	}

	// 6 — the uKYC anchor.
	if cr.Payload.AnchorCommitment == "" || rr.AnchorCommitment != cr.Payload.AnchorCommitment {
		return fail(ReasonReuseAnchorMissing)
	}

	// 8 — presence now: the relier's own result, and uKYC's for the same
	// capture.
	if in.Presence.Liveness != "PASS" || rr.Liveness != "PASS" {
		return fail(ReasonLivenessFailed)
	}
	if in.Presence.FaceMatch != "PASS" || rr.FaceMatch != "PASS" {
		return fail(ReasonPresenceFailed)
	}

	for _, d := range disclosed {
		out.Claims[d.Name] = d.Value
	}
	out.Accepted = true
	return out
}

// subjectOf reads the government subject identifier from a signed document.
func subjectOf(signed []byte) string {
	var obj struct {
		Payload struct {
			SubjectToken string `json:"subject_token"`
		} `json:"payload"`
	}
	if json.Unmarshal(signed, &obj) != nil {
		return ""
	}
	return obj.Payload.SubjectToken
}

// verifyPlatformObject checks a signing object under a root-certified platform
// key of a purpose, as the snapshot holds it at a position.
func verifyPlatformObject(snap snapshot.Snapshot, purpose signing.Purpose, ctx signing.Context, signed, sig []byte,
	atSeq int64) (signing.Object, bool) {
	var hdr struct {
		Hdr struct {
			KeyID string `json:"key_id"`
		} `json:"hdr"`
	}
	if json.Unmarshal(signed, &hdr) != nil {
		return signing.Object{}, false
	}
	public, ok := snap.PlatformKeyAt(string(purpose), hdr.Hdr.KeyID, atSeq)
	if !ok {
		return signing.Object{}, false
	}
	obj, err := signing.Verify(signing.Key{KeyID: hdr.Hdr.KeyID, Purpose: purpose, Algorithm: signing.Ed25519,
		Public: public}, ctx, signed, sig)
	return obj, err == nil
}
