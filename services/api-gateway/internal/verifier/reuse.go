package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"github.com/cloudflare/circl/kem"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/institution"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
)

// A relier's check of a reuse (Phase 2B, ADR-030).
//
// Everything here runs on the relier's side, on what the relier holds: the
// government-signed document it pulled, the consent it captured, the package
// the issuing institution sealed to its one-time key, uKYC's reuse receipt,
// and a registry snapshot. It accepts only if every link holds:
//
//	government signature  — VerifySourceDocument, at the credential's receipt
//	issuer's signature    — Verify: the credential and its registry receipt
//	binding               — the credential commits to this exact document
//	claims                — each released value opens its commitment
//	anchor and consent    — uKYC's receipt, under its root-certified key, names
//	                        this credential, its anchor, this document and
//	                        this consent

// Reasons for the reuse checks.
const (
	ReasonPackageUnopenable  = "REUSE_PACKAGE_UNOPENABLE"
	ReasonReuseReceiptBad    = "REUSE_RECEIPT_INVALID"
	ReasonReuseAnchorMissing = "REUSE_ANCHOR_MISMATCH"
	ReasonReuseMismatch      = "REUSE_RECEIPT_MISMATCH"
	ReasonCredentialInvalid  = "REUSE_CREDENTIAL_INVALID"
)

// ReuseInput is what the relier holds.
type ReuseInput struct {
	AudienceInstitutionID string
	Document              SourceDocument
	ConsentArtefact       []byte
	OneTimeKey            kem.PrivateKey
	Package               hpke.Package
	Binding               hpke.Binding
	ReceiptSigned         []byte
	ReceiptSig            []byte
}

// ReuseResult is the outcome: every claim released and verified, or reasons.
type ReuseResult struct {
	Accepted          bool
	ReasonCodes       []string
	Claims            map[string]string
	IssuerInstitution string
	CredentialResult  Result
}

// heldCredential is a credential as its issuer holds and releases it.
type heldCredential struct {
	SignedBytes []byte `json:"signed_bytes"`
	Signature   []byte `json:"signature"`
	Receipt     struct {
		SignedBytes string `json:"signed_bytes"`
		Sig         string `json:"sig"`
	} `json:"receipt"`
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
	fail := func(reason string) ReuseResult {
		out.Accepted, out.ReasonCodes = false, append(out.ReasonCodes, reason)
		return out
	}

	plain, err := hpke.Open(in.OneTimeKey, in.Package, institution.RecipientLabel, in.Binding.PresentationID, in.Binding)
	if err != nil {
		return fail(ReasonPackageUnopenable)
	}
	var rel institution.Released
	var held heldCredential
	var openings releasedOpenings
	if json.Unmarshal(plain, &rel) != nil || json.Unmarshal(rel.Credential, &held) != nil ||
		json.Unmarshal(rel.Openings, &openings) != nil {
		return fail(ReasonPackageUnopenable)
	}
	receiptSigned, err1 := base64.RawURLEncoding.DecodeString(held.Receipt.SignedBytes)
	receiptSig, err2 := base64.RawURLEncoding.DecodeString(held.Receipt.Sig)
	if err1 != nil || err2 != nil {
		return fail(ReasonCredentialInvalid)
	}

	// The issuing institution's signature, and the registry's receipt for it.
	cr := v.Verify(Envelope{Signed: held.SignedBytes, Sig: held.Signature, ReceiptSigned: receiptSigned,
		ReceiptSig: receiptSig}, snap)
	out.CredentialResult, out.IssuerInstitution = cr, cr.IssuerInstitution
	if cr.Verdict != Valid || cr.Payload == nil {
		out.ReasonCodes = append(out.ReasonCodes, cr.ReasonCodes...)
		return fail(ReasonCredentialInvalid)
	}

	// The government's signature, as the trust list stood when the credential
	// was receipted.
	if reason, ok := v.VerifySourceDocument(in.Document, snap, cr.ReceiptLogSeq); !ok {
		return fail(reason)
	}

	// The credential binds exactly this document.
	docDigest := in.Document.Digest()
	bound := false
	for _, d := range openings.Documents {
		if got, err := base64.RawURLEncoding.DecodeString(d.Digest); err == nil && bytes.Equal(got, docDigest) {
			if _, ok := CheckDocumentCommitment(cr.Payload, in.Document, DocumentOpening{Salt: d.Salt}); ok {
				bound = true
			}
		}
	}
	if !bound {
		return fail(ReasonSourceCommitmentNotOpen)
	}

	// Each released value opens the issuer's own commitment.
	var disclosed []Disclosure
	for _, c := range openings.Claims {
		disclosed = append(disclosed, Disclosure{Name: c.Name, Value: c.Value, Salt: c.Salt})
	}
	if opened, reasons := OpenDisclosures(cr.Payload, disclosed); opened != len(disclosed) || len(reasons) > 0 {
		out.ReasonCodes = append(out.ReasonCodes, reasons...)
		return fail(ReasonClaimNotCommitted)
	}

	// uKYC's receipt: its own root-certified key, and the same credential,
	// anchor, document and consent the relier holds.
	obj, ok := verifyPlatformObject(snap, signing.PurposePresentationBinding, signing.CtxReuseReceipt,
		in.ReceiptSigned, in.ReceiptSig, snap.Checkpoint.TreeSize)
	if !ok {
		return fail(ReasonReuseReceiptBad)
	}
	var rr portable.ReuseReceiptPayload
	if portable.Strict(obj.Payload, &rr) != nil {
		return fail(ReasonReuseReceiptBad)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	credDigest := sha256.Sum256(held.SignedBytes)
	consentDigest := sha256.Sum256(in.ConsentArtefact)
	if cr.Payload.AnchorCommitment == "" || rr.AnchorCommitment != cr.Payload.AnchorCommitment {
		return fail(ReasonReuseAnchorMissing)
	}
	if rr.CredentialDigest != b64(credDigest[:]) || rr.SourceDocumentDigest != b64(docDigest) ||
		rr.ConsentArtefactDigest != b64(consentDigest[:]) || rr.AudienceInstitutionID != in.AudienceInstitutionID ||
		rr.RequestID != in.Binding.PresentationID {
		return fail(ReasonReuseMismatch)
	}

	for _, d := range disclosed {
		out.Claims[d.Name] = d.Value
	}
	out.Accepted = true
	return out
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
