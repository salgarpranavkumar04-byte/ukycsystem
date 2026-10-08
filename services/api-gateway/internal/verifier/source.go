package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"

	"ukyc/services/api-gateway/internal/crypto/commit"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
	"ukyc/services/api-gateway/internal/snapshot"
)

// The government half of the chain (Phase 2B, ADR-027).
//
// A relier reusing another institution's verification checks two signatures,
// not one: the government's over the source document, and the verifying
// institution's over the credential. The second is Verify. This is the first,
// and the binding between them — that the credential commits to exactly the
// document the relier holds. Like the rest of this package it needs the
// document, the credential and a registry snapshot, and nothing of ours.

// Reasons for the source-document checks.
const (
	ReasonSourceKeyUnknown        = "GOVERNMENT_KEY_UNKNOWN"
	ReasonSourceKeyEnvMismatch    = "SOURCE_KEY_ENV_MISMATCH"
	ReasonSourceSignatureInvalid  = "GOVERNMENT_SIGNATURE_INVALID"
	ReasonSourceNotCommitted      = "SOURCE_NOT_COMMITTED"
	ReasonSourceCommitmentNotOpen = "SOURCE_COMMITMENT_DOES_NOT_OPEN"
	ReasonSourceSaltInvalid       = "SOURCE_SALT_INVALID"
)

// SourceDocument is a government-signed document as a relier holds it: exactly
// the bytes the issuer signed, the signature, and the key it names.
type SourceDocument struct {
	SignedBytes []byte
	Signature   []byte
	KeyID       string
}

// Digest is the SHA-256 of the signed bytes — what a v2 credential commits to.
func (d SourceDocument) Digest() []byte {
	sum := sha256.Sum256(d.SignedBytes)
	return sum[:]
}

// VerifySourceDocument checks the government's signature under the key the
// registry's trust list held at a log position — the position of the
// credential's receipt, when the institution that verified the person relied
// on it. A key the list did not hold then, or one of another environment, is
// refused: the stand-in's published seed must never verify a production
// document.
func (v *Verifier) VerifySourceDocument(doc SourceDocument, snap snapshot.Snapshot, atSeq int64) (string, bool) {
	k, ok := snap.DocumentIssuerKeyAt(doc.KeyID, atSeq)
	if !ok {
		return ReasonSourceKeyUnknown, false
	}
	if k.Environment != v.cfg.Environment {
		return ReasonSourceKeyEnvMismatch, false
	}
	if _, err := signing.Verify(signing.Key{
		KeyID: k.KeyID, Purpose: signing.PurposeDocumentIssuer, Algorithm: signing.Ed25519, Public: k.Public,
	}, signing.CtxSourceDocument, doc.SignedBytes, doc.Signature); err != nil {
		return ReasonSourceSignatureInvalid, false
	}
	return "", true
}

// DocumentOpening is what opens one of a credential's document commitments:
// the salt the issuing institution kept.
type DocumentOpening struct {
	Salt string
}

// CheckDocumentCommitment reports whether the credential commits to this
// document: one of its document commitments opens, under the issuer's salt, to
// the SHA-256 of the document the relier holds. Only a v2 credential can be
// checked this way; a v1 credential committed to a digest only the platform
// could recompute, and is refused rather than waved through.
func CheckDocumentCommitment(p *portable.Payload, doc SourceDocument, opening DocumentOpening) (string, bool) {
	if p == nil || !portable.SourceDocumentCommitted(*p) {
		return ReasonSourceNotCommitted, false
	}
	salt, err := commit.DecodeSalt(opening.Salt)
	if err != nil {
		return ReasonSourceSaltInvalid, false
	}
	want, err := commit.Document(salt, doc.Digest())
	if err != nil {
		return ReasonSourceCommitmentNotOpen, false
	}
	for _, c := range p.DocumentCommitments {
		got, err := base64.RawURLEncoding.DecodeString(c)
		if err == nil && bytes.Equal(got, want) {
			return "", true
		}
	}
	return ReasonSourceCommitmentNotOpen, false
}
