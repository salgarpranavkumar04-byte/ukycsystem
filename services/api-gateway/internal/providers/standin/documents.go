//go:build dev

package standin

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/ovd"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// DocumentIssuerKeyID is the stand-in document issuer's key, registered in the
// DOCUMENT_ISSUER trust list — a list kept separate from institution signing
// keys, so a key trusted to sign a driving licence is never trusted to sign a
// credential (§12.5).
const DocumentIssuerKeyID = "standin-document-issuer-1"

// DocumentIssuerID names the stand-in in the DOCUMENT_ISSUER trust list.
const DocumentIssuerID = "standin-document-issuer"

// DocumentPayload is the signed content of a stand-in document.
//
// Field values are fixture tokens. A real-looking document number here would
// eventually be mistaken for a real one.
type DocumentPayload struct {
	DocumentType   string `json:"document_type"`
	SubjectToken   string `json:"subject_token"`
	DocumentNumber string `json:"document_number"`
	IssuedOn       string `json:"issued_on"`
	ExpiresOn      string `json:"expires_on"`
	PhotoDigest    string `json:"photo_digest"`
}

// Document types the stand-in issues.
const (
	DocumentPAN            = "PAN"
	DocumentDrivingLicence = "DRIVING_LICENCE"
)

// DocumentSource is the DigiLocker-like stand-in.
type DocumentSource struct {
	issuer *signing.LocalSigner
	now    func() time.Time
}

// NewDocumentSource builds the stand-in. Development only.
func NewDocumentSource(env string) (*DocumentSource, error) {
	if err := requireDev(env); err != nil {
		return nil, err
	}
	issuer, err := signing.NewLocalSigner(DocumentIssuerKeyID, signing.PurposeDocumentIssuer, devKey("document-issuer"))
	if err != nil {
		return nil, err
	}
	return &DocumentSource{issuer: issuer, now: time.Now}, nil
}

// IssuerKey is the public key a SourceDocumentVerifier trusts for this source.
func (s *DocumentSource) IssuerKey() signing.Key { return s.issuer.RegistryKey() }

// IssuerID names the source in the DOCUMENT_ISSUER trust list.
func (s *DocumentSource) IssuerID() string { return DocumentIssuerID }

// ProviderClass marks every finding derived from a stand-in document.
func (s *DocumentSource) ProviderClass() verification.ProviderClass { return verification.ClassStandIn }

// ErrNoDocument is returned for a fixture the source holds no document for.
var ErrNoDocument = errors.New("standin: no source document for this fixture")

// Fetch returns a signed document for a fixture subject.
//
// consentCode stands in for the consent the holder gives the source; the
// stand-in requires it to be present and otherwise ignores it.
func (s *DocumentSource) Fetch(ctx context.Context, consentCode, subjectRef, documentType string) (ovd.SourceDocument, error) {
	if consentCode == "" {
		return ovd.SourceDocument{}, errors.New("standin: a document fetch needs the holder's consent code")
	}
	fixture, ok := Lookup(subjectRef)
	if !ok {
		return ovd.SourceDocument{}, fmt.Errorf("standin: %s is not a fixture subject", subjectRef)
	}

	switch fixture.Document {
	case DocumentNone, DocumentUploaded:
		// Customer-uploaded documents do not come from a source at all.
		return ovd.SourceDocument{}, ErrNoDocument
	case DocumentTimeout:
		// A source that never answers. The caller's deadline is what ends it.
		return ovd.SourceDocument{}, waitOrDone(ctx)
	}

	today := s.now().UTC()
	issued := today.AddDate(-2, 0, 0)
	expires := today.AddDate(8, 0, 0)
	if fixture.Document == DocumentExpired {
		issued = today.AddDate(-12, 0, 0)
		expires = today.AddDate(0, 0, -30)
	}

	photo := sha256.Sum256([]byte("ukyc/standin-photo/v1|" + fixture.Token))
	payload := DocumentPayload{
		DocumentType:   documentType,
		SubjectToken:   fixture.Token,
		DocumentNumber: "DOC-" + fixture.Token + "-" + documentType,
		IssuedOn:       issued.Format("2006-01-02"),
		ExpiresOn:      expires.Format("2006-01-02"),
		PhotoDigest:    fmt.Sprintf("%x", photo),
	}

	sig, err := signing.Sign(s.issuer, signing.CtxSourceDocument,
		signing.Header{Typ: "SourceDocument"}, payload)
	if err != nil {
		return ovd.SourceDocument{}, fmt.Errorf("standin: sign document: %w", err)
	}

	doc := ovd.SourceDocument{
		DocumentType: documentType,
		SignedBytes:  sig.SignedBytes,
		Signature:    sig.Bytes,
		KeyID:        DocumentIssuerKeyID,
		PhotoDigest:  photo[:],
	}

	if fixture.Document == DocumentTampered {
		// The signature no longer matches the bytes: one bit flipped after
		// signing, exactly as an altered document would arrive.
		tampered := append([]byte(nil), doc.Signature...)
		tampered[0] ^= 0x01
		doc.Signature = tampered
	}
	return doc, nil
}
