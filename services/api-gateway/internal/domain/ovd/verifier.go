package ovd

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/verification"
)

// SourceDocument is an issuer-signed document as a source delivers it.
type SourceDocument struct {
	DocumentType string `json:"document_type"`
	// SignedBytes and Signature are exactly what the issuer produced.
	SignedBytes []byte `json:"signed_bytes"`
	Signature   []byte `json:"signature"`
	KeyID       string `json:"key_id"`
	PhotoDigest []byte `json:"photo_digest,omitempty"`
}

// Claims are a document's normalised values.
//
// Phase 1A has one schema, the stand-in source's. Real sources add
// per-document-type schemas behind the same struct (§12.4).
type Claims struct {
	DocumentType   string `json:"document_type"`
	SubjectToken   string `json:"subject_token"`
	DocumentNumber string `json:"document_number"`
	IssuedOn       string `json:"issued_on"`
	ExpiresOn      string `json:"expires_on,omitempty"`
	PhotoDigest    string `json:"photo_digest,omitempty"`
}

// Names lists the claims present, without their values.
func (c Claims) Names() []string {
	var out []string
	for name, v := range map[string]string{
		"document_type": c.DocumentType, "subject_token": c.SubjectToken,
		"document_number": c.DocumentNumber, "issued_on": c.IssuedOn,
		"expires_on": c.ExpiresOn, "photo_digest": c.PhotoDigest,
	} {
		if v != "" {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// Expiry parses the document's expiry, if it has one.
func (c Claims) Expiry() (*time.Time, error) {
	if c.ExpiresOn == "" {
		return nil, nil
	}
	t, err := time.Parse("2006-01-02", c.ExpiresOn)
	if err != nil {
		return nil, fmt.Errorf("ovd: expiry %q is not a date", c.ExpiresOn)
	}
	return &t, nil
}

// ParseClaims reads a signed document's claims without trusting them.
//
// Strict: the bytes must be canonical JSON with no duplicate keys, so the claims
// read here are the same claims a signature check covers. Whether they are
// believed is decided separately, by verification; this only reads them.
func ParseClaims(doc SourceDocument) (Claims, error) {
	// Byte-compare, not just canonicalise. Reading claims from the canonical
	// form of a non-canonical document would read something other than the
	// bytes the signature was checked over (§20.1).
	canonical, err := canonjson.IsCanonical(doc.SignedBytes)
	if err != nil {
		return Claims{}, fmt.Errorf("ovd: document is not strict JSON: %w", err)
	}
	if !canonical {
		return Claims{}, errors.New("ovd: document is not in canonical form")
	}
	var obj signing.Object
	if err := json.Unmarshal(doc.SignedBytes, &obj); err != nil {
		return Claims{}, fmt.Errorf("ovd: document is not a signing object: %w", err)
	}
	var claims Claims
	dec := json.NewDecoder(strings.NewReader(string(obj.Payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&claims); err != nil {
		return Claims{}, fmt.Errorf("ovd: document payload does not match the claim schema: %w", err)
	}
	return claims, nil
}

// Reason codes from §12.5.
const (
	ReasonDocSigInvalid           = "DOC_SIG_INVALID"
	ReasonDocIssuerUntrusted      = "DOC_ISSUER_UNTRUSTED"
	ReasonDocTrustListUnavailable = "DOC_TRUST_LIST_UNAVAILABLE"
	ReasonDocExpired              = "DOC_EXPIRED"
	ReasonDocExpiryMissing        = "DOC_EXPIRY_MISSING"
	ReasonDocIntegrityInvalid     = "DOC_INTEGRITY_INVALID"
)

// IssuerKey is one entry in the DOCUMENT_ISSUER trust list.
type IssuerKey struct {
	KeyID       string
	IssuerID    string
	Public      ed25519.PublicKey
	Environment string
}

// Errors a trust list distinguishes, because they lead to different results.
var (
	// ErrIssuerUntrusted means the key is not in the list, is revoked, or
	// belongs to another environment. A FAIL: the document cannot be believed.
	ErrIssuerUntrusted = errors.New("ovd: document issuer key is not trusted")
	// ErrTrustListUnavailable means the list could not be read. UNKNOWN, not
	// FAIL: our outage is not a finding about the customer's document.
	ErrTrustListUnavailable = errors.New("ovd: document issuer trust list is unavailable")
)

// TrustList resolves document issuer keys.
type TrustList interface {
	IssuerKey(ctx context.Context, keyID string) (IssuerKey, error)
}

// SourceVerification is the outcome of checking a document's signature.
type SourceVerification struct {
	Result      verification.Result
	ReasonCodes []string
	IssuerID    string
	IssuerKeyID string
	Claims      Claims
}

// SourceDocumentVerifier checks a document's issuer signature against the
// DOCUMENT_ISSUER trust list (§12.5).
//
// It never consults institution signing keys. The two namespaces are separate
// so that a key trusted to sign a driving licence can never verify a
// credential, and a compromised document issuer cannot mint one.
type SourceDocumentVerifier struct {
	trust TrustList
	env   string
}

// NewSourceDocumentVerifier builds a verifier for a deployment environment.
func NewSourceDocumentVerifier(trust TrustList, env string) (*SourceDocumentVerifier, error) {
	if trust == nil {
		return nil, errors.New("ovd: a trust list is required")
	}
	if strings.TrimSpace(env) == "" {
		return nil, errors.New("ovd: a deployment environment is required")
	}
	return &SourceDocumentVerifier{trust: trust, env: env}, nil
}

// Verify maps a document onto the §12.5 result table.
func (v *SourceDocumentVerifier) Verify(ctx context.Context, doc SourceDocument) (SourceVerification, error) {
	key, err := v.trust.IssuerKey(ctx, doc.KeyID)
	switch {
	case errors.Is(err, ErrTrustListUnavailable):
		return SourceVerification{Result: verification.ResultUnknown,
			ReasonCodes: []string{ReasonDocTrustListUnavailable}, IssuerKeyID: doc.KeyID}, nil
	case errors.Is(err, ErrIssuerUntrusted):
		return SourceVerification{Result: verification.ResultFail,
			ReasonCodes: []string{ReasonDocIssuerUntrusted}, IssuerKeyID: doc.KeyID}, nil
	case err != nil:
		return SourceVerification{}, err
	}

	if key.Environment != v.env {
		// A development issuer's seed is published in the stand-in source, so a
		// dev key verifying a document outside dev would let anyone forge one.
		return SourceVerification{Result: verification.ResultFail,
			ReasonCodes: []string{ReasonDocIssuerUntrusted}, IssuerKeyID: doc.KeyID, IssuerID: key.IssuerID}, nil
	}

	if _, err := signing.Verify(signing.Key{
		KeyID:     key.KeyID,
		Purpose:   signing.PurposeDocumentIssuer,
		Algorithm: signing.Ed25519,
		Public:    key.Public,
	}, signing.CtxSourceDocument, doc.SignedBytes, doc.Signature); err != nil {
		return SourceVerification{Result: verification.ResultFail,
			ReasonCodes: []string{ReasonDocSigInvalid}, IssuerKeyID: key.KeyID, IssuerID: key.IssuerID}, nil
	}

	claims, err := ParseClaims(doc)
	if err != nil {
		// Validly signed but unreadable: the issuer signed something that is
		// not a document this system understands.
		return SourceVerification{Result: verification.ResultFail,
			ReasonCodes: []string{ReasonDocIntegrityInvalid}, IssuerKeyID: key.KeyID, IssuerID: key.IssuerID}, nil
	}

	return SourceVerification{Result: verification.ResultPass,
		IssuerKeyID: key.KeyID, IssuerID: key.IssuerID, Claims: claims}, nil
}

// PGTrustList reads the trust list from document_issuer_keys.
type PGTrustList struct {
	db interface {
		QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	}
}

// NewPGTrustList builds a database-backed trust list.
func NewPGTrustList(db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) *PGTrustList {
	return &PGTrustList{db: db}
}

// IssuerKey implements TrustList.
func (l *PGTrustList) IssuerKey(ctx context.Context, keyID string) (IssuerKey, error) {
	var (
		k      IssuerKey
		public []byte
		state  string
	)
	err := l.db.QueryRow(ctx, `
		SELECT key_id, document_issuer_id, public_key, state, environment
		  FROM document_issuer_keys WHERE key_id = $1`, keyID).
		Scan(&k.KeyID, &k.IssuerID, &public, &state, &k.Environment)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return IssuerKey{}, ErrIssuerUntrusted
	case err != nil:
		return IssuerKey{}, fmt.Errorf("%w: %v", ErrTrustListUnavailable, err)
	}
	if state != "ACTIVE" {
		return IssuerKey{}, ErrIssuerUntrusted
	}
	k.Public = ed25519.PublicKey(public)
	return k, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
