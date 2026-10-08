package institution

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

// Backend is what an institution's release code needs from its own storage.
// The in-memory mock and the institution node each provide one, so the release
// protocol is written once.
type Backend interface {
	Get(ctx context.Context, kind Kind, id string) ([]byte, error)
	// DocumentByDigest is the stored government-signed document whose signed
	// bytes hash to the digest.
	DocumentByDigest(ctx context.Context, digest string) ([]byte, error)
	// UseNonce records a release nonce, refusing one already used.
	UseNonce(ctx context.Context, nonce string) error
}

// ErrReplayed refuses an authorization whose nonce the store has already
// honoured.
var ErrReplayed = errors.New("institution: this release authorization was already used")

// RecipientLabel stands where a package would name its recipient institution:
// a released package is addressed to a one-time key, not to an institution.
const RecipientLabel = "relier"

// Binding is what a released package is bound to.
func Binding(a Authorization) hpke.Binding {
	return hpke.Binding{PresentationID: a.RequestID, AuthorizationID: a.AuthorizationID, DisclosedClaimNames: a.Claims}
}

// ReleaseFrom is an institution's release (ADR-030). It checks uKYC's
// authorization, then that what it is asked for is exactly what it holds — the
// credential by digest, the document by digest — refuses a nonce it has seen,
// keeps only the authorized claim openings, and seals the exact document, its
// attestation, the credential and those openings to the relier's one-time
// key. It learns a request id and a key, never which relier asked.
func ReleaseFrom(ctx context.Context, b Backend, trusted AuthorizationKey, sa SignedAuthorization, now time.Time) (hpke.Package, error) {
	a, err := VerifyAuthorization(trusted, sa, now)
	if err != nil {
		return hpke.Package{}, err
	}
	if err := b.UseNonce(ctx, a.Nonce); err != nil {
		return hpke.Package{}, err
	}
	cred, err := b.Get(ctx, KindCredential, a.CredentialID)
	if err != nil {
		return hpke.Package{}, err
	}
	if digestOf(signedBytesOf(cred)) != a.CredentialDigest {
		return hpke.Package{}, errors.New("institution: the authorization names another credential")
	}
	doc, err := b.DocumentByDigest(ctx, a.DocumentDigest)
	if err != nil {
		return hpke.Package{}, err
	}
	attestation, err := b.Get(ctx, KindAttestation, a.CredentialID)
	if err != nil {
		return hpke.Package{}, err
	}
	raw, err := b.Get(ctx, KindCredentialOpenings, a.CredentialID)
	if err != nil {
		return hpke.Package{}, err
	}
	openings, err := SelectOpenings(raw, a.Claims)
	if err != nil {
		return hpke.Package{}, err
	}
	pub, err := hpke.ParsePublicKey(a.RecipientKey)
	if err != nil {
		return hpke.Package{}, fmt.Errorf("institution: the recipient key: %w", err)
	}
	plain, err := json.Marshal(Released{SourceDocument: doc, Attestation: attestation, Credential: cred, Openings: openings})
	if err != nil {
		return hpke.Package{}, err
	}
	return hpke.Seal(RecipientLabel, a.RequestID, pub, Binding(a), plain)
}

// VerifyAuthorization checks uKYC's signature under the presentation_binding
// key the institution trusts, and the authorization's expiry and completeness.
func VerifyAuthorization(k AuthorizationKey, sa SignedAuthorization, now time.Time) (Authorization, error) {
	obj, err := signing.Verify(signing.Key{KeyID: k.KeyID, Purpose: signing.PurposePresentationBinding,
		Algorithm: signing.Ed25519, Public: k.Public}, signing.CtxReleaseAuthorization, sa.Signed, sa.Signature)
	if err != nil {
		return Authorization{}, fmt.Errorf("institution: the release authorization is not uKYC's: %w", err)
	}
	var a Authorization
	if err := portable.Strict(obj.Payload, &a); err != nil {
		return Authorization{}, fmt.Errorf("institution: the release authorization: %w", err)
	}
	expires, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil || !now.Before(expires) {
		return Authorization{}, errors.New("institution: the release authorization has expired")
	}
	if _, err := uuid.Parse(a.CredentialID); err != nil || a.RequestID == "" || a.AuthorizationID == "" ||
		len(a.Claims) == 0 || a.Nonce == "" || a.CredentialDigest == "" || a.DocumentDigest == "" {
		return Authorization{}, errors.New("institution: the release authorization is incomplete")
	}
	return a, nil
}

// SelectOpenings keeps, of a credential's openings, the authorized claims and
// every document and evidence opening — the relier needs those to check the
// credential's binding to the government document, and they hold no values.
func SelectOpenings(raw []byte, claims []string) ([]byte, error) {
	var all struct {
		Schema string `json:"schema"`
		Claims []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Salt  string `json:"salt"`
		} `json:"claims"`
		Documents json.RawMessage `json:"documents"`
		Evidence  json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("institution: read the openings: %w", err)
	}
	kept := all.Claims[:0]
	for _, c := range all.Claims {
		for _, want := range claims {
			if c.Name == want {
				kept = append(kept, c)
			}
		}
	}
	if len(kept) != len(claims) {
		return nil, errors.New("institution: the credential does not open every authorized claim")
	}
	all.Claims = kept
	return json.Marshal(all)
}

// SignedBytesOf reads the signed_bytes field documents and credentials are
// stored with.
func SignedBytesOf(raw []byte) []byte { return signedBytesOf(raw) }

func signedBytesOf(raw []byte) []byte {
	var v struct {
		SignedBytes []byte `json:"signed_bytes"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.SignedBytes
}

// DigestOf is base64url SHA-256, the form digests travel in.
func DigestOf(b []byte) string { return digestOf(b) }

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
