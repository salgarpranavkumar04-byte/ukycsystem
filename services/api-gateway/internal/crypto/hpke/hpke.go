// Package hpke seals a claim package for one institution's registered
// encryption key, using HPKE as RFC 9180 defines it (P2.2, 07 §22.11).
//
// # Why a public-key mechanism at all
//
// Phase 1 delivered by in-platform materialisation: the platform opened the
// claims and re-sealed them under the relier's KEK, because the relier shares
// no symmetric key with the issuer. That works, and it keeps the platform in
// the path. HPKE removes it from the path for the push case — the package is
// sealed to a key only the relier holds — which is what the roadmap meant by
// "a properly designed public-key mechanism" rather than "AES with the bank's
// public key".
//
// # What this does not prove
//
// HPKE protects a package in transit and says nothing about who issued what is
// inside it. The relier still verifies each claim against the issuer's signed
// commitments, exactly as it does for a pulled delivery. A package that
// decrypts is not a package that is true.
//
// # The suite is not the sender's to choose
//
// A package names its suite, but Open refuses any suite but the one below.
// Letting a sender select the algorithm is the same mistake as a verifier
// taking `alg` from the signature it is checking: it hands an attacker the
// choice of which cryptography to attack.
package hpke

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
)

// The one suite this implements, named as 07 §22.11 names it.
const (
	Version   = 1
	ModeBase  = "base"
	KEMName   = "DHKEM(X25519, HKDF-SHA256)"
	KDFName   = "HKDF-SHA256"
	AEADName  = "AES-256-GCM"
	infoLabel = "ukyc/delivery/v1"
)

// maxPackageBytes bounds what Open will decode, so a malformed package cannot
// be used to make the gateway allocate.
const maxPackageBytes = 1 << 20

func suite() hpke.Suite {
	return hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES256GCM)
}

func scheme() kem.Scheme { return hpke.KEM_X25519_HKDF_SHA256.Scheme() }

// Suite names the algorithms a package was sealed with.
type Suite struct {
	KEM  string `json:"kem"`
	KDF  string `json:"kdf"`
	AEAD string `json:"aead"`
}

func ourSuite() Suite { return Suite{KEM: KEMName, KDF: KDFName, AEAD: AEADName} }

// Package is a sealed delivery: the wire form of 07 §22.11.
type Package struct {
	V                      int    `json:"v"`
	Suite                  Suite  `json:"suite"`
	Mode                   string `json:"mode"`
	RecipientInstitutionID string `json:"recipient_institution_id"`
	RecipientKeyID         string `json:"recipient_key_id"`
	Info                   string `json:"info"`
	AAD                    string `json:"aad"`
	Enc                    string `json:"enc"`
	CT                     string `json:"ct"`
}

// Binding is what a package is bound to. The recipient recomputes it from what
// it already knows and never takes it from the package, so a package cannot be
// replayed into a different presentation, a different authorization, or a
// wider set of claims than the one that was authorized.
type Binding struct {
	PresentationID      string   `json:"presentation_id"`
	AuthorizationID     string   `json:"authorization_id"`
	DisclosedClaimNames []string `json:"disclosed_claim_names"`
}

// normalised sorts the claim names so that two parties computing the same
// binding compute the same bytes. JCS orders an object's keys but not an
// array's elements, so without this the AAD would depend on caller order.
func (b Binding) normalised() Binding {
	names := slices.Clone(b.DisclosedClaimNames)
	slices.Sort(names)
	b.DisclosedClaimNames = names
	return b
}

func (b Binding) info() string { return infoLabel + "|" + b.PresentationID }

func (b Binding) aad() (string, error) {
	raw, err := canonjson.Marshal(b.normalised())
	if err != nil {
		return "", fmt.Errorf("hpke: canonicalise the binding: %w", err)
	}
	return string(raw), nil
}

func (b Binding) valid() error {
	switch {
	case strings.TrimSpace(b.PresentationID) == "":
		return errors.New("hpke: a binding names its presentation")
	case strings.TrimSpace(b.AuthorizationID) == "":
		return errors.New("hpke: a binding names its authorization")
	case len(b.DisclosedClaimNames) == 0:
		return errors.New("hpke: a binding names the claims it covers")
	}
	return nil
}

// Seal encrypts plaintext to a relier's registered encryption key.
func Seal(recipientInstitutionID, recipientKeyID string, pub kem.PublicKey, b Binding,
	plaintext []byte) (Package, error) {
	switch {
	case strings.TrimSpace(recipientInstitutionID) == "":
		return Package{}, errors.New("hpke: a package names the institution it is for")
	case strings.TrimSpace(recipientKeyID) == "":
		return Package{}, errors.New("hpke: a package names the key it is sealed to")
	case pub == nil:
		return Package{}, errors.New("hpke: no recipient key")
	case len(plaintext) == 0:
		return Package{}, errors.New("hpke: nothing to seal")
	}
	if err := b.valid(); err != nil {
		return Package{}, err
	}
	info := b.info()
	aad, err := b.aad()
	if err != nil {
		return Package{}, err
	}
	sender, err := suite().NewSender(pub, []byte(info))
	if err != nil {
		return Package{}, fmt.Errorf("hpke: sender: %w", err)
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return Package{}, fmt.Errorf("hpke: setup: %w", err)
	}
	ct, err := sealer.Seal(plaintext, []byte(aad))
	if err != nil {
		return Package{}, fmt.Errorf("hpke: seal: %w", err)
	}
	return Package{
		V: Version, Suite: ourSuite(), Mode: ModeBase,
		RecipientInstitutionID: recipientInstitutionID, RecipientKeyID: recipientKeyID,
		Info: info, AAD: aad,
		Enc: base64.RawURLEncoding.EncodeToString(enc),
		CT:  base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts a package addressed to this institution and this key, bound to
// this presentation. Everything it checks, it checks against values the caller
// supplied — never against what the package claims about itself.
func Open(priv kem.PrivateKey, p Package, recipientInstitutionID, recipientKeyID string,
	b Binding) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("hpke: no recipient key")
	}
	if err := b.valid(); err != nil {
		return nil, err
	}
	switch {
	case p.V != Version:
		return nil, fmt.Errorf("hpke: package version %d, not %d", p.V, Version)
	case p.Mode != ModeBase:
		return nil, fmt.Errorf("hpke: mode %q, not %s", p.Mode, ModeBase)
	case p.Suite != ourSuite():
		// The sender does not choose the cryptography.
		return nil, fmt.Errorf("hpke: suite %+v is not the one suite this accepts", p.Suite)
	case p.RecipientInstitutionID != recipientInstitutionID:
		return nil, errors.New("hpke: the package is addressed to another institution")
	case p.RecipientKeyID != recipientKeyID:
		return nil, errors.New("hpke: the package is sealed to another key")
	}

	// Recomputed, then compared — and it is the recomputed bytes that are given
	// to HPKE, so a package whose declared binding was tampered with fails the
	// AEAD even if it passed a comparison.
	info := b.info()
	aad, err := b.aad()
	if err != nil {
		return nil, err
	}
	if p.Info != info {
		return nil, errors.New("hpke: the package is bound to another presentation")
	}
	if p.AAD != aad {
		return nil, errors.New("hpke: the package is bound to another authorization or claim set")
	}

	enc, err := decode(p.Enc, "enc")
	if err != nil {
		return nil, err
	}
	ct, err := decode(p.CT, "ct")
	if err != nil {
		return nil, err
	}
	receiver, err := suite().NewReceiver(priv, []byte(info))
	if err != nil {
		return nil, fmt.Errorf("hpke: receiver: %w", err)
	}
	opener, err := receiver.Setup(enc)
	if err != nil {
		return nil, fmt.Errorf("hpke: setup: %w", err)
	}
	plaintext, err := opener.Open(ct, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("hpke: open: %w", err)
	}
	return plaintext, nil
}

func decode(s, field string) ([]byte, error) {
	if len(s) > maxPackageBytes {
		return nil, fmt.Errorf("hpke: %s is larger than %d bytes", field, maxPackageBytes)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("hpke: %s is not base64url: %w", field, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("hpke: %s is empty", field)
	}
	return b, nil
}

// GenerateKey makes an institution's encryption keypair.
func GenerateKey() (kem.PublicKey, kem.PrivateKey, error) {
	pub, priv, err := scheme().GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("hpke: generate: %w", err)
	}
	return pub, priv, nil
}

// MarshalPublicKey encodes a public key for the trust registry.
func MarshalPublicKey(pub kem.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("hpke: no public key")
	}
	b, err := pub.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("hpke: marshal public key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParsePublicKey reads a public key as the trust registry stores it.
func ParsePublicKey(s string) (kem.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("hpke: the public key is not base64url: %w", err)
	}
	return ParsePublicKeyBytes(b)
}

// ParsePublicKeyBytes reads a public key from its raw encoding, for a caller
// that already holds the bytes.
func ParsePublicKeyBytes(b []byte) (kem.PublicKey, error) {
	pub, err := scheme().UnmarshalBinaryPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("hpke: the public key is not %s: %w", KEMName, err)
	}
	return pub, nil
}

// MarshalPrivateKey encodes a private key for the institution's own custody.
func MarshalPrivateKey(priv kem.PrivateKey) (string, error) {
	if priv == nil {
		return "", errors.New("hpke: no private key")
	}
	b, err := priv.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("hpke: marshal private key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParsePrivateKey reads a private key from the institution's own custody.
func ParsePrivateKey(s string) (kem.PrivateKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("hpke: the private key is not base64url: %w", err)
	}
	priv, err := scheme().UnmarshalBinaryPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("hpke: the private key is not %s: %w", KEMName, err)
	}
	return priv, nil
}
