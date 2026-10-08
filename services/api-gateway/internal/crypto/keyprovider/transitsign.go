package keyprovider

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Signing keys in OpenBao (P2.1).
//
// The design's line for this epic: a signing agent that *fetches* a key has
// gained nothing over a file. So the private half of an agent's key is created
// inside OpenBao as a non-exportable Ed25519 transit key and never leaves it;
// the agent asks OpenBao to sign and is given a signature. What the agent still
// does is everything that makes it an agent — the purpose and schema checks,
// the approval, the rate limit, the signing log — before it asks.
//
// Names are `<prefix>-<env>-sign-<owner>-<purpose>`: the owner is the agent's
// keyring name for an institution, `platform` for the trust agent. A transit
// key's versions are the key's versions, so `<owner>.<purpose>.v<N>` keeps
// meaning what it meant with files.

// PlatformOwner names the trust agent's keys.
const PlatformOwner = "platform"

// signingKeyName is the transit key for an owner's signing purpose.
func (p *TransitProvider) signingKeyName(owner string, purpose signing.Purpose) (string, error) {
	if !safeSegment.MatchString(owner) {
		return "", fmt.Errorf("keyprovider: %q is not a usable key owner", owner)
	}
	if owner == PlatformOwner && !platformPurposes[purpose] || owner != PlatformOwner && !institutionPurposes[purpose] {
		return "", fmt.Errorf("keyprovider: %s holds no %q signing keys", owner, purpose)
	}
	return fmt.Sprintf("%s-%s-sign-%s-%s", p.prefix, p.env, owner, purpose), nil
}

// EnsureSigningKey creates an owner's signing key for a purpose if it does not
// exist — Ed25519, not exportable, never deletable — and reports its latest
// version.
func (p *TransitProvider) EnsureSigningKey(ctx context.Context, owner string, purpose signing.Purpose) (int, error) {
	name, err := p.signingKeyName(owner, purpose)
	if err != nil {
		return 0, err
	}
	body := map[string]any{"type": "ed25519", "exportable": false, "allow_plaintext_backup": false}
	if err := p.call(ctx, http.MethodPost, "keys/"+name, body, nil); err != nil {
		return 0, err
	}
	info, err := p.signingKeyInfo(ctx, name)
	if err != nil {
		return 0, err
	}
	return info.LatestVersion, nil
}

// RotateSigningKey adds a version. The agent signs with both until the old one
// is withdrawn, which is what a registry rotation needs (§26.1).
func (p *TransitProvider) RotateSigningKey(ctx context.Context, owner string, purpose signing.Purpose) (int, error) {
	name, err := p.signingKeyName(owner, purpose)
	if err != nil {
		return 0, err
	}
	if err := p.call(ctx, http.MethodPost, "keys/"+name+"/rotate", map[string]any{}, nil); err != nil {
		return 0, err
	}
	info, err := p.signingKeyInfo(ctx, name)
	if err != nil {
		return 0, err
	}
	return info.LatestVersion, nil
}

// WithdrawSigningKeyVersionsBelow stops OpenBao signing with every version
// below minVersion — transit's equivalent of `agent disable-key`, which with
// files could withdraw one version on its own. Versions are withdrawn oldest
// first, which is the order a compromise or a rotation retires them in. They
// stay, so what they signed can still be investigated.
func (p *TransitProvider) WithdrawSigningKeyVersionsBelow(ctx context.Context, owner string, purpose signing.Purpose,
	minVersion int) error {
	name, err := p.signingKeyName(owner, purpose)
	if err != nil {
		return err
	}
	info, err := p.signingKeyInfo(ctx, name)
	if err != nil {
		return err
	}
	if minVersion > info.LatestVersion {
		return ErrRetireCurrent
	}
	return p.call(ctx, http.MethodPost, "keys/"+name+"/config", map[string]any{"min_encryption_version": minVersion}, nil)
}

type signingKeyInfo struct {
	LatestVersion        int
	MinEncryptionVersion int
	Keys                 map[string]struct {
		PublicKey string `json:"public_key"`
	}
}

func (p *TransitProvider) signingKeyInfo(ctx context.Context, name string) (signingKeyInfo, error) {
	var out struct {
		Data struct {
			LatestVersion        int    `json:"latest_version"`
			MinEncryptionVersion int    `json:"min_encryption_version"`
			Exportable           bool   `json:"exportable"`
			Type                 string `json:"type"`
			Keys                 map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := p.call(ctx, http.MethodGet, "keys/"+name, nil, &out); err != nil {
		return signingKeyInfo{}, err
	}
	d := out.Data
	if d.LatestVersion == 0 {
		return signingKeyInfo{}, fmt.Errorf("%w: OpenBao has no signing key %q", ErrNoSuchSigningKey, name)
	}
	if d.Type != "ed25519" {
		return signingKeyInfo{}, fmt.Errorf("keyprovider: %q is a %s key, not ed25519", name, d.Type)
	}
	if d.Exportable {
		// A key that can be exported can be fetched, and a fetched key is a file.
		return signingKeyInfo{}, fmt.Errorf("keyprovider: %q is exportable; a signing key must not be", name)
	}
	return signingKeyInfo{LatestVersion: d.LatestVersion, MinEncryptionVersion: d.MinEncryptionVersion, Keys: d.Keys}, nil
}

// TransitSigners is every version of an owner's key the agent may still sign
// with, oldest first: those at or above the key's minimum signing version.
// A key that does not exist is no signers, not an error, as with files.
func (p *TransitProvider) TransitSigners(ctx context.Context, owner string, purpose signing.Purpose) ([]*TransitSigner, error) {
	name, err := p.signingKeyName(owner, purpose)
	if err != nil {
		return nil, err
	}
	info, err := p.signingKeyInfo(ctx, name)
	if errors.Is(err, ErrNoSuchSigningKey) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var versions []int
	for v := range info.Keys {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("keyprovider: OpenBao reported version %q", v)
		}
		if n >= info.MinEncryptionVersion {
			versions = append(versions, n)
		}
	}
	sort.Ints(versions)
	var out []*TransitSigner
	for _, v := range versions {
		public, err := base64.StdEncoding.DecodeString(info.Keys[strconv.Itoa(v)].PublicKey)
		if err != nil || len(public) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("keyprovider: OpenBao's public key for %s v%d is not Ed25519", name, v)
		}
		keyID := fmt.Sprintf("%s.%s.v%d", owner, purpose, v)
		if owner == PlatformOwner {
			keyID = fmt.Sprintf("platform/%s/v%d", purpose, v)
		}
		out = append(out, &TransitSigner{p: p, name: name, version: v, keyID: keyID, purpose: purpose,
			public: ed25519.PublicKey(public)})
	}
	return out, nil
}

// TransitSigner signs with one version of a key OpenBao holds.
type TransitSigner struct {
	p       *TransitProvider
	name    string
	version int
	keyID   string
	purpose signing.Purpose
	public  ed25519.PublicKey
}

var _ signing.Signer = (*TransitSigner)(nil)

// Sign asks OpenBao for a signature over exactly these bytes, and checks it
// before handing it on: a signature that does not verify under the public key
// the registry knows would be released as this key's.
func (s *TransitSigner) Sign(signedBytes []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	body := map[string]any{"input": base64.StdEncoding.EncodeToString(signedBytes), "key_version": s.version}
	if err := s.p.call(context.Background(), http.MethodPost, "sign/"+s.name, body, &out); err != nil {
		return nil, err
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[1] != "v"+strconv.Itoa(s.version) {
		return nil, fmt.Errorf("keyprovider: OpenBao signed %s with another version", s.keyID)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("keyprovider: OpenBao's signature for %s is not Ed25519", s.keyID)
	}
	if !ed25519.Verify(s.public, signedBytes, sig) {
		return nil, fmt.Errorf("keyprovider: OpenBao's signature for %s does not verify", s.keyID)
	}
	return sig, nil
}

// KeyID implements signing.Signer.
func (s *TransitSigner) KeyID() string { return s.keyID }

// Purpose implements signing.Signer.
func (s *TransitSigner) Purpose() signing.Purpose { return s.purpose }

// Algorithm implements signing.Signer.
func (s *TransitSigner) Algorithm() signing.Algorithm { return signing.Ed25519 }

// PublicKey is the half the registry knows.
func (s *TransitSigner) PublicKey() ed25519.PublicKey { return s.public }
