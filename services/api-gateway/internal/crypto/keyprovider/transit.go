package keyprovider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ukyc/services/api-gateway/internal/crypto/envelope"
)

// TransitProvider holds key-encryption keys in OpenBao's transit engine
// (P2.1, ADR-010's Phase 2 implementation).
//
// The difference from the development keyring is the whole point: a KEK is
// never read. Wrapping and unwrapping a data key are operations OpenBao
// performs, so the platform's process never holds the key that protects a
// customer's claims, and a dump of this machine's memory or disk yields
// nothing that opens them.
//
// # Binding
//
// Keys are created *derived*, and the derivation context is the same binding
// the local keyring puts in its wrap AAD: the data key's id, its owner and its
// purpose. OpenBao derives a different key per context, so a wrapped data key
// moved to another row, another institution or another purpose does not
// decrypt — the same protection as the AAD, enforced by the key store rather
// than by us.
//
// Derivation is used rather than transit's own `associated_data` because
// `rewrap` ignores associated data: a rotation would produce ciphertext that
// could never be opened again. `context` is carried through rewrap correctly,
// which was verified against OpenBao 2.0 before this was written.
//
// # Layout (OD-23)
//
// One transit mount, one key per institution and purpose, named
// `<prefix>-<env>-<owner>-<purpose>`. Policies glob on that prefix, which is
// enough for the boundary this system claims; a namespace per institution is a
// heavier operation that buys nothing extra while one platform operates the
// mount.
type TransitProvider struct {
	addr   string
	token  string
	mount  string
	prefix string
	env    string

	http    *http.Client
	audit   AuditSink
	limiter Limiter
	quota   ReadQuota
	now     func() time.Time
}

// TransitConfig is what a transit provider needs.
type TransitConfig struct {
	// Address is OpenBao's base URL, e.g. https://bao.internal:8200.
	Address string
	// Token authenticates this platform to OpenBao. In a real deployment it
	// comes from a short-lived auth method, not a file.
	Token string
	// Mount is the transit mount path; "transit" when empty.
	Mount string
	// Prefix namespaces this deployment's keys inside the mount; "ukyc" when
	// empty.
	Prefix string
	// Env is the deployment environment, so a development key and a production
	// key cannot share a name even by accident.
	Env string
	// Audit records every unwrap attempt. Required: an unwrap that leaves no
	// trace is what the audit exists to prevent.
	Audit AuditSink
	// Limiter bounds unwraps per principal, as for the local keyring.
	Limiter Limiter
	// ReadQuota bounds how many customers one reviewer may look at (TH-21).
	ReadQuota ReadQuota
	// HTTP overrides the client, for timeouts and TLS. A sane default is used
	// when nil.
	HTTP *http.Client
	// Now overrides the clock, for tests.
	Now func() time.Time
}

// NewTransit builds a provider over an OpenBao transit mount.
func NewTransit(cfg TransitConfig) (*TransitProvider, error) {
	switch {
	case strings.TrimSpace(cfg.Address) == "":
		return nil, errors.New("keyprovider: OpenBao's address is required")
	case strings.TrimSpace(cfg.Token) == "":
		return nil, errors.New("keyprovider: a token for OpenBao is required")
	case strings.TrimSpace(cfg.Env) == "":
		return nil, errors.New("keyprovider: an environment is required, so keys of different environments cannot collide")
	case cfg.Audit == nil:
		return nil, errors.New("keyprovider: an audit sink is required; unwrapping must never be unrecorded")
	}
	// A plain-HTTP OpenBao is a development convenience and a production
	// disaster: the token is a bearer credential and every wrap crosses the
	// wire. Refused outside dev, the way the local keyring refuses prod.
	if !strings.HasPrefix(cfg.Address, "https://") && !strings.EqualFold(cfg.Env, "dev") {
		return nil, fmt.Errorf("keyprovider: OpenBao at %q is not HTTPS, which is refused with ENV=%s", cfg.Address, cfg.Env)
	}

	p := &TransitProvider{
		addr:    strings.TrimRight(cfg.Address, "/"),
		token:   cfg.Token,
		mount:   or(cfg.Mount, "transit"),
		prefix:  or(cfg.Prefix, "ukyc"),
		env:     cfg.Env,
		http:    cfg.HTTP,
		audit:   cfg.Audit,
		quota:   cfg.ReadQuota,
		limiter: cfg.Limiter,
		now:     cfg.Now,
	}
	if p.http == nil {
		p.http = &http.Client{Timeout: 10 * time.Second}
	}
	if p.now == nil {
		p.now = time.Now
	}
	return p, nil
}

func or(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// keyName is the transit key for an owner and purpose. Transit refuses a name
// containing a slash, so the parts are joined flat; nothing ever splits it
// back, and the prefix is what a policy globs on.
func (p *TransitProvider) keyName(owner string, purpose KEKPurpose) (string, error) {
	if !safeSegment.MatchString(owner) {
		return "", fmt.Errorf("keyprovider: %q is not a usable key owner", owner)
	}
	if !purpose.Valid() {
		return "", fmt.Errorf("keyprovider: %q is not a known key purpose", purpose)
	}
	return fmt.Sprintf("%s-%s-%s-%s", p.prefix, p.env, owner, purpose), nil
}

// derivationContext is the binding a wrapped key is derived under. It is the
// same tuple the local keyring puts in its wrap AAD (§22.4), so the two
// providers bind a wrapped key to exactly the same things.
func derivationContext(w WrappedDEK) []byte {
	a := w.wrapAAD()
	return []byte(strings.Join([]string{a.DEKID, a.OwnerInstitutionID, a.Purpose}, "\x1f"))
}

// CurrentKEK reports the key new wraps will use.
func (p *TransitProvider) CurrentKEK(ctx context.Context, owner string, purpose KEKPurpose) (string, int, error) {
	name, err := p.keyName(owner, purpose)
	if err != nil {
		return "", 0, err
	}
	var out struct {
		Data struct {
			LatestVersion int    `json:"latest_version"`
			Type          string `json:"type"`
		} `json:"data"`
	}
	if err := p.call(ctx, http.MethodGet, "keys/"+name, nil, &out); err != nil {
		return "", 0, err
	}
	if out.Data.LatestVersion == 0 {
		return "", 0, fmt.Errorf("keyprovider: OpenBao has no key %q", name)
	}
	return name, out.Data.LatestVersion, nil
}

// WrapDEK encrypts a data key under the owner's current KEK, inside OpenBao.
func (p *TransitProvider) WrapDEK(ctx context.Context, owner string, purpose KEKPurpose, dekID string, dek []byte) (WrappedDEK, error) {
	if strings.TrimSpace(dekID) == "" {
		return WrappedDEK{}, errors.New("keyprovider: a data key id is required")
	}
	if len(dek) != envelope.DEKSize {
		return WrappedDEK{}, fmt.Errorf("keyprovider: data key is %d bytes, want %d", len(dek), envelope.DEKSize)
	}
	name, version, err := p.CurrentKEK(ctx, owner, purpose)
	if err != nil {
		return WrappedDEK{}, err
	}
	w := WrappedDEK{DEKID: dekID, OwnerInstitutionID: owner, Purpose: purpose, KEKID: name, KEKVersion: version}

	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	body := map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(dek),
		"context":   base64.StdEncoding.EncodeToString(derivationContext(w)),
	}
	if err := p.call(ctx, http.MethodPost, "encrypt/"+name, body, &out); err != nil {
		return WrappedDEK{}, err
	}
	if out.Data.Ciphertext == "" {
		return WrappedDEK{}, errors.New("keyprovider: OpenBao returned no ciphertext")
	}
	// The version is in the ciphertext, and is what a later rewrap moves. It is
	// read back rather than trusted from CurrentKEK, so a rotation racing this
	// wrap is recorded as it actually happened.
	if v, ok := ciphertextVersion(out.Data.Ciphertext); ok {
		w.KEKVersion = v
	}
	w.WrappedKey = []byte(out.Data.Ciphertext)
	// Transit carries its own nonce inside the ciphertext; there is no separate
	// nonce to store, and an empty one is how a reader tells the two providers
	// apart.
	w.WrapNonce = nil
	return w, nil
}

// UnwrapDEK asks OpenBao to decrypt a data key, after the same authorization,
// rate limit and audit the local keyring applies (see guard.go).
func (p *TransitProvider) UnwrapDEK(ctx context.Context, w WrappedDEK, authz DecryptAuthorization) ([]byte, error) {
	return guard{audit: p.audit, limiter: p.limiter, quota: p.quota, now: p.now}.unwrap(ctx, w, authz,
		func(ctx context.Context) ([]byte, error) {
			if len(w.WrappedKey) == 0 {
				return nil, errors.New("keyprovider: the wrapped key is empty")
			}
			var out struct {
				Data struct {
					Plaintext string `json:"plaintext"`
				} `json:"data"`
			}
			body := map[string]string{
				"ciphertext": string(w.WrappedKey),
				"context":    base64.StdEncoding.EncodeToString(derivationContext(w)),
			}
			if err := p.call(ctx, http.MethodPost, "decrypt/"+w.KEKID, body, &out); err != nil {
				return nil, err
			}
			dek, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
			if err != nil {
				return nil, fmt.Errorf("keyprovider: OpenBao returned a plaintext that is not base64: %w", err)
			}
			if len(dek) != envelope.DEKSize {
				return nil, fmt.Errorf("keyprovider: OpenBao returned %d bytes, want a %d-byte data key", len(dek), envelope.DEKSize)
			}
			return dek, nil
		})
}

// RewrapDEK moves a wrapped key to the current KEK version without touching
// any ciphertext encrypted under the data key — and, unlike the development
// keyring, without the data key ever being seen by this process.
func (p *TransitProvider) RewrapDEK(ctx context.Context, w WrappedDEK) (WrappedDEK, error) {
	if len(w.WrappedKey) == 0 {
		return WrappedDEK{}, errors.New("keyprovider: the wrapped key is empty")
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	body := map[string]string{
		"ciphertext": string(w.WrappedKey),
		"context":    base64.StdEncoding.EncodeToString(derivationContext(w)),
	}
	if err := p.call(ctx, http.MethodPost, "rewrap/"+w.KEKID, body, &out); err != nil {
		return WrappedDEK{}, err
	}
	out2 := w
	out2.WrappedKey = []byte(out.Data.Ciphertext)
	if v, ok := ciphertextVersion(out.Data.Ciphertext); ok {
		out2.KEKVersion = v
	}
	return out2, nil
}

// EnsureKEK creates the owner's key for a purpose if it does not exist, and
// reports the current version. Creating is idempotent, so a gateway that
// restarts does not disturb a key that is already in use.
func (p *TransitProvider) EnsureKEK(ctx context.Context, owner string, purpose KEKPurpose) (int, error) {
	name, err := p.keyName(owner, purpose)
	if err != nil {
		return 0, err
	}
	body := map[string]any{"type": "aes256-gcm96", "derived": true}
	if err := p.call(ctx, http.MethodPost, "keys/"+name, body, nil); err != nil {
		return 0, err
	}
	_, version, err := p.CurrentKEK(ctx, owner, purpose)
	return version, err
}

// RotateKEK adds a new version. Keys already wrapped keep opening until they
// are rewrapped, which is what makes rotation a background job rather than an
// outage.
func (p *TransitProvider) RotateKEK(ctx context.Context, owner string, purpose KEKPurpose) (int, error) {
	name, err := p.keyName(owner, purpose)
	if err != nil {
		return 0, err
	}
	if err := p.call(ctx, http.MethodPost, "keys/"+name+"/rotate", map[string]any{}, nil); err != nil {
		return 0, err
	}
	_, version, err := p.CurrentKEK(ctx, owner, purpose)
	return version, err
}

// ciphertextVersion reads the key version out of "vault:vN:…".
func ciphertextVersion(ciphertext string) (int, bool) {
	parts := strings.SplitN(ciphertext, ":", 3)
	if len(parts) < 3 || !strings.HasPrefix(parts[1], "v") {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimPrefix(parts[1], "v"))
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// call makes one request to the transit mount.
func (p *TransitProvider) call(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("keyprovider: encode request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	url := fmt.Sprintf("%s/v1/%s/%s", p.addr, p.mount, path)
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return fmt.Errorf("keyprovider: build request: %w", err)
	}
	req.Header.Set("X-Vault-Token", p.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := p.http.Do(req)
	if err != nil {
		// The message deliberately names the operation and not the token.
		return fmt.Errorf("keyprovider: OpenBao %s %s: %w", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("keyprovider: read OpenBao's response: %w", err)
	}
	if res.StatusCode == http.StatusNotFound && out == nil {
		return nil
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("keyprovider: OpenBao %s %s returned %d: %s",
			method, path, res.StatusCode, strings.Join(e.Errors, "; "))
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("keyprovider: decode OpenBao's response: %w", err)
	}
	return nil
}
