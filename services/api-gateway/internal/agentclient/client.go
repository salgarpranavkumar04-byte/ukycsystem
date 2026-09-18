// Package agentclient is the core's side of the signing agent: a signing.Signer
// whose key lives in another process (§20.3). The core sends canonical bytes
// and an authorization; it never sees the private key.
package agentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Client talks to one agent over mTLS.
type Client struct {
	base        string
	http        *http.Client
	requestedBy string
}

// New builds a client. requestedBy is the principal recorded in the agent's
// signing log for every request this client makes.
func New(baseURL string, tlsConfig *tls.Config, requestedBy string) (*Client, error) {
	if !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("agentclient: an agent is reached over https only")
	}
	if tlsConfig == nil || len(tlsConfig.Certificates) == 0 {
		return nil, errors.New("agentclient: a client certificate is required (mTLS)")
	}
	if strings.TrimSpace(requestedBy) == "" {
		return nil, errors.New("agentclient: name the principal requesting signatures")
	}
	return &Client{
		base: strings.TrimRight(baseURL, "/"), requestedBy: requestedBy,
		http: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}},
	}, nil
}

// Keys lists the keys the agent holds.
func (c *Client) Keys(ctx context.Context) ([]agent.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v1/keys", nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentclient: list keys: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("agentclient: list keys: status %d", res.StatusCode)
	}
	var listed struct {
		Keys []agent.PublicKey `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&listed); err != nil {
		return nil, fmt.Errorf("agentclient: list keys: %w", err)
	}
	return listed.Keys, nil
}

// SigningLog reads the agent's whole signing log and verifies its hash chain
// from the first line: a log with a gap or an altered line is refused, not
// reconciled.
func (c *Client) SigningLog(ctx context.Context) ([]agent.LogRecord, error) {
	var all []agent.LogRecord
	for after := int64(0); ; {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("%s/v1/signing-log?after=%d&limit=%d", c.base, after, agent.MaxLogPage), nil)
		if err != nil {
			return nil, err
		}
		res, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("agentclient: read signing log: %w", err)
		}
		var page struct {
			Records []agent.LogRecord `json:"records"`
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&page)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("agentclient: read signing log: status %d", res.StatusCode)
		}
		if err != nil {
			return nil, fmt.Errorf("agentclient: read signing log: %w", err)
		}
		all = append(all, page.Records...)
		if len(page.Records) < agent.MaxLogPage {
			break
		}
		after = page.Records[len(page.Records)-1].Counter
	}
	if err := agent.VerifySigningLog(all); err != nil {
		return nil, fmt.Errorf("agentclient: the agent's signing log does not verify: %w", err)
	}
	return all, nil
}

// Signer returns a signer for the agent's one key of a purpose. An agent
// holding several — an institution agent mid-rotation — is ambiguous: name the
// key with SignerFor.
func (c *Client) Signer(ctx context.Context, purpose signing.Purpose) (*Signer, error) {
	keys, err := c.Keys(ctx)
	if err != nil {
		return nil, err
	}
	var found []agent.PublicKey
	for _, k := range keys {
		if k.Purpose == string(purpose) {
			found = append(found, k)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("agentclient: the agent holds no %s key", purpose)
	case 1:
		return c.signerOf(found[0])
	}
	return nil, fmt.Errorf("agentclient: the agent holds %d %s keys; name one", len(found), purpose)
}

// SignerFor returns a signer for one named key the agent holds.
func (c *Client) SignerFor(ctx context.Context, keyID string) (*Signer, error) {
	keys, err := c.Keys(ctx)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.KeyID == keyID {
			return c.signerOf(k)
		}
	}
	return nil, fmt.Errorf("agentclient: the agent holds no key %q", keyID)
}

func (c *Client) signerOf(k agent.PublicKey) (*Signer, error) {
	pub, err := base64.RawURLEncoding.DecodeString(k.Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("agentclient: the agent's key %s is not an Ed25519 public key", k.KeyID)
	}
	return &Signer{c: c, keyID: k.KeyID, purpose: signing.Purpose(k.Purpose), public: pub}, nil
}

// Signer signs through the agent. It implements signing.Signer.
type Signer struct {
	c       *Client
	keyID   string
	purpose signing.Purpose
	public  ed25519.PublicKey
}

// Sign implements signing.Signer. The job id is the object's digest, so the
// agent's log entry can be matched to what the registry or issuance recorded.
func (s *Signer) Sign(signed []byte) ([]byte, error) {
	sum := sha256.Sum256(signed)
	return s.SignFor(context.Background(), signed, agent.Authorization{
		JobID: "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:]), RequestID: "req_" + uuid.NewString(),
		RequestedBy: s.c.requestedBy,
	})
}

// ErrRefused means the agent refused to sign; Code is its reason.
type ErrRefused struct {
	Status int
	Code   string
}

func (e *ErrRefused) Error() string {
	return fmt.Sprintf("agentclient: the agent refused (%d %s)", e.Status, e.Code)
}

// SignFor signs with an explicit authorization.
func (s *Signer) SignFor(ctx context.Context, signed []byte, az agent.Authorization) ([]byte, error) {
	body, err := json.Marshal(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(signed), Authorization: az})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.base+"/v1/sign", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentclient: sign: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	if res.StatusCode != http.StatusOK {
		var e struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &e)
		return nil, &ErrRefused{Status: res.StatusCode, Code: e.Code}
	}
	var out agent.SignResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("agentclient: sign: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(out.Signature)
	if err != nil {
		return nil, fmt.Errorf("agentclient: sign: %w", err)
	}
	// Trust nothing on the wire: the signature must verify under the key the
	// agent advertised, over exactly the bytes sent.
	if out.KeyID != s.keyID || !ed25519.Verify(s.public, signed, sig) {
		return nil, errors.New("agentclient: the agent's signature does not verify under its advertised key")
	}
	return sig, nil
}

// KeyID implements signing.Signer.
func (s *Signer) KeyID() string { return s.keyID }

// Purpose implements signing.Signer.
func (s *Signer) Purpose() signing.Purpose { return s.purpose }

// Algorithm implements signing.Signer.
func (s *Signer) Algorithm() signing.Algorithm { return signing.Ed25519 }

// PublicKey is the agent's public key for this purpose.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.public }
