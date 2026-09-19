package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/agentclient"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/domain/trust"
)

// The institution's side of the registry (§21.4): its operator's commands.
// Every signature is made by the institution's own agent over mTLS; this tool
// holds no key. The gateway API key comes from UKYC_API_KEY, never a flag, so
// it stays out of shell history and process listings.

// agentFlags are how a command reaches the institution's agent.
type agentFlags struct {
	url, name, ca, cert, key *string
}

func addAgentFlags(fs *flag.FlagSet) agentFlags {
	return agentFlags{
		url:  fs.String("agent-url", "", "the institution's signing agent"),
		name: fs.String("agent-name", "", "the agent's certificate name (trustctl pki dev --agents)"),
		ca:   fs.String("ca", os.Getenv("AGENT_CA"), "CA certificate; defaults to AGENT_CA"),
		cert: fs.String("cert", os.Getenv("CORE_TLS_CERT"), "client certificate; defaults to CORE_TLS_CERT"),
		key:  fs.String("key", os.Getenv("CORE_TLS_KEY"), "client key file; defaults to CORE_TLS_KEY"),
	}
}

func (f agentFlags) client() (*agentclient.Client, error) {
	if *f.url == "" || *f.name == "" {
		return nil, errors.New("--agent-url and --agent-name are required")
	}
	tlsConfig, err := agent.ClientTLS(*f.ca, *f.cert, *f.key, agent.ServerName(*f.name))
	if err != nil {
		return nil, err
	}
	return agentclient.New(*f.url, tlsConfig, "svc_trustctl")
}

// signWith has the agent sign with one named key.
func signWith(ctx context.Context, c *agentclient.Client, keyID string, signed []byte) (string, error) {
	s, err := c.SignerFor(ctx, keyID)
	if err != nil {
		return "", err
	}
	sig, err := s.Sign(signed)
	if err != nil {
		return "", fmt.Errorf("the agent did not sign with %s: %w", keyID, err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

func publicKeyOf(ctx context.Context, c *agentclient.Client, keyID string) (ed25519.PublicKey, signing.Purpose, error) {
	keys, err := c.Keys(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, k := range keys {
		if k.KeyID == keyID {
			pub, err := base64.RawURLEncoding.DecodeString(k.Public)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				return nil, "", fmt.Errorf("the agent's key %s is not an Ed25519 public key", keyID)
			}
			return pub, signing.Purpose(k.Purpose), nil
		}
	}
	return nil, "", fmt.Errorf("the agent holds no key %q", keyID)
}

// gatewayCall makes one API call as the institution's principal.
func gatewayCall(ctx context.Context, base, method, path string, body any) (map[string]any, error) {
	raw, err := gatewayDo(ctx, base, method, path, body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if err != nil {
		return out, fmt.Errorf("%w: %v: %v", err, out["code"], out["message"])
	}
	return out, nil
}

// gatewayDo makes one API call and returns the raw response body.
func gatewayDo(ctx context.Context, base, method, path string, body any) ([]byte, error) {
	apiKey := os.Getenv("UKYC_API_KEY")
	if apiKey == "" {
		return nil, errors.New("set UKYC_API_KEY to the institution's issuer_admin API key")
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	if method != http.MethodGet {
		req.Header.Set("Idempotency-Key", "trustctl-"+uuid.NewString())
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if res.StatusCode/100 != 2 {
		return raw, fmt.Errorf("%s %s: %d", method, path, res.StatusCode)
	}
	return raw, nil
}

// registryFromAPI reads the registry's entries as a participant does, and
// projects them: what the log says about every institution and key.
func registryFromAPI(ctx context.Context, base string) (trust.Projection, error) {
	var entries []trust.Entry
	for after := int64(0); ; {
		raw, err := gatewayDo(ctx, base, http.MethodGet, fmt.Sprintf("/api/v1/trust/registry/entries?after_seq=%d&limit=100", after), nil)
		if err != nil {
			return trust.Projection{}, err
		}
		var page struct {
			RegistryID string `json:"registry_id"`
			Entries    []struct {
				LogSeq    int64           `json:"log_seq"`
				EntryType string          `json:"entry_type"`
				Body      json.RawMessage `json:"body"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return trust.Projection{}, fmt.Errorf("read registry entries: %w", err)
		}
		for _, e := range page.Entries {
			entries = append(entries, trust.Entry{RegistryID: page.RegistryID, LogSeq: e.LogSeq, Type: trust.EntryType(e.EntryType), Body: e.Body})
		}
		if len(page.Entries) < 100 {
			break
		}
		after = page.Entries[len(page.Entries)-1].LogSeq
	}
	return trust.Project(entries)
}

// institutionSuspend suspends the institution itself (§30.1): the request
// names the institution's latest registry position, read from the registry,
// and is co-signed by its admin key in the agent. Governance reinstates.
func institutionSuspend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("institution suspend", flag.ContinueOnError)
	af := addAgentFlags(fs)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	institution := fs.String("institution", "", "the institution id the registry assigned")
	reason := fs.String("reason", "", "reason code, e.g. SUSPECTED_KEY_MISUSE")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inst, err := uuid.Parse(*institution)
	if err != nil || *gateway == "" || *reason == "" {
		return errors.New("--gateway, --institution and --reason are required")
	}
	c, err := af.client()
	if err != nil {
		return err
	}
	p, err := registryFromAPI(ctx, *gateway)
	if err != nil {
		return err
	}
	v, ok := p.Institutions[inst]
	if !ok {
		return fmt.Errorf("institution %s is not in the registry", inst)
	}
	rec := trust.SuspensionRecord{RegistryID: *registry, InstitutionID: inst.String(), ReasonCode: *reason, AfterLogSeq: v.LastLogSeq}
	signed, err := rec.Cosign(v.AdminKeyID)
	if err != nil {
		return err
	}
	sig, err := signWith(ctx, c, v.AdminKeyID, signed)
	if err != nil {
		return err
	}
	out, err := gatewayCall(ctx, *gateway, http.MethodPost, "/api/v1/trust/suspensions",
		map[string]any{"reason_code": *reason, "after_log_seq": rec.AfterLogSeq, "admin_signature": sig})
	if err != nil {
		return err
	}
	fmt.Printf("institution %s: %v; governance reinstates it\n", inst, out["state"])
	return nil
}

// agentProveAdmin has the institution's agent sign its admin key's proof of
// possession over the nonce governance was given at registration, and prints
// the signature for governance's /verification call.
func agentProveAdmin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent prove-admin", flag.ContinueOnError)
	af := addAgentFlags(fs)
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	institution := fs.String("institution", "", "the institution id the registry assigned")
	adminKeyID := fs.String("admin-key-id", "", "the institution_admin key registered with the institution")
	nonce := fs.String("nonce", "", "the registration nonce")
	environment := fs.String("environment", "dev", "dev, test or prod")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inst, err := uuid.Parse(*institution)
	if err != nil || *adminKeyID == "" || *nonce == "" {
		return errors.New("--institution, --admin-key-id and --nonce are required")
	}
	c, err := af.client()
	if err != nil {
		return err
	}
	pub, purpose, err := publicKeyOf(ctx, c, *adminKeyID)
	if err != nil {
		return err
	}
	if purpose != signing.PurposeInstitutionAdmin {
		return fmt.Errorf("%s is a %s key, not institution_admin", *adminKeyID, purpose)
	}
	signed, err := trust.PoPFor(*registry, inst, *adminKeyID, purpose, pub, *environment, *nonce)
	if err != nil {
		return err
	}
	sig, err := signWith(ctx, c, *adminKeyID, signed)
	if err != nil {
		return err
	}
	fmt.Println(sig)
	return nil
}

// keyRegister registers one of the institution's keys (§21.4 steps 3–6): a
// nonce from the registry, then the record signed by the new key, the admin
// key and — replacing an ACTIVE key — the key it replaces, each in the agent.
func keyRegister(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("key register", flag.ContinueOnError)
	af := addAgentFlags(fs)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	institution := fs.String("institution", "", "the institution id the registry assigned")
	adminKeyID := fs.String("admin-key-id", "", "the institution's institution_admin key")
	keyID := fs.String("key-id", "", "the new key, held by the agent")
	previous := fs.String("previous", "", "the key it replaces: while ACTIVE, it signs the continuity signature; otherwise it is named for the lineage")
	validDays := fs.Int("valid-days", 365, "declared signing lifetime, at most 365")
	environment := fs.String("environment", "dev", "dev, test or prod")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gateway == "" || *institution == "" || *adminKeyID == "" || *keyID == "" {
		return errors.New("--gateway, --institution, --admin-key-id and --key-id are required")
	}
	c, err := af.client()
	if err != nil {
		return err
	}
	pub, purpose, err := publicKeyOf(ctx, c, *keyID)
	if err != nil {
		return err
	}
	nonce, err := gatewayCall(ctx, *gateway, http.MethodPost, "/api/v1/trust/registry/nonces", nil)
	if err != nil {
		return err
	}
	r := trust.KeyRecord{
		RegistryID: *registry, InstitutionID: *institution, KeyID: *keyID, Purpose: string(purpose), Alg: string(signing.Ed25519),
		PublicKey: base64.RawURLEncoding.EncodeToString(pub), Environment: *environment, PreviousKeyID: *previous,
		ValidUntil:    time.Now().Add(time.Duration(*validDays) * 24 * time.Hour).UTC().Format(time.RFC3339),
		RegistryNonce: fmt.Sprint(nonce["nonce"]),
	}
	pop, err := r.PoP()
	if err != nil {
		return err
	}
	cosign, err := r.Cosign(*adminKeyID)
	if err != nil {
		return err
	}
	body := map[string]any{"record": map[string]any{
		"registry_id": r.RegistryID, "institution_id": r.InstitutionID, "key_id": r.KeyID, "purpose": r.Purpose, "alg": r.Alg,
		"public_key": r.PublicKey, "environment": r.Environment, "previous_key_id": r.PreviousKeyID,
		"valid_until": r.ValidUntil, "registry_nonce": r.RegistryNonce,
	}}
	// The continuity signature first: it is the one the agent may refuse (a
	// disabled predecessor), and a refusal then leaves no other signature made
	// for nothing in the agent's log.
	// An admin key names the current admin key as its predecessor; that key's
	// co-signature is its consent, and there is no continuity signature.
	if *previous != "" && purpose != signing.PurposeInstitutionAdmin {
		// The key being replaced vouches for its successor only while it is
		// ACTIVE. A replacement after a compromise names its predecessor for
		// the lineage, and has no continuity signature to give: that key is
		// revoked, and its agent has dropped it.
		prev, err := gatewayCall(ctx, *gateway, http.MethodGet, "/api/v1/trust/keys/"+*previous, nil)
		if err != nil {
			return err
		}
		if prev["state"] == "ACTIVE" {
			cont, err := r.Continuity()
			if err != nil {
				return err
			}
			if body["continuity_signature"], err = signWith(ctx, c, *previous, cont); err != nil {
				return err
			}
		}
	}
	if body["pop_signature"], err = signWith(ctx, c, r.KeyID, pop); err != nil {
		return err
	}
	if body["admin_signature"], err = signWith(ctx, c, *adminKeyID, cosign); err != nil {
		return err
	}
	out, err := gatewayCall(ctx, *gateway, http.MethodPost, "/api/v1/trust/key-registrations", body)
	if err != nil {
		return err
	}
	fmt.Printf("registered %s (%s): %v at registry position %v; governance activates it\n", r.KeyID, r.Purpose, out["state"], out["registered_log_seq"])
	return nil
}

// keyRevoke revokes one of the institution's own keys, co-signed by its admin
// key in the agent.
func keyRevoke(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("key revoke", flag.ContinueOnError)
	af := addAgentFlags(fs)
	gateway := fs.String("gateway", "", "the gateway's base URL")
	registry := fs.String("registry", os.Getenv("TRUST_REGISTRY_ID"), "registry id; defaults to TRUST_REGISTRY_ID")
	institution := fs.String("institution", "", "the institution id the registry assigned")
	adminKeyID := fs.String("admin-key-id", "", "the institution's institution_admin key")
	keyID := fs.String("key-id", "", "the key to revoke")
	reason := fs.String("reason", "", "SUPERSEDED, COMPROMISED or ADMINISTRATIVE")
	since := fs.Int64("compromised-since", 0, "for COMPROMISED: the first registry position its signatures are suspect from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gateway == "" || *institution == "" || *adminKeyID == "" || *keyID == "" || *reason == "" {
		return errors.New("--gateway, --institution, --admin-key-id, --key-id and --reason are required")
	}
	c, err := af.client()
	if err != nil {
		return err
	}
	rec := trust.RevocationRecord{RegistryID: *registry, InstitutionID: *institution, KeyID: *keyID, RevocationReason: *reason,
		CompromisedSinceLogSeq: *since}
	signed, err := rec.Cosign(*adminKeyID)
	if err != nil {
		return err
	}
	sig, err := signWith(ctx, c, *adminKeyID, signed)
	if err != nil {
		return err
	}
	body := map[string]any{"revocation_reason": *reason, "admin_signature": sig}
	if *since != 0 {
		body["compromised_since_log_seq"] = *since
	}
	out, err := gatewayCall(ctx, *gateway, http.MethodPost, "/api/v1/trust/keys/"+*keyID+"/revoke", body)
	if err != nil {
		return err
	}
	fmt.Printf("revoked %s: %v (%v)\n", *keyID, out["state"], out["revocation_reason"])
	return nil
}
