// Package agent is the signing agent (docs/phase-1/06-signatures-trust-registry-
// keys.md §20.3, ADR-018): a separate process that holds signing keys on its own
// secrets mount and signs only what the key's purpose, the caller's
// institution and the artefact's schema allow.
//
// Two modes. An institution agent holds one institution's keys
// (institution_admin, credential_signing, status_signing) and signs only in that
// institution's name. A trust agent holds the platform's online keys
// (registry_ops, trust_log, presentation_binding) and signs only for its
// deployment's registry.
//
// The core never loads these keys. It sends canonical signing-object bytes and
// an authorization naming the job, the request and the principal; the agent
// re-checks everything, records what it signed in a hash-chained signing log,
// and only then returns the signature.
package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"ukyc/services/api-gateway/internal/crypto/canonjson"
	"ukyc/services/api-gateway/internal/crypto/signing"
)

// Mode is what an agent signs for.
type Mode string

// Modes.
const (
	ModeTrust       Mode = "trust"
	ModeInstitution Mode = "institution"
)

var modePurposes = map[Mode]map[signing.Purpose]bool{
	ModeTrust: {
		signing.PurposeRegistryOps: true, signing.PurposeTrustLog: true, signing.PurposePresentationBinding: true,
	},
	ModeInstitution: {
		signing.PurposeInstitutionAdmin: true, signing.PurposeCredentialSigning: true, signing.PurposeStatusSigning: true,
	},
}

// Config configures an agent.
type Config struct {
	Mode Mode
	// InstitutionID is the institution an institution agent signs for.
	InstitutionID string
	// RegistryID is the trust domain a trust agent signs for.
	RegistryID string
	// Environment is dev, test or prod: an institution agent signs credentials
	// for this environment only (§20.3).
	Environment string
	// PerMinute and PerDay cap signatures; a breach refuses and alerts (§20.3).
	PerMinute int
	PerDay    int
	Logger    *slog.Logger
	// ApprovalKey is the institution's approval *public* key (P2.9, OD-17).
	//
	// When set, every signature needs an approval signed by the matching
	// private key — which this agent never holds, and must not: an approval
	// the agent could mint would be no protection, because the platform asks
	// the agent for signatures. Set it and a compromised platform can forge
	// only inside a window the institution opened, up to a count it allowed.
	//
	// Empty keeps the Phase 1 behaviour, where the platform's request is
	// trusted and reconciliation catches abuse afterwards (R-21). That is a
	// weaker position and is recorded as such.
	ApprovalKey ed25519.PublicKey
	// Now overrides the clock, for tests.
	Now func() time.Time
}

// Key is a signing key the agent holds.
type Key interface {
	signing.Signer
	PublicKey() ed25519.PublicKey
}

// Agent signs.
type Agent struct {
	cfg     Config
	mu      sync.RWMutex
	keys    map[string]Key // by key id
	log     *SigningLog
	limiter *limiter
	// approvals is nil unless the institution pinned an approval key.
	approvals *approvals
}

// RequiresApproval reports whether this agent refuses an unapproved request.
func (a *Agent) RequiresApproval() bool { return a.approvals != nil }

// refundApproval returns a spent signature when the request failed after
// taking it. An institution's allowance counts signatures the agent released,
// not attempts it abandoned.
func (a *Agent) refundApproval(approval Approval) {
	if a.approvals != nil && approval.ApprovalID != "" {
		a.approvals.refund(approval.ApprovalID)
	}
}

// New builds an agent. Every key must be one its mode may hold.
//
// A trust agent holds one key per purpose: the core finds it by purpose. An
// institution agent may hold several of a purpose — during a rotation it holds
// the ACTIVE key, which signs the continuity signature, and its successor,
// which proves possession of itself (§26.1) — and signs with the one a request
// names.
func New(cfg Config, keys []Key, log *SigningLog) (*Agent, error) {
	switch _, ok := modePurposes[cfg.Mode]; {
	case !ok:
		return nil, fmt.Errorf("agent: unknown mode %q", cfg.Mode)
	case cfg.Mode == ModeInstitution && strings.TrimSpace(cfg.InstitutionID) == "":
		return nil, errors.New("agent: an institution agent names its institution")
	case cfg.Mode == ModeInstitution && cfg.Environment != "dev" && cfg.Environment != "test" && cfg.Environment != "prod":
		return nil, errors.New("agent: an institution agent names its environment: dev, test or prod")
	case cfg.Mode == ModeTrust && !registryIDPattern.MatchString(cfg.RegistryID):
		return nil, errors.New("agent: a trust agent names its registry")
	case log == nil:
		return nil, errors.New("agent: an agent keeps a signing log")
	case cfg.PerMinute <= 0 || cfg.PerDay <= 0:
		return nil, errors.New("agent: rate limits are required")
	case len(cfg.ApprovalKey) > 0 && cfg.Mode != ModeInstitution:
		// The platform's own agent has no institution standing outside it to
		// grant permission, so an approval key here would be theatre.
		return nil, errors.New("agent: only an institution agent takes an approval key")
	case len(cfg.ApprovalKey) > 0 && len(cfg.ApprovalKey) != ed25519.PublicKeySize:
		return nil, errors.New("agent: the approval key is not an Ed25519 public key")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	a := &Agent{cfg: cfg, log: log, limiter: newLimiter(cfg.PerMinute, cfg.PerDay)}
	if len(cfg.ApprovalKey) > 0 {
		a.approvals = newApprovals(cfg.ApprovalKey, cfg.Now)
	}
	byID, err := a.keySet(keys)
	if err != nil {
		return nil, err
	}
	if len(byID) == 0 {
		return nil, errors.New("agent: no keys")
	}
	a.keys = byID
	return a, nil
}

func (a *Agent) keySet(keys []Key) (map[string]Key, error) {
	allowed := modePurposes[a.cfg.Mode]
	byID := map[string]Key{}
	perPurpose := map[signing.Purpose]int{}
	for _, k := range keys {
		if !allowed[k.Purpose()] {
			return nil, fmt.Errorf("agent: a %s agent does not hold %s keys", a.cfg.Mode, k.Purpose())
		}
		if _, dup := byID[k.KeyID()]; dup {
			return nil, fmt.Errorf("agent: two keys named %q", k.KeyID())
		}
		byID[k.KeyID()] = k
		perPurpose[k.Purpose()]++
		if a.cfg.Mode == ModeTrust && perPurpose[k.Purpose()] > 1 {
			return nil, fmt.Errorf("agent: two %s keys; a trust agent signs with one key per purpose", k.Purpose())
		}
	}
	return byID, nil
}

// Reload replaces the keys the agent holds: a new version the keyring has
// gained, or one an operator has disabled (§30.2: on a compromise the agent
// disables the key locally at once, whatever the registry says). An empty set
// is allowed — the agent then refuses everything — so a reload that finds
// nothing usable fails closed rather than keeping stale keys.
func (a *Agent) Reload(keys []Key) error {
	byID, err := a.keySet(keys)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.keys = byID
	a.mu.Unlock()
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	a.cfg.Logger.Info("signing keys reloaded", "mode", string(a.cfg.Mode), "key_ids", ids)
	return nil
}

// Authorization names who asked for a signature and why (§20.3).
type Authorization struct {
	JobID       string `json:"job_id"`
	RequestID   string `json:"request_id"`
	RequestedBy string `json:"requested_by"`
}

// SignRequest is a request to sign canonical signing-object bytes.
type SignRequest struct {
	SigningObject string        `json:"signing_object"`
	Authorization Authorization `json:"authorization"`
	// Approval is the institution's own permission for this request (P2.9).
	// Required where the agent was given an approval key; ignored where it
	// was not, so an older caller is not broken by a field it does not send.
	Approval SignedApproval `json:"approval"`
}

// SignResponse is a signature and the log position that records it.
type SignResponse struct {
	Signature    string `json:"signature"`
	KeyID        string `json:"key_id"`
	AgentCounter int64  `json:"agent_counter"`
}

// Refusal is a request the agent will not sign. Reason is a code, safe to
// return and to log.
type Refusal struct {
	Reason string
	Detail string
}

func (r *Refusal) Error() string { return "agent: refused (" + r.Reason + "): " + r.Detail }

func refuse(reason, format string, args ...any) *Refusal {
	return &Refusal{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Refusal reasons.
const (
	ReasonUnauthorized    = "AUTHORIZATION_MISSING"
	ReasonMalformed       = "OBJECT_MALFORMED"
	ReasonNonCanonical    = "OBJECT_NON_CANONICAL"
	ReasonContextRefused  = "CONTEXT_NOT_SIGNED_HERE"
	ReasonWrongKey        = "KEY_NOT_HELD"
	ReasonForeignIssuer   = "FOREIGN_INSTITUTION"
	ReasonSchemaInvalid   = "PAYLOAD_SCHEMA_INVALID"
	ReasonRateLimited     = "RATE_LIMITED"
	ReasonSigningLogError = "SIGNING_LOG_UNAVAILABLE"
)

const maxObjectBytes = 64 * 1024

// Sign checks a request and signs it. The checks run in order, cheapest and
// most basic first; nothing is signed until all pass and the signing log has
// durably recorded the signature.
func (a *Agent) Sign(req SignRequest) (SignResponse, error) {
	az := req.Authorization
	if strings.TrimSpace(az.JobID) == "" || strings.TrimSpace(az.RequestID) == "" || strings.TrimSpace(az.RequestedBy) == "" {
		return SignResponse{}, refuse(ReasonUnauthorized, "a signature request names its job, request and principal")
	}
	signed, err := base64.RawURLEncoding.DecodeString(req.SigningObject)
	if err != nil || len(signed) == 0 || len(signed) > maxObjectBytes {
		return SignResponse{}, refuse(ReasonMalformed, "the signing object is not base64url of at most %d bytes", maxObjectBytes)
	}
	// The agent signs only bytes that are their own canonical form. It never
	// rebuilds an object from parsed parts: that would sign something the
	// caller did not send.
	canonical, err := canonjson.Canonicalize(signed)
	if err != nil || !bytes.Equal(canonical, signed) {
		return SignResponse{}, refuse(ReasonNonCanonical, "the signing object is not in canonical form")
	}
	var obj signing.Object
	if err := json.Unmarshal(signed, &obj); err != nil {
		return SignResponse{}, refuse(ReasonMalformed, "the signing object does not parse")
	}

	sc, ok := schemas[obj.Ctx]
	if !ok || !modeAllows(sc.modes, a.cfg.Mode) {
		return SignResponse{}, refuse(ReasonContextRefused, "a %s agent does not sign %q", a.cfg.Mode, obj.Ctx)
	}
	if obj.Hdr.Typ != sc.typ {
		return SignResponse{}, refuse(ReasonSchemaInvalid, "context %q carries type %q, not %q", obj.Ctx, obj.Hdr.Typ, sc.typ)
	}
	key, refusal := a.keyFor(obj)
	if refusal != nil {
		return SignResponse{}, refusal
	}
	switch a.cfg.Mode {
	case ModeTrust:
		if obj.Hdr.IssuerInstitutionID != "" {
			return SignResponse{}, refuse(ReasonForeignIssuer, "a platform key does not sign in an institution's name")
		}
	case ModeInstitution:
		if obj.Hdr.IssuerInstitutionID != a.cfg.InstitutionID {
			return SignResponse{}, refuse(ReasonForeignIssuer, "this agent signs for institution %s only", a.cfg.InstitutionID)
		}
	}
	if err := sc.check(a.cfg, obj.Payload); err != nil {
		return SignResponse{}, refuse(ReasonSchemaInvalid, "%v", err)
	}
	// The institution's own permission (P2.9). Verified before the rate limiter
	// so an unapproved caller cannot burn the limit, and spent after it so an
	// approval is not consumed by a request the limiter then refuses.
	var approval Approval
	if a.approvals != nil {
		approval, err = a.approvals.verify(req.Approval, a.cfg.InstitutionID, a.cfg.Environment,
			string(key.Purpose()), az.RequestedBy)
		if err != nil {
			return SignResponse{}, err
		}
	}
	if !a.limiter.allow(time.Now()) {
		a.cfg.Logger.Error("signing rate limit reached", "mode", string(a.cfg.Mode), "ctx", string(obj.Ctx),
			"per_minute", a.cfg.PerMinute, "per_day", a.cfg.PerDay)
		return SignResponse{}, refuse(ReasonRateLimited, "the signing rate limit is reached")
	}
	if a.approvals != nil {
		if err := a.approvals.spend(approval); err != nil {
			return SignResponse{}, err
		}
	}

	sig, err := key.Sign(signed)
	if err != nil {
		a.refundApproval(approval)
		return SignResponse{}, fmt.Errorf("agent: sign: %w", err)
	}
	sum := sha256.Sum256(signed)
	rec, err := a.log.Append(LogRecord{
		Ctx: string(obj.Ctx), KeyID: key.KeyID(), ObjectHash: base64.RawURLEncoding.EncodeToString(sum[:]),
		JobID: az.JobID, RequestID: az.RequestID, RequestedBy: az.RequestedBy,
		ApprovalID: approval.ApprovalID,
	})
	if err != nil {
		// A signature the log does not record is never released.
		a.refundApproval(approval)
		return SignResponse{}, refuse(ReasonSigningLogError, "%v", err)
	}
	return SignResponse{Signature: base64.RawURLEncoding.EncodeToString(sig), KeyID: key.KeyID(), AgentCounter: rec.Counter}, nil
}

// keyFor chooses the key a request may be signed with: the one its header
// names, which the agent must hold. Every context has one purpose that signs
// it, except two a key signs about itself, whatever its purpose: a proof of
// possession, which must describe exactly that key, and a continuity
// signature, which must name it as the predecessor of a key of its purpose.
func (a *Agent) keyFor(obj signing.Object) (Key, *Refusal) {
	a.mu.RLock()
	key, held := a.keys[obj.Hdr.KeyID]
	a.mu.RUnlock()
	if !held || obj.Hdr.Alg != key.Algorithm() {
		return nil, refuse(ReasonWrongKey, "this agent holds no key %q (%s)", obj.Hdr.KeyID, obj.Hdr.Alg)
	}
	switch obj.Ctx {
	case signing.CtxKeyRegistrationPoP:
		var p signing.PoPPayload
		if err := json.Unmarshal(obj.Payload, &p); err != nil {
			return nil, refuse(ReasonSchemaInvalid, "the proof of possession does not parse")
		}
		if p.KeyID != key.KeyID() || p.Purpose != string(key.Purpose()) ||
			p.PublicKey != base64.RawURLEncoding.EncodeToString(key.PublicKey()) {
			return nil, refuse(ReasonSchemaInvalid, "the proof of possession does not describe key %s", key.KeyID())
		}
		return key, nil
	case signing.CtxKeyContinuity:
		var p signing.ContinuityPayload
		if err := json.Unmarshal(obj.Payload, &p); err != nil {
			return nil, refuse(ReasonSchemaInvalid, "the continuity signature does not parse")
		}
		if p.PredecessorKeyID != key.KeyID() || p.Purpose != string(key.Purpose()) {
			return nil, refuse(ReasonSchemaInvalid, "key %s vouches only for a successor of its own purpose, as itself", key.KeyID())
		}
		return key, nil
	}
	purpose, ok := signing.PurposeFor(obj.Ctx)
	if !ok || key.Purpose() != purpose || !purpose.Allows(obj.Ctx) {
		return nil, refuse(ReasonWrongKey, "key %q is a %s key; %q is signed by a %s key", key.KeyID(), key.Purpose(), obj.Ctx, purpose)
	}
	return key, nil
}

func modeAllows(modes []Mode, m Mode) bool {
	for _, x := range modes {
		if x == m {
			return true
		}
	}
	return false
}

// PublicKey describes a key the agent holds.
type PublicKey struct {
	KeyID     string `json:"key_id"`
	Purpose   string `json:"purpose"`
	Algorithm string `json:"alg"`
	Public    string `json:"public_key"`
}

// PublicKeys lists the agent's keys, by purpose and then key id.
func (a *Agent) PublicKeys() []PublicKey {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]PublicKey, 0, len(a.keys))
	for _, k := range a.keys {
		out = append(out, PublicKey{KeyID: k.KeyID(), Purpose: string(k.Purpose()), Algorithm: string(k.Algorithm()),
			Public: base64.RawURLEncoding.EncodeToString(k.PublicKey())})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Purpose != out[j].Purpose {
			return out[i].Purpose < out[j].Purpose
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

// limiter enforces fixed per-minute and per-day ceilings.
type limiter struct {
	mu                  sync.Mutex
	perMinute, perDay   int
	minute, day         int64
	inMinute, inDayUsed int
}

func newLimiter(perMinute, perDay int) *limiter {
	return &limiter{perMinute: perMinute, perDay: perDay}
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	minute, day := now.Unix()/60, now.Unix()/86400
	if minute != l.minute {
		l.minute, l.inMinute = minute, 0
	}
	if day != l.day {
		l.day, l.inDayUsed = day, 0
	}
	if l.inMinute >= l.perMinute || l.inDayUsed >= l.perDay {
		return false
	}
	l.inMinute++
	l.inDayUsed++
	return true
}
