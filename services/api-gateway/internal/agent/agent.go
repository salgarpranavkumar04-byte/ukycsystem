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
	// PerMinute and PerDay cap signatures; a breach refuses and alerts (§20.3).
	PerMinute int
	PerDay    int
	Logger    *slog.Logger
}

// Key is a signing key the agent holds.
type Key interface {
	signing.Signer
	PublicKey() ed25519.PublicKey
}

// Agent signs.
type Agent struct {
	cfg     Config
	keys    map[signing.Purpose]Key
	log     *SigningLog
	limiter *limiter
}

// New builds an agent. Every key must be one its mode may hold, one per purpose.
func New(cfg Config, keys []Key, log *SigningLog) (*Agent, error) {
	allowed, ok := modePurposes[cfg.Mode]
	switch {
	case !ok:
		return nil, fmt.Errorf("agent: unknown mode %q", cfg.Mode)
	case cfg.Mode == ModeInstitution && strings.TrimSpace(cfg.InstitutionID) == "":
		return nil, errors.New("agent: an institution agent names its institution")
	case cfg.Mode == ModeTrust && !registryIDPattern.MatchString(cfg.RegistryID):
		return nil, errors.New("agent: a trust agent names its registry")
	case log == nil:
		return nil, errors.New("agent: an agent keeps a signing log")
	case cfg.PerMinute <= 0 || cfg.PerDay <= 0:
		return nil, errors.New("agent: rate limits are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	byPurpose := map[signing.Purpose]Key{}
	for _, k := range keys {
		if !allowed[k.Purpose()] {
			return nil, fmt.Errorf("agent: a %s agent does not hold %s keys", cfg.Mode, k.Purpose())
		}
		if _, dup := byPurpose[k.Purpose()]; dup {
			return nil, fmt.Errorf("agent: two %s keys; an agent signs with one key per purpose", k.Purpose())
		}
		byPurpose[k.Purpose()] = k
	}
	if len(byPurpose) == 0 {
		return nil, errors.New("agent: no keys")
	}
	return &Agent{cfg: cfg, keys: byPurpose, log: log, limiter: newLimiter(cfg.PerMinute, cfg.PerDay)}, nil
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
	if !a.limiter.allow(time.Now()) {
		a.cfg.Logger.Error("signing rate limit reached", "mode", string(a.cfg.Mode), "ctx", string(obj.Ctx),
			"per_minute", a.cfg.PerMinute, "per_day", a.cfg.PerDay)
		return SignResponse{}, refuse(ReasonRateLimited, "the signing rate limit is reached")
	}

	sig, err := key.Sign(signed)
	if err != nil {
		return SignResponse{}, fmt.Errorf("agent: sign: %w", err)
	}
	sum := sha256.Sum256(signed)
	rec, err := a.log.Append(LogRecord{
		Ctx: string(obj.Ctx), KeyID: key.KeyID(), ObjectHash: base64.RawURLEncoding.EncodeToString(sum[:]),
		JobID: az.JobID, RequestID: az.RequestID, RequestedBy: az.RequestedBy,
	})
	if err != nil {
		// A signature the log does not record is never released.
		return SignResponse{}, refuse(ReasonSigningLogError, "%v", err)
	}
	return SignResponse{Signature: base64.RawURLEncoding.EncodeToString(sig), KeyID: key.KeyID(), AgentCounter: rec.Counter}, nil
}

// keyFor chooses the key a request may be signed with. Every context has one
// purpose that signs it, except a proof of possession: that is signed by the
// key it proves, whatever the key's purpose, and must name exactly that key.
func (a *Agent) keyFor(obj signing.Object) (Key, *Refusal) {
	if obj.Ctx == signing.CtxKeyRegistrationPoP {
		for _, k := range a.keys {
			if k.KeyID() != obj.Hdr.KeyID || obj.Hdr.Alg != k.Algorithm() {
				continue
			}
			var p signing.PoPPayload
			if err := json.Unmarshal(obj.Payload, &p); err != nil {
				return nil, refuse(ReasonSchemaInvalid, "the proof of possession does not parse")
			}
			if p.KeyID != k.KeyID() || p.Purpose != string(k.Purpose()) ||
				p.PublicKey != base64.RawURLEncoding.EncodeToString(k.PublicKey()) {
				return nil, refuse(ReasonSchemaInvalid, "the proof of possession does not describe key %s", k.KeyID())
			}
			return k, nil
		}
		return nil, refuse(ReasonWrongKey, "this agent holds no key %q to prove", obj.Hdr.KeyID)
	}
	purpose, ok := signing.PurposeFor(obj.Ctx)
	key := a.keys[purpose]
	if !ok || key == nil || !purpose.Allows(obj.Ctx) {
		return nil, refuse(ReasonWrongKey, "this agent holds no key that may sign %q", obj.Ctx)
	}
	if obj.Hdr.KeyID != key.KeyID() || obj.Hdr.Alg != key.Algorithm() {
		return nil, refuse(ReasonWrongKey, "the header names key %q (%s); this agent's %s key is %q",
			obj.Hdr.KeyID, obj.Hdr.Alg, purpose, key.KeyID())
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

// PublicKeys lists the agent's keys.
func (a *Agent) PublicKeys() []PublicKey {
	out := make([]PublicKey, 0, len(a.keys))
	for _, p := range []signing.Purpose{
		signing.PurposeRegistryOps, signing.PurposeTrustLog, signing.PurposePresentationBinding,
		signing.PurposeInstitutionAdmin, signing.PurposeCredentialSigning, signing.PurposeStatusSigning,
	} {
		if k, ok := a.keys[p]; ok {
			out = append(out, PublicKey{KeyID: k.KeyID(), Purpose: string(p), Algorithm: string(k.Algorithm()),
				Public: base64.RawURLEncoding.EncodeToString(k.PublicKey())})
		}
	}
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
