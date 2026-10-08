package testenv

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
	"ukyc/services/api-gateway/internal/domain/credential"
)

// Agents stands in for INSTITUTION_AGENTS: each institution's own signing
// agent, in process, so everything issuance signs passes the agent's schema
// first. A test can take them all down.
type Agents struct {
	mu   sync.Mutex
	by   map[uuid.UUID]*agent.Agent
	down bool
}

// NewAgents builds an empty set of agents.
func NewAgents() *Agents { return &Agents{by: map[uuid.UUID]*agent.Agent{}} }

// Add gives an institution its agent, holding keys, in an environment. A
// second Add for one institution replaces its agent.
func (a *Agents) Add(t testing.TB, institutionID uuid.UUID, env string, keys ...agent.Key) {
	t.Helper()
	log, err := agent.OpenSigningLog(filepath.Join(t.TempDir(), "signing-log.jsonl"))
	must(t, err)
	ag, err := agent.New(agent.Config{Mode: agent.ModeInstitution, InstitutionID: institutionID.String(), Environment: env,
		PerMinute: 1000, PerDay: 10000}, keys, log)
	must(t, err)
	a.mu.Lock()
	a.by[institutionID] = ag
	a.mu.Unlock()
}

// Remove takes one institution's agent away, so nothing of that institution's
// can be signed — an agent that is down, or a deployment that never had one.
func (a *Agents) Remove(institutionID uuid.UUID) {
	a.mu.Lock()
	delete(a.by, institutionID)
	a.mu.Unlock()
}

// SetDown makes every agent unreachable, or reachable again.
func (a *Agents) SetDown(down bool) { a.mu.Lock(); a.down = down; a.mu.Unlock() }

// Sign implements credential.Signers.
func (a *Agents) Sign(_ context.Context, institutionID uuid.UUID, _ string, signed []byte, jobID string) (credential.Signature, error) {
	a.mu.Lock()
	ag, down := a.by[institutionID], a.down
	a.mu.Unlock()
	if down {
		return credential.Signature{}, errors.New("dial tcp: the agent is not answering")
	}
	if ag == nil {
		return credential.Signature{}, &credential.AgentRefusal{Code: "NO_AGENT"}
	}
	resp, err := ag.Sign(agent.SignRequest{SigningObject: base64.RawURLEncoding.EncodeToString(signed),
		Authorization: agent.Authorization{JobID: jobID, RequestID: uuid.NewString(), RequestedBy: "svc_issuance"}})
	var refusal *agent.Refusal
	if errors.As(err, &refusal) {
		return credential.Signature{}, &credential.AgentRefusal{Code: refusal.Reason}
	}
	if err != nil {
		return credential.Signature{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(resp.Signature)
	return credential.Signature{Bytes: sig, AgentCounter: resp.AgentCounter}, err
}

// Issuing wires issuance into the stack before its server is built: a
// trust_log key certified in its registry, in-process agents, the issuer and
// the status-list publisher. Every IssuingTenant made after should have its
// keys added to the returned agents.
func (s *Stack) Issuing(t testing.TB) *Agents {
	t.Helper()
	_, receipts := s.TrustLog(t)
	agents := NewAgents()
	var err error
	s.Issuer, err = credential.NewIssuer(s.App, s.Pool, s.Keys, s.Blocks, s.Policies, agents, receipts, credential.Options{
		Env: "dev", RegistryID: s.Registry.RegistryID(), ActorID: "svc_issuance", Name: "testenv-" + uuid.NewString()[:8],
		MaxAttempts: 3, BackoffBase: time.Millisecond, BackoffMax: time.Millisecond,
	})
	must(t, err)
	if s.Institutions != nil {
		s.Issuer = s.Issuer.WithCustody(s.Institutions)
	}
	s.Publisher, err = credential.NewPublisher(s.App, s.Pool, agents, s.Registry, credential.PublisherOptions{RegistryID: s.Registry.RegistryID()})
	must(t, err)
	// A change re-issues through the same issuer that signed in the first place,
	// which exists only once this stack issues at all.
	s.Changes = s.Changes.WithReissuer(s.Issuer)
	s.agents = agents
	return agents
}
