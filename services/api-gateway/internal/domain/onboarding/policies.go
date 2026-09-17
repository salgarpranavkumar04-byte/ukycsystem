package onboarding

import (
	"fmt"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/domain/policy"
)

// PolicySet holds each institution's policies by version.
//
// A session freezes the policy version it was created under (§30.4), so a
// policy loaded mid-flight never changes how an open session is judged. The
// set therefore keeps every loaded version, and refuses two different files
// claiming one version: a changed rule is a new version, never a replaced one.
type PolicySet struct {
	versions map[uuid.UUID]map[string]*policy.Policy
	current  map[uuid.UUID]*policy.Policy
}

// NewPolicySet builds a set. For each institution, the last policy given is the
// one new sessions are created under.
func NewPolicySet(policies ...*policy.Policy) (*PolicySet, error) {
	s := &PolicySet{versions: map[uuid.UUID]map[string]*policy.Policy{}, current: map[uuid.UUID]*policy.Policy{}}
	for _, p := range policies {
		if p == nil {
			return nil, fmt.Errorf("onboarding: a nil policy")
		}
		inst := p.InstitutionID()
		if s.versions[inst] == nil {
			s.versions[inst] = map[string]*policy.Policy{}
		}
		if existing, ok := s.versions[inst][p.Version()]; ok && existing.Digest() != p.Digest() {
			return nil, fmt.Errorf("onboarding: two different policy files claim %s for institution %s", p.Version(), inst)
		}
		s.versions[inst][p.Version()] = p
		s.current[inst] = p
	}
	return s, nil
}

// Current is the policy new sessions are created under.
func (s *PolicySet) Current(institutionID uuid.UUID) (*policy.Policy, error) {
	p, ok := s.current[institutionID]
	if !ok {
		return nil, fmt.Errorf("onboarding: no policy loaded for institution %s", institutionID)
	}
	return p, nil
}

// Version is the policy a session was created under.
func (s *PolicySet) Version(institutionID uuid.UUID, version string) (*policy.Policy, error) {
	p, ok := s.versions[institutionID][version]
	if !ok {
		return nil, fmt.Errorf("onboarding: policy %s for institution %s is not loaded; a session is judged only under the version it froze", version, institutionID)
	}
	return p, nil
}
