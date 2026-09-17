package verification

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// Provider is the contract a check worker calls.
//
// Declared in the domain and implemented elsewhere, so the domain never depends
// on a concrete adapter and a stand-in and a real provider stay swappable. The
// depguard rule domain-no-concrete-providers enforces the direction (ADR-013).
type Provider interface {
	// ID is the provider identifier recorded on checks and evidence.
	ID() string
	// Provenance describes this provider for every finding it produces, and for
	// the exhaustion record when it produces none.
	Provenance() Provenance
	// Evaluate performs one check. It runs outside any transaction and must
	// honour ctx's deadline.
	//
	// A returned error is classified by IsPermanent: a permanent error goes
	// straight to exhaustion, anything else is retried as a new attempt. A
	// deadline exceeded is recorded as a timeout.
	Evaluate(ctx context.Context, req ProviderRequest) (Finding, error)
}

// ProviderRequest is what a provider is asked to evaluate.
//
// It names the subject by reference only. Where the provider needs content — a
// document, a capture — it fetches it through a purpose-of-use-authorised read,
// never from a value carried in a queue message.
type ProviderRequest struct {
	TenantID      uuid.UUID
	InstitutionID uuid.UUID
	SessionID     uuid.UUID
	CheckID       uuid.UUID
	CheckType     EvidenceType
	SubjectRef    string
	AttemptNo     int
}

// permanentError marks a failure retrying cannot fix.
type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent marks a provider error as one retrying cannot fix: a refused
// credential, a malformed configuration, an unsupported check type.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// IsPermanent reports whether an error was marked Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

// Providers resolves a provider by id.
type Providers interface {
	Provider(id string) (Provider, bool)
}

// ProviderSet is a fixed map of providers, keyed by id.
type ProviderSet map[string]Provider

// NewProviderSet builds a set, refusing duplicate ids.
func NewProviderSet(providers ...Provider) (ProviderSet, error) {
	set := ProviderSet{}
	for _, p := range providers {
		if p == nil {
			return nil, errors.New("verification: a nil provider")
		}
		if _, dup := set[p.ID()]; dup {
			return nil, errors.New("verification: two providers share the id " + p.ID())
		}
		set[p.ID()] = p
	}
	return set, nil
}

// Provider implements Providers.
func (s ProviderSet) Provider(id string) (Provider, bool) {
	p, ok := s[id]
	return p, ok
}
