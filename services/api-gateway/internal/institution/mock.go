package institution

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
)

// Mock is a set of separate in-memory institutions, each holding only its own
// objects, for unit tests. Release runs here as the institution's code, not as
// uKYC's. Real institutions run cmd/institution-node.
type Mock struct {
	mu     sync.RWMutex
	vaults map[uuid.UUID]map[string][]byte
	nonces map[uuid.UUID]map[string]bool
	auth   AuthorizationKey
	now    func() time.Time
}

// NewMock builds the mock institutions. auth is the uKYC key their release
// code trusts.
func NewMock(auth AuthorizationKey) *Mock {
	return &Mock{vaults: map[uuid.UUID]map[string][]byte{}, nonces: map[uuid.UUID]map[string]bool{}, auth: auth,
		now: time.Now}
}

func key(kind Kind, id string) string { return string(kind) + "/" + id }

// Put implements Store.
func (m *Mock) Put(_ context.Context, institutionID uuid.UUID, kind Kind, id string, value []byte) error {
	if institutionID == uuid.Nil || id == "" || len(value) == 0 {
		return errors.New("institution: a stored object names its institution and id and has content")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.vaults[institutionID]
	if v == nil {
		v = map[string][]byte{}
		m.vaults[institutionID] = v
	}
	if existing, ok := v[key(kind, id)]; ok {
		if bytes.Equal(existing, value) {
			return nil
		}
		return fmt.Errorf("institution: %s %s is already stored with other content", kind, id)
	}
	v[key(kind, id)] = slices.Clone(value)
	return nil
}

// Get implements Store. Another institution's object does not exist.
func (m *Mock) Get(_ context.Context, institutionID uuid.UUID, kind Kind, id string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	value, ok := m.vaults[institutionID][key(kind, id)]
	if !ok {
		return nil, ErrNotFound
	}
	return slices.Clone(value), nil
}

// Count is how many objects of a kind an institution holds, for tests.
func (m *Mock) Count(institutionID uuid.UUID, kind Kind) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for k := range m.vaults[institutionID] {
		if strings.HasPrefix(k, string(kind)+"/") {
			n++
		}
	}
	return n
}

// TrustAuthorizations sets the uKYC key the mock institutions' release code
// trusts.
func (m *Mock) TrustAuthorizations(k AuthorizationKey) {
	m.mu.Lock()
	m.auth = k
	m.mu.Unlock()
}

// Release implements Store.
func (m *Mock) Release(ctx context.Context, institutionID uuid.UUID, sa SignedAuthorization) (hpke.Package, error) {
	m.mu.RLock()
	trusted := m.auth
	m.mu.RUnlock()
	return ReleaseFrom(ctx, mockBackend{m, institutionID}, trusted, sa, m.now())
}

// FetchCapture implements Store: the mock keeps captures as KindCapture
// objects; a node issues a grant first.
func (m *Mock) FetchCapture(ctx context.Context, institutionID uuid.UUID, captureRef string) ([]byte, error) {
	return m.Get(ctx, institutionID, KindCapture, captureRef)
}

type mockBackend struct {
	m    *Mock
	inst uuid.UUID
}

func (b mockBackend) Get(ctx context.Context, kind Kind, id string) ([]byte, error) {
	return b.m.Get(ctx, b.inst, kind, id)
}

func (b mockBackend) DocumentByDigest(_ context.Context, digest string) ([]byte, error) {
	b.m.mu.RLock()
	defer b.m.mu.RUnlock()
	for k, v := range b.m.vaults[b.inst] {
		if strings.HasPrefix(k, string(KindSourceDocument)+"/") && digestOf(signedBytesOf(v)) == digest {
			return slices.Clone(v), nil
		}
	}
	return nil, errors.New("institution: no document with the authorized digest")
}

func (b mockBackend) UseNonce(_ context.Context, nonce string) error {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	if b.m.nonces[b.inst] == nil {
		b.m.nonces[b.inst] = map[string]bool{}
	}
	if b.m.nonces[b.inst][nonce] {
		return ErrReplayed
	}
	b.m.nonces[b.inst][nonce] = true
	return nil
}
