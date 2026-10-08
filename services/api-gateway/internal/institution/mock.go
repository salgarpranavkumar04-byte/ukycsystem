package institution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/crypto/hpke"
	"ukyc/services/api-gateway/internal/crypto/signing"
	"ukyc/services/api-gateway/internal/portable"
)

// Mock is a set of separate in-memory institutions — Apex Bank, Nova Finance —
// each holding only its own objects. It stands in for each institution's own
// systems: Release runs here as the institution's code, not as uKYC's.
type Mock struct {
	mu     sync.RWMutex
	vaults map[uuid.UUID]map[string][]byte
	auth   AuthorizationKey
	now    func() time.Time
}

// NewMock builds the mock institutions. auth is the uKYC key their release
// code trusts.
func NewMock(auth AuthorizationKey) *Mock {
	return &Mock{vaults: map[uuid.UUID]map[string][]byte{}, auth: auth, now: time.Now}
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

// Count is how many objects of a kind an institution holds, for drills.
func (m *Mock) Count(institutionID uuid.UUID, kind Kind) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	prefix := string(kind) + "/"
	for k := range m.vaults[institutionID] {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

// Release implements Store: the institution checks uKYC's authorization, keeps
// only the authorized claim openings, and seals the result to the relier's
// one-time key. It learns a request id and a key, never which relier asked.
func (m *Mock) Release(ctx context.Context, institutionID uuid.UUID, sa SignedAuthorization) (hpke.Package, error) {
	m.mu.RLock()
	trusted := m.auth
	m.mu.RUnlock()
	a, err := VerifyAuthorization(trusted, sa, m.now())
	if err != nil {
		return hpke.Package{}, err
	}
	cred, err := m.Get(ctx, institutionID, KindCredential, a.CredentialID)
	if err != nil {
		return hpke.Package{}, err
	}
	raw, err := m.Get(ctx, institutionID, KindCredentialOpenings, a.CredentialID)
	if err != nil {
		return hpke.Package{}, err
	}
	openings, err := SelectOpenings(raw, a.Claims)
	if err != nil {
		return hpke.Package{}, err
	}
	pub, err := hpke.ParsePublicKey(a.RecipientKey)
	if err != nil {
		return hpke.Package{}, fmt.Errorf("institution: the recipient key: %w", err)
	}
	plain, err := json.Marshal(Released{Credential: cred, Openings: openings})
	if err != nil {
		return hpke.Package{}, err
	}
	return hpke.Seal(RecipientLabel, a.RequestID, pub, Binding(a), plain)
}

// RecipientLabel stands where a package would name its recipient institution:
// a released package is addressed to a one-time key, not to an institution.
const RecipientLabel = "relier"

// Binding is what a released package is bound to.
func Binding(a Authorization) hpke.Binding {
	return hpke.Binding{PresentationID: a.RequestID, AuthorizationID: a.AuthorizationID, DisclosedClaimNames: a.Claims}
}

// VerifyAuthorization checks uKYC's signature under the presentation_binding
// key the institution trusts, and the authorization's expiry.
func VerifyAuthorization(k AuthorizationKey, sa SignedAuthorization, now time.Time) (Authorization, error) {
	obj, err := signing.Verify(signing.Key{KeyID: k.KeyID, Purpose: signing.PurposePresentationBinding,
		Algorithm: signing.Ed25519, Public: k.Public}, signing.CtxReleaseAuthorization, sa.Signed, sa.Signature)
	if err != nil {
		return Authorization{}, fmt.Errorf("institution: the release authorization is not uKYC's: %w", err)
	}
	var a Authorization
	if err := portable.Strict(obj.Payload, &a); err != nil {
		return Authorization{}, fmt.Errorf("institution: the release authorization: %w", err)
	}
	expires, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil || !now.Before(expires) {
		return Authorization{}, errors.New("institution: the release authorization has expired")
	}
	if a.CredentialID == "" || a.RequestID == "" || a.AuthorizationID == "" || len(a.Claims) == 0 {
		return Authorization{}, errors.New("institution: the release authorization is incomplete")
	}
	return a, nil
}

// TrustAuthorizations sets the uKYC key the mock institutions' release code
// trusts.
func (m *Mock) TrustAuthorizations(k AuthorizationKey) {
	m.mu.Lock()
	m.auth = k
	m.mu.Unlock()
}

// SelectOpenings keeps, of a credential's openings, the authorized claims and
// every document and evidence opening — the relier needs those to check the
// credential's binding to the government document, and they hold no values.
func SelectOpenings(raw []byte, claims []string) ([]byte, error) {
	var all struct {
		Schema string `json:"schema"`
		Claims []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			Salt  string `json:"salt"`
		} `json:"claims"`
		Documents json.RawMessage `json:"documents"`
		Evidence  json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("institution: read the openings: %w", err)
	}
	kept := all.Claims[:0]
	for _, c := range all.Claims {
		if slices.Contains(claims, c.Name) {
			kept = append(kept, c)
		}
	}
	if len(kept) != len(claims) {
		return nil, errors.New("institution: the credential does not open every authorized claim")
	}
	all.Claims = kept
	return json.Marshal(all)
}
