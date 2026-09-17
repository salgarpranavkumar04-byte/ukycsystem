package keyprovider

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ukyc/services/api-gateway/internal/crypto/envelope"
)

// KEKSize is the key-encryption key length: AES-256.
const KEKSize = 32

// keyFileMode is what a key file must be. Anything broader means another local
// account can read it, which for a development machine shared with anything
// else is the whole of the protection gone.
const keyFileMode fs.FileMode = 0o400

// LocalKeyringProvider reads KEKs from a directory tree:
//
//	<root>/keyring/<institution_id>/<purpose>/v<N>.key
//
// This is the first real consumer of SECRETS_PATH, and it closes Phase 0's
// KI-1 for development. It is a development implementation and says so: it
// refuses to start when ENV=prod, because a key sitting in a file on the
// application's own filesystem is not custody, and Phase 2's OpenBao Transit
// provider is what replaces it (§22.6).
type LocalKeyringProvider struct {
	root    string
	env     string
	audit   AuditSink
	limiter Limiter
	now     func() time.Time

	mu     sync.RWMutex
	cached map[string][]byte // "<institution>/<purpose>/v<N>" -> key
}

// Option configures a LocalKeyringProvider.
type Option func(*LocalKeyringProvider)

// WithLimiter bounds unwraps per principal.
func WithLimiter(l Limiter) Option {
	return func(p *LocalKeyringProvider) { p.limiter = l }
}

// WithClock overrides the clock, for tests.
func WithClock(now func() time.Time) Option {
	return func(p *LocalKeyringProvider) { p.now = now }
}

// NewLocalKeyring opens a keyring.
//
// env is the deployment environment. A production deployment must not reach
// this implementation at all, so it fails at construction rather than at first
// use: a provider that refuses to start is a deployment that does not come up,
// which is a far louder failure than one that quietly protects nothing.
func NewLocalKeyring(root, env string, audit AuditSink, opts ...Option) (*LocalKeyringProvider, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("keyprovider: a secrets path is required")
	}
	if strings.EqualFold(strings.TrimSpace(env), "prod") {
		return nil, errors.New(
			"keyprovider: the local keyring is a development implementation and refuses to run with ENV=prod; " +
				"use the OpenBao Transit provider")
	}
	if audit == nil {
		return nil, errors.New("keyprovider: an audit sink is required; unwrapping must never be unrecorded")
	}

	p := &LocalKeyringProvider{
		root:   root,
		env:    env,
		audit:  audit,
		now:    time.Now,
		cached: map[string][]byte{},
	}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

// safeSegment bounds what may become a path component, so an institution id
// from the database cannot walk out of the keyring directory.
var safeSegment = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// CurrentKEK reports the highest key version present for an owner and purpose.
func (p *LocalKeyringProvider) CurrentKEK(_ context.Context, owner string, purpose KEKPurpose) (string, int, error) {
	versions, err := p.versions(owner, purpose)
	if err != nil {
		return "", 0, err
	}
	if len(versions) == 0 {
		return "", 0, fmt.Errorf("%w: no key for %s/%s", ErrNoSuchKEK, owner, purpose)
	}
	latest := versions[len(versions)-1]
	return kekID(owner, purpose), latest, nil
}

// WrapDEK encrypts a data key under the owner's current KEK.
func (p *LocalKeyringProvider) WrapDEK(ctx context.Context, owner string, purpose KEKPurpose, dekID string, dek []byte) (WrappedDEK, error) {
	if strings.TrimSpace(dekID) == "" {
		return WrappedDEK{}, errors.New("keyprovider: a data key id is required")
	}
	if len(dek) != envelope.DEKSize {
		return WrappedDEK{}, fmt.Errorf("keyprovider: data key is %d bytes, want %d", len(dek), envelope.DEKSize)
	}

	id, version, err := p.CurrentKEK(ctx, owner, purpose)
	if err != nil {
		return WrappedDEK{}, err
	}
	kek, err := p.load(owner, purpose, version)
	if err != nil {
		return WrappedDEK{}, err
	}

	w := WrappedDEK{
		DEKID:              dekID,
		OwnerInstitutionID: owner,
		Purpose:            purpose,
		KEKID:              id,
		KEKVersion:         version,
	}
	nonce, wrapped, err := envelope.WrapKey(kek, w.wrapAAD(), dek)
	if err != nil {
		return WrappedDEK{}, err
	}
	w.WrapNonce, w.WrappedKey = nonce, wrapped
	return w, nil
}

// UnwrapDEK decrypts a data key after checking the purpose of use, and records
// the attempt whichever way it goes.
func (p *LocalKeyringProvider) UnwrapDEK(ctx context.Context, w WrappedDEK, authz DecryptAuthorization) ([]byte, error) {
	record := UnwrapRecord{
		TenantID:           authz.TenantID,
		DEKID:              w.DEKID,
		OwnerInstitutionID: w.OwnerInstitutionID,
		KEKPurpose:         w.Purpose,
		PurposeOfUse:       authz.PurposeOfUse,
		Principal:          authz.Principal,
		PrincipalKind:      authz.PrincipalKind,
		InstitutionID:      authz.InstitutionID,
		ObjectType:         authz.ObjectType,
		ObjectID:           authz.ObjectID,
		BasisRef:           authz.BasisRef,
		RequestID:          authz.RequestID,
		At:                 p.now().UTC(),
	}

	deny := func(reason string, err error) ([]byte, error) {
		record.Outcome, record.ReasonCode = OutcomeDenied, reason
		// A failure to record is itself a reason to refuse: an unwrap that
		// leaves no trace is exactly what this is here to prevent.
		if auditErr := p.audit.RecordUnwrap(ctx, record); auditErr != nil {
			return nil, fmt.Errorf("keyprovider: could not record a denied unwrap: %w", auditErr)
		}
		return nil, err
	}

	if err := authz.validate(); err != nil {
		return deny(ReasonMalformedRequest, err)
	}
	if !w.Purpose.Valid() {
		return deny(ReasonKeyPurposeDenied, fmt.Errorf("keyprovider: %q is not a known key purpose", w.Purpose))
	}

	if allowed, reason := authorize(w, authz); !allowed {
		return deny(reason, fmt.Errorf("%w: %s may not open a %s key for %s",
			ErrUnauthorized, authz.PurposeOfUse, w.Purpose, authz.PrincipalKind))
	}

	if p.limiter != nil && rateLimited(w.Purpose) && !p.limiter.Allow(authz.Principal, w.Purpose) {
		return deny(ReasonRateLimited, ErrRateLimited)
	}

	kek, err := p.load(w.OwnerInstitutionID, w.Purpose, w.KEKVersion)
	if err != nil {
		return deny(ReasonKeyPurposeDenied, err)
	}

	dek, err := envelope.UnwrapKey(kek, w.wrapAAD(), w.WrapNonce, w.WrappedKey)
	if err != nil {
		return deny(ReasonKeyPurposeDenied, err)
	}

	record.Outcome = OutcomeSuccess
	if auditErr := p.audit.RecordUnwrap(ctx, record); auditErr != nil {
		// Same rule as for a denial: no record, no key.
		return nil, fmt.Errorf("keyprovider: could not record an unwrap: %w", auditErr)
	}
	return dek, nil
}

// RewrapDEK moves a wrapped key to the current KEK version.
//
// Ciphertext encrypted under the data key is untouched and stays valid, because
// the data AAD deliberately does not bind the KEK version (§22.4). That is what
// makes a scheduled rotation a background job over one small table rather than
// a re-encryption of everything.
func (p *LocalKeyringProvider) RewrapDEK(ctx context.Context, w WrappedDEK) (WrappedDEK, error) {
	id, version, err := p.CurrentKEK(ctx, w.OwnerInstitutionID, w.Purpose)
	if err != nil {
		return WrappedDEK{}, err
	}
	if version == w.KEKVersion && id == w.KEKID {
		return w, nil // already current
	}

	oldKEK, err := p.load(w.OwnerInstitutionID, w.Purpose, w.KEKVersion)
	if err != nil {
		return WrappedDEK{}, err
	}
	dek, err := envelope.UnwrapKey(oldKEK, w.wrapAAD(), w.WrapNonce, w.WrappedKey)
	if err != nil {
		return WrappedDEK{}, err
	}
	defer zero(dek)

	newKEK, err := p.load(w.OwnerInstitutionID, w.Purpose, version)
	if err != nil {
		return WrappedDEK{}, err
	}

	next := w
	next.KEKID, next.KEKVersion = id, version
	nonce, wrapped, err := envelope.WrapKey(newKEK, next.wrapAAD(), dek)
	if err != nil {
		return WrappedDEK{}, err
	}
	next.WrapNonce, next.WrappedKey = nonce, wrapped
	return next, nil
}

// ---------------------------------------------------------------- keyring files

// GenerateKEK writes a new key version for an owner and purpose, returning the
// version written. Used by `trustctl keyring init`; development only.
func (p *LocalKeyringProvider) GenerateKEK(owner string, purpose KEKPurpose) (int, error) {
	if !purpose.Valid() {
		return 0, fmt.Errorf("keyprovider: %q is not a known key purpose", purpose)
	}
	dir, err := p.dir(owner, purpose)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("keyprovider: create keyring directory: %w", err)
	}

	versions, err := p.versions(owner, purpose)
	if err != nil && !errors.Is(err, ErrNoSuchKEK) {
		return 0, err
	}
	next := 1
	if len(versions) > 0 {
		next = versions[len(versions)-1] + 1
	}

	key := make([]byte, KEKSize)
	if _, err := rand.Read(key); err != nil {
		return 0, fmt.Errorf("keyprovider: read entropy for a key: %w", err)
	}
	defer zero(key)

	path := filepath.Join(dir, fmt.Sprintf("v%d.key", next))
	// O_EXCL so a concurrent generator cannot overwrite a key that is already
	// protecting data.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyFileMode)
	if err != nil {
		return 0, fmt.Errorf("keyprovider: create key file: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("keyprovider: write key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("keyprovider: close key file: %w", err)
	}
	return next, nil
}

// DestroyKEK removes a key version. Crypto-shredding: once the file is gone,
// every DEK wrapped under it is unrecoverable, and so is all data under those
// DEKs. The caller must have established that nothing references the version.
func (p *LocalKeyringProvider) DestroyKEK(owner string, purpose KEKPurpose, version int) error {
	path, err := p.path(owner, purpose, version)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("keyprovider: destroy key: %w", err)
	}

	p.mu.Lock()
	delete(p.cached, cacheKey(owner, purpose, version))
	p.mu.Unlock()
	return nil
}

// load reads a key version, checking its file mode.
func (p *LocalKeyringProvider) load(owner string, purpose KEKPurpose, version int) ([]byte, error) {
	ck := cacheKey(owner, purpose, version)

	p.mu.RLock()
	if key, ok := p.cached[ck]; ok {
		p.mu.RUnlock()
		return key, nil
	}
	p.mu.RUnlock()

	path, err := p.path(owner, purpose, version)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s/%s v%d", ErrNoSuchKEK, owner, purpose, version)
		}
		return nil, fmt.Errorf("keyprovider: stat key file: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		// Group- or world-readable. Refuse rather than warn: a key another
		// local account can read is a key that is already shared.
		return nil, fmt.Errorf("keyprovider: key file has mode %#o; it must not be readable by group or others", perm)
	}

	key, err := os.ReadFile(path) //nolint:gosec // the path is built from validated segments
	if err != nil {
		return nil, fmt.Errorf("keyprovider: read key file: %w", err)
	}
	if len(key) != KEKSize {
		return nil, fmt.Errorf("keyprovider: key file holds %d bytes, want %d", len(key), KEKSize)
	}

	p.mu.Lock()
	p.cached[ck] = key
	p.mu.Unlock()
	return key, nil
}

// versions lists the key versions present, ascending.
func (p *LocalKeyringProvider) versions(owner string, purpose KEKPurpose) ([]int, error) {
	dir, err := p.dir(owner, purpose)
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: no keyring at %s/%s", ErrNoSuchKEK, owner, purpose)
		}
		return nil, fmt.Errorf("keyprovider: read keyring directory: %w", err)
	}

	var out []int
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "v") || !strings.HasSuffix(name, ".key") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "v"), ".key"))
		if err != nil || n <= 0 {
			continue
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

func (p *LocalKeyringProvider) dir(owner string, purpose KEKPurpose) (string, error) {
	if !safeSegment.MatchString(owner) {
		return "", fmt.Errorf("keyprovider: %q is not a usable institution identifier", owner)
	}
	if !purpose.Valid() {
		return "", fmt.Errorf("keyprovider: %q is not a known key purpose", purpose)
	}
	return filepath.Join(p.root, "keyring", owner, string(purpose)), nil
}

func (p *LocalKeyringProvider) path(owner string, purpose KEKPurpose, version int) (string, error) {
	if version <= 0 {
		return "", fmt.Errorf("keyprovider: key version must be positive, got %d", version)
	}
	dir, err := p.dir(owner, purpose)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("v%d.key", version)), nil
}

func kekID(owner string, purpose KEKPurpose) string {
	return "kek_" + owner + "_" + string(purpose)
}

func cacheKey(owner string, purpose KEKPurpose, version int) string {
	return owner + "/" + string(purpose) + "/v" + strconv.Itoa(version)
}

// zero overwrites a buffer. Best effort: Go's garbage collector may already
// have copied it, so this reduces the window rather than closing it.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
