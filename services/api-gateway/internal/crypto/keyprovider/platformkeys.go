package keyprovider

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/signing"
)

// platformPurposes are the platform signing keys a local keyring may hold.
// Institution signing keys never live here: they belong to signing agents
// (ADR-018). trust_root is kept in a separate keyring directory on the
// operator's machine, never under a deployment's SECRETS_PATH (§21.1).
var platformPurposes = map[signing.Purpose]bool{
	signing.PurposeRegistryOps:         true,
	signing.PurposeTrustLog:            true,
	signing.PurposePresentationBinding: true,
	signing.PurposeTrustRoot:           true,
}

// ErrNoSuchSigningKey means the keyring holds no platform key for a purpose.
var ErrNoSuchSigningKey = errors.New("keyprovider: no such platform signing key")

// GeneratePlatformSigningKey writes a new Ed25519 key version for a platform
// purpose, returning the version. Development only, like every key here:
//
//	<root>/platform/<purpose>/v<N>.key   (the 32-byte seed, mode 0400)
func (p *LocalKeyringProvider) GeneratePlatformSigningKey(purpose signing.Purpose) (int, error) {
	dir, err := p.platformDir(purpose)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("keyprovider: create platform key directory: %w", err)
	}
	versions, err := p.platformVersions(purpose)
	if err != nil && !errors.Is(err, ErrNoSuchSigningKey) {
		return 0, err
	}
	next := 1
	if len(versions) > 0 {
		next = versions[len(versions)-1] + 1
	}

	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return 0, fmt.Errorf("keyprovider: read entropy for a signing key: %w", err)
	}
	defer zero(seed)

	f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("v%d.key", next)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyFileMode)
	if err != nil {
		return 0, fmt.Errorf("keyprovider: create signing key file: %w", err)
	}
	if _, err := f.Write(seed); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("keyprovider: write signing key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("keyprovider: close signing key file: %w", err)
	}
	return next, nil
}

// PlatformSigner returns a signer over the current version of a platform key.
// Its key id names the purpose and version, so a signature says which key made
// it and a rotated key stays verifiable.
func (p *LocalKeyringProvider) PlatformSigner(purpose signing.Purpose) (*signing.LocalSigner, error) {
	versions, err := p.platformVersions(purpose)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoSuchSigningKey, purpose)
	}
	version := versions[len(versions)-1]
	dir, err := p.platformDir(purpose)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, fmt.Sprintf("v%d.key", version))
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keyprovider: stat signing key file: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("keyprovider: signing key file has mode %#o; it must not be readable by group or others", perm)
	}
	seed, err := os.ReadFile(path) //nolint:gosec // the path is built from a known purpose and a parsed version
	if err != nil {
		return nil, fmt.Errorf("keyprovider: read signing key file: %w", err)
	}
	defer zero(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("keyprovider: signing key file holds %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	return signing.NewLocalSigner(fmt.Sprintf("platform/%s/v%d", purpose, version), purpose, ed25519.NewKeyFromSeed(seed))
}

func (p *LocalKeyringProvider) platformDir(purpose signing.Purpose) (string, error) {
	if !platformPurposes[purpose] {
		return "", fmt.Errorf("keyprovider: the local keyring holds no %q platform keys", purpose)
	}
	return filepath.Join(p.root, "platform", string(purpose)), nil
}

func (p *LocalKeyringProvider) platformVersions(purpose signing.Purpose) ([]int, error) {
	dir, err := p.platformDir(purpose)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNoSuchSigningKey, purpose)
		}
		return nil, fmt.Errorf("keyprovider: read platform key directory: %w", err)
	}
	var out []int
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "v") || !strings.HasSuffix(name, ".key") {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(name, "v"), ".key")); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out, nil
}
