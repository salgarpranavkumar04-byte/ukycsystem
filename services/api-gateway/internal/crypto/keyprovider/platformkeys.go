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
	return generateSeed(dir)
}

// PlatformSigner returns a signer over the current version of a platform key.
// Its key id names the purpose and version, so a signature says which key made
// it and a rotated key stays verifiable.
func (p *LocalKeyringProvider) PlatformSigner(purpose signing.Purpose) (*signing.LocalSigner, error) {
	dir, err := p.platformDir(purpose)
	if err != nil {
		return nil, err
	}
	return latestSigner(dir, "platform/"+string(purpose), "/", purpose)
}

// institutionPurposes are the keys an institution's signing agent holds
// (§21.1). They live on the agent's own secrets mount; the core never loads
// them.
var institutionPurposes = map[signing.Purpose]bool{
	signing.PurposeInstitutionAdmin:  true,
	signing.PurposeCredentialSigning: true,
	signing.PurposeStatusSigning:     true,
}

// GenerateInstitutionSigningKey writes a new key version for an institution
// purpose, in the signing agent's keyring:
//
//	<root>/signing/<institution>/<purpose>/v<N>.key
func (p *LocalKeyringProvider) GenerateInstitutionSigningKey(institutionID string, purpose signing.Purpose) (int, error) {
	dir, err := p.institutionDir(institutionID, purpose)
	if err != nil {
		return 0, err
	}
	return generateSeed(dir)
}

// InstitutionSigner returns a signer over the current version of an
// institution key. Its key id is <institution>.<purpose>.v<N>: institution key
// ids appear in the registry's URLs, so they are path-safe.
func (p *LocalKeyringProvider) InstitutionSigner(institutionID string, purpose signing.Purpose) (*signing.LocalSigner, error) {
	dir, err := p.institutionDir(institutionID, purpose)
	if err != nil {
		return nil, err
	}
	return latestSigner(dir, institutionID+"."+string(purpose), ".", purpose)
}

// InstitutionSigners returns a signer for every version of an institution
// key its agent may still use: all of them, oldest first, except any an
// operator has disabled. During a rotation the agent needs both the key being
// replaced and its successor.
func (p *LocalKeyringProvider) InstitutionSigners(institutionID string, purpose signing.Purpose) ([]*signing.LocalSigner, error) {
	dir, err := p.institutionDir(institutionID, purpose)
	if err != nil {
		return nil, err
	}
	versions, err := seedVersions(dir)
	if errors.Is(err, ErrNoSuchSigningKey) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*signing.LocalSigner
	for _, v := range versions {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("v%d.disabled", v))); err == nil {
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("keyprovider: check whether a key is disabled: %w", err)
		}
		s, err := versionSigner(dir, institutionID+"."+string(purpose), ".", purpose, v)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// DisableInstitutionKey marks one version of an institution key as never to be
// used again by its agent (§30.2: on a compromise the agent disables the key
// locally at once, whatever the registry says). The seed stays, so what it
// signed can still be investigated; the marker cannot be undone by the agent.
func (p *LocalKeyringProvider) DisableInstitutionKey(institutionID string, purpose signing.Purpose, version int) error {
	dir, err := p.institutionDir(institutionID, purpose)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("v%d.key", version))); err != nil {
		return fmt.Errorf("keyprovider: no version %d of that key: %w", version, err)
	}
	f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("v%d.disabled", version)), os.O_WRONLY|os.O_CREATE, keyFileMode)
	if err != nil {
		return fmt.Errorf("keyprovider: disable key: %w", err)
	}
	return f.Close()
}

func (p *LocalKeyringProvider) institutionDir(institutionID string, purpose signing.Purpose) (string, error) {
	if !institutionPurposes[purpose] {
		return "", fmt.Errorf("keyprovider: an institution agent holds no %q keys", purpose)
	}
	if !safeSegment.MatchString(institutionID) {
		return "", fmt.Errorf("keyprovider: %q is not an institution id", institutionID)
	}
	return filepath.Join(p.root, "signing", institutionID, string(purpose)), nil
}

func (p *LocalKeyringProvider) platformDir(purpose signing.Purpose) (string, error) {
	if !platformPurposes[purpose] {
		return "", fmt.Errorf("keyprovider: the local keyring holds no %q platform keys", purpose)
	}
	return filepath.Join(p.root, "platform", string(purpose)), nil
}

// generateSeed writes the next v<N>.key in dir: a fresh 32-byte Ed25519 seed.
func generateSeed(dir string) (int, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("keyprovider: create signing key directory: %w", err)
	}
	versions, err := seedVersions(dir)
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

// latestSigner loads the newest seed in dir. Its key id is the prefix, the
// separator and v<N>.
func latestSigner(dir, keyIDPrefix, sep string, purpose signing.Purpose) (*signing.LocalSigner, error) {
	versions, err := seedVersions(dir)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, purpose)
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoSuchSigningKey, purpose)
	}
	return versionSigner(dir, keyIDPrefix, sep, purpose, versions[len(versions)-1])
}

// versionSigner loads one version's seed.
func versionSigner(dir, keyIDPrefix, sep string, purpose signing.Purpose, version int) (*signing.LocalSigner, error) {
	path := filepath.Join(dir, fmt.Sprintf("v%d.key", version))
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keyprovider: stat signing key file: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("keyprovider: signing key file has mode %#o; it must not be readable by group or others", perm)
	}
	seed, err := os.ReadFile(path) //nolint:gosec // built from a known purpose and a parsed version
	if err != nil {
		return nil, fmt.Errorf("keyprovider: read signing key file: %w", err)
	}
	defer zero(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("keyprovider: signing key file holds %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	return signing.NewLocalSigner(fmt.Sprintf("%s%sv%d", keyIDPrefix, sep, version), purpose, ed25519.NewKeyFromSeed(seed))
}

func seedVersions(dir string) ([]int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoSuchSigningKey
		}
		return nil, fmt.Errorf("keyprovider: read signing key directory: %w", err)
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
