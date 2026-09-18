package keyprovider

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"ukyc/services/api-gateway/internal/crypto/digest"
)

// digestKeySize is the length of each keyed-digest key. Twice the digest size:
// comfortably above digest.MinKeySize.
const digestKeySize = 64

// ErrNoDigestKeys means the keyring holds no digest key version.
var ErrNoDigestKeys = errors.New("keyprovider: no digest keys")

// GenerateDigestKeys writes a new version of every keyed-digest key:
//
//	<root>/digest/v<N>/<purpose>.key   (mode 0400)
//
// Development only. Earlier versions' files are kept, but DigestKeyring loads
// the newest version only; reading digests made under an earlier one is Phase 2
// key-rotation work.
func (p *LocalKeyringProvider) GenerateDigestKeys() (int, error) {
	versions, err := p.digestVersions()
	if err != nil && !errors.Is(err, ErrNoDigestKeys) {
		return 0, err
	}
	next := 1
	if len(versions) > 0 {
		next = versions[len(versions)-1] + 1
	}
	dir := filepath.Join(p.root, "digest", fmt.Sprintf("v%d", next))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("keyprovider: create digest key directory: %w", err)
	}
	for _, purpose := range digest.Purposes() {
		key := make([]byte, digestKeySize)
		if _, err := rand.Read(key); err != nil {
			return 0, fmt.Errorf("keyprovider: read entropy for a digest key: %w", err)
		}
		f, err := os.OpenFile(filepath.Join(dir, purpose+".key"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyFileMode)
		if err != nil {
			zero(key)
			return 0, fmt.Errorf("keyprovider: create digest key file: %w", err)
		}
		_, werr := f.Write(key)
		cerr := f.Close()
		zero(key)
		if werr != nil || cerr != nil {
			return 0, fmt.Errorf("keyprovider: write digest key file: %w", errors.Join(werr, cerr))
		}
	}
	return next, nil
}

// DigestKeyring loads the current digest key version.
func (p *LocalKeyringProvider) DigestKeyring() (*digest.Keyring, error) {
	versions, err := p.digestVersions()
	if err != nil {
		return nil, err
	}
	version := versions[len(versions)-1]
	dir := filepath.Join(p.root, "digest", fmt.Sprintf("v%d", version))
	material := map[string][]byte{}
	defer func() {
		for _, k := range material {
			zero(k)
		}
	}()
	for _, purpose := range digest.Purposes() {
		path := filepath.Join(dir, purpose+".key")
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("keyprovider: digest key %s v%d: %w", purpose, version, err)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf("keyprovider: digest key file has mode %#o; it must not be readable by group or others", perm)
		}
		key, err := os.ReadFile(path) //nolint:gosec // built from the root, a parsed version and a known purpose
		if err != nil {
			return nil, fmt.Errorf("keyprovider: read digest key: %w", err)
		}
		material[purpose] = key
	}
	// NewKeyring copies the material, so the buffers read here are erased on return.
	return digest.NewKeyring(version, material)
}

func (p *LocalKeyringProvider) digestVersions() ([]int, error) {
	entries, err := os.ReadDir(filepath.Join(p.root, "digest"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoDigestKeys
	}
	if err != nil {
		return nil, fmt.Errorf("keyprovider: read digest key directory: %w", err)
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "v") {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(e.Name(), "v")); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoDigestKeys
	}
	sort.Ints(out)
	return out, nil
}
