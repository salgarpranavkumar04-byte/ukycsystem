// Package blob stores opaque bytes by reference.
//
// It is deliberately ignorant of what it stores. Every caller in this codebase
// hands it ciphertext produced by internal/crypto/envelope, so nothing written
// here is readable without a key the blob store never sees
// (docs/phase-1/07-encryption.md §22.10).
//
// Phase 1 keeps blobs on the local filesystem. Phase 2 moves them to object
// storage behind the same interface.
package blob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// ErrNotFound means no blob exists under a reference.
var ErrNotFound = errors.New("blob: not found")

// FS stores blobs as files under a root directory.
type FS struct {
	root string
}

// NewFS opens a filesystem store, creating the root with owner-only access.
func NewFS(root string) (*FS, error) {
	if root == "" {
		return nil, errors.New("blob: a root directory is required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("blob: create root: %w", err)
	}
	return &FS{root: root}, nil
}

// refPattern is what this store issues. Anything else — a path with a slash,
// a "..", an absolute path — is refused before it reaches the filesystem.
var refPattern = regexp.MustCompile(`^blob_[0-9a-f]{32}$`)

// Put writes a stream and returns its reference and size.
//
// The write goes to a temporary file that is renamed into place only once the
// stream completes. A reader failing half-way leaves no blob under any
// reference, which is what lets a caller treat "no reference returned" as
// "nothing stored".
func (s *FS) Put(ctx context.Context, r io.Reader) (string, int64, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("blob: read entropy for a reference: %w", err)
	}
	ref := "blob_" + hex.EncodeToString(raw)

	tmp, err := os.CreateTemp(s.root, ".partial-*")
	if err != nil {
		return "", 0, fmt.Errorf("blob: create: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return "", 0, fmt.Errorf("blob: restrict permissions: %w", err)
	}

	n, err := io.Copy(tmp, contextReader{ctx: ctx, r: r})
	if err != nil {
		return "", 0, fmt.Errorf("blob: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, fmt.Errorf("blob: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", 0, fmt.Errorf("blob: close: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(s.root, ref)); err != nil {
		return "", 0, fmt.Errorf("blob: commit: %w", err)
	}
	committed = true
	return ref, n, nil
}

// Open returns a reader over a stored blob.
func (s *FS) Open(_ context.Context, ref string) (io.ReadCloser, error) {
	path, err := s.path(ref)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) //nolint:gosec // path is built from a validated reference
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("blob: open: %w", err)
	}
	return f, nil
}

// Delete removes a blob. Deleting a blob that is already gone succeeds, so a
// purge retried after a crash between the delete and its record is not stuck.
func (s *FS) Delete(_ context.Context, ref string) error {
	path, err := s.path(ref)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: delete: %w", err)
	}
	return nil
}

func (s *FS) path(ref string) (string, error) {
	if !refPattern.MatchString(ref) {
		return "", fmt.Errorf("blob: %q is not a reference this store issued", ref)
	}
	return filepath.Join(s.root, ref), nil
}

// contextReader stops a copy when its context ends.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
