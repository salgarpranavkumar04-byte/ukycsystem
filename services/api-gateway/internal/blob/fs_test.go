package blob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func store(t *testing.T) (*FS, string) {
	t.Helper()
	root := t.TempDir()
	s, err := NewFS(root)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	return s, root
}

func TestPutOpenDeleteRoundTrip(t *testing.T) {
	s, _ := store(t)
	ctx := context.Background()

	ref, n, err := s.Put(ctx, strings.NewReader("ciphertext bytes"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if n != int64(len("ciphertext bytes")) {
		t.Fatalf("Put reported %d bytes", n)
	}

	r, err := s.Open(ctx, ref)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if string(got) != "ciphertext bytes" {
		t.Fatalf("read back %q", got)
	}

	if err := s.Delete(ctx, ref); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Open(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a deleted blob opened: %v", err)
	}
	// Idempotent, so a retried purge is not stuck on "already gone".
	if err := s.Delete(ctx, ref); err != nil {
		t.Fatalf("deleting an already-deleted blob failed: %v", err)
	}
}

type failingReader struct{ after int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("upload connection dropped")
	}
	n := copy(p, bytes.Repeat([]byte("x"), min(len(p), f.after)))
	f.after -= n
	return n, nil
}

func TestAFailedStreamLeavesNothingBehind(t *testing.T) {
	// "No reference returned" must mean "nothing stored", or a partial upload
	// becomes a blob nobody knows how to clean up.
	s, root := store(t)

	if _, _, err := s.Put(context.Background(), &failingReader{after: 1000}); err == nil {
		t.Fatal("Put succeeded over a failing reader")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("a failed stream left %d files behind", len(entries))
	}
}

func TestACancelledStreamLeavesNothingBehind(t *testing.T) {
	s, root := store(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, _, err := s.Put(ctx, strings.NewReader("data")); err == nil {
		t.Fatal("Put succeeded with a cancelled context")
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("a cancelled stream left %d files behind", len(entries))
	}
}

func TestReferencesThatWalkOutOfTheStoreAreRefused(t *testing.T) {
	s, _ := store(t)
	ctx := context.Background()
	for _, ref := range []string{"../etc/passwd", "/etc/passwd", "blob_../../x", "", "blob_short", "BLOB_0123456789abcdef0123456789abcdef"} {
		if _, err := s.Open(ctx, ref); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Open(%q) was not refused as an invalid reference: %v", ref, err)
		}
		if err := s.Delete(ctx, ref); err == nil {
			t.Errorf("Delete(%q) was accepted", ref)
		}
	}
}

func TestBlobsAreOwnerOnly(t *testing.T) {
	s, root := store(t)
	ref, _, err := s.Put(context.Background(), strings.NewReader("x"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, ref))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("blob has mode %#o; it must not be readable by group or others", info.Mode().Perm())
	}
}

func TestReferencesAreUnique(t *testing.T) {
	s, _ := store(t)
	seen := map[string]bool{}
	for range 100 {
		ref, _, err := s.Put(context.Background(), strings.NewReader("same"))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if seen[ref] {
			t.Fatal("a reference was issued twice")
		}
		seen[ref] = true
	}
}
