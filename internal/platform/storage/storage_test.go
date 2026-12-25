package storage

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNewKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 14, 23, 30, 0, 0, time.FixedZone("CET", 3600))
	a, err := NewKey("reports", now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewKey("reports", now)
	if !strings.HasPrefix(a, "reports/2026/11/") || len(a) != len("reports/2026/11/")+26 || a == b {
		t.Errorf("NewKey() = %q, %q", a, b)
	}
	if !ValidKey(a) {
		t.Errorf("ValidKey(%q) = false", a)
	}
	if _, err := NewKey("../etc", now); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("NewKey(../etc) error = %v", err)
	}
}

func TestValidKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"reports/2026/11/abc", "a", "x_y-z/0"} {
		if !ValidKey(key) {
			t.Errorf("ValidKey(%q) = false", key)
		}
	}
	for _, key := range []string{
		"", "/abs", "a/../b", "..", "a/./b", "a//b", "a/", "A/b", `a\b`, "a/b.tmp-1", "c:/x",
		"-a", strings.Repeat("a/", 9) + "a", strings.Repeat("a", 65),
	} {
		if ValidKey(key) {
			t.Errorf("ValidKey(%q) = true", key)
		}
	}
}

func openTestStore(t *testing.T) (*Local, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	s, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func TestLocalRoundTrip(t *testing.T) {
	t.Parallel()
	s, dir := openTestStore(t)
	ctx := t.Context()
	const key = "reports/2026/11/abc"

	n, err := s.Put(ctx, key, strings.NewReader("report"))
	if err != nil || n != 6 {
		t.Fatalf("Put() = %d, %v", n, err)
	}
	if _, err := s.Put(ctx, key, strings.NewReader("other")); err == nil {
		t.Error("Put() overwrote an existing object")
	}
	r, err := s.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if string(got) != "report" {
		t.Errorf("content = %q", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(key)))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, %v", info.Mode(), err)
		}
	}

	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Errorf("second Delete() = %v", err)
	}
	if _, err := s.Open(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("Open() after Delete() = %v", err)
	}
}

func TestLocalPutFailureLeavesNothing(t *testing.T) {
	t.Parallel()
	s, dir := openTestStore(t)
	boom := errors.New("too large")
	r := io.MultiReader(strings.NewReader("partial"), errReader{boom})
	if _, err := s.Put(t.Context(), "reports/x", r); !errors.Is(err, boom) {
		t.Fatalf("Put() error = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Put(ctx, "reports/y", strings.NewReader("data")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put() with canceled context error = %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "reports"))
	if len(entries) != 0 {
		t.Errorf("leftover files: %v", entries)
	}
}

func TestLocalRejectsInvalidKeys(t *testing.T) {
	t.Parallel()
	s, _ := openTestStore(t)
	ctx := t.Context()
	if _, err := s.Put(ctx, "../escape", strings.NewReader("x")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Put() error = %v", err)
	}
	if _, err := s.Open(ctx, "../escape"); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Open() error = %v", err)
	}
	if err := s.Delete(ctx, "/abs"); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Delete() error = %v", err)
	}
}

func TestLocalSymlinkEscapeIsRejected(t *testing.T) {
	t.Parallel()
	s, dir := openTestStore(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "reports")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	if r, err := s.Open(t.Context(), "reports/secret"); err == nil {
		_ = r.Close()
		t.Error("Open() through a symlink leaving the root succeeded")
	}
	if _, err := s.Put(t.Context(), "reports/new", strings.NewReader("x")); err == nil {
		t.Error("Put() through a symlink leaving the root succeeded")
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
