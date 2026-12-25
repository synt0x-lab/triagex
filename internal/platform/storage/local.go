package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
)

// Local stores objects as files below a directory. Directories are created with
// mode 0700 and files with mode 0600: reports can contain sensitive data and only the
// server process needs them.
type Local struct {
	root *os.Root
}

var _ Store = (*Local)(nil)

// OpenLocal opens (and creates, if needed) the storage directory dir.
func OpenLocal(dir string) (*Local, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("storage: create %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", dir, err)
	}
	return &Local{root: root}, nil
}

// Close releases the directory handle.
func (l *Local) Close() error {
	return l.root.Close()
}

// Put writes r to a temporary file next to the object, syncs it and renames it into
// place, so that readers never see a partial object and a crash leaves at most a
// temporary file (its name contains a '.', which no key does).
func (l *Local) Put(ctx context.Context, key string, r io.Reader) (n int64, err error) {
	if !ValidKey(key) {
		return 0, ErrInvalidKey
	}
	dir := path.Dir(key)
	if err := l.root.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("storage: create directory: %w", err)
	}
	if _, err := l.root.Lstat(key); err == nil {
		return 0, fmt.Errorf("storage: object %s already exists", key)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("storage: stat: %w", err)
	}

	tmp := key + ".tmp-" + randomSuffix()
	f, err := l.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("storage: create temporary file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = l.root.Remove(tmp)
		}
	}()

	n, err = io.Copy(f, contextReader{ctx: ctx, r: r})
	if err != nil {
		return n, err // the reader's error (size limit, client gone) belongs to the caller
	}
	if err = f.Sync(); err != nil {
		return n, fmt.Errorf("storage: sync: %w", err)
	}
	if err = f.Close(); err != nil {
		return n, fmt.Errorf("storage: close: %w", err)
	}
	if err = l.root.Rename(tmp, key); err != nil {
		return n, fmt.Errorf("storage: rename: %w", err)
	}
	l.syncDir(dir)
	return n, nil
}

// syncDir makes the rename durable on POSIX systems. Windows cannot open directories
// for syncing (NTFS journals the rename itself), so it is skipped there.
func (l *Local) syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := l.root.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Open opens the object for reading.
func (l *Local) Open(_ context.Context, key string) (io.ReadCloser, error) {
	if !ValidKey(key) {
		return nil, ErrInvalidKey
	}
	f, err := l.root.Open(key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("storage: open: %w", err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrNotFound
	}
	return f, nil
}

// Delete removes the object.
func (l *Local) Delete(_ context.Context, key string) error {
	if !ValidKey(key) {
		return ErrInvalidKey
	}
	if err := l.root.Remove(key); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("storage: delete: %w", err)
	}
	return nil
}

func randomSuffix() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return hex.EncodeToString(b[:])
}

// contextReader stops a copy when the context is canceled (server shutdown).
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
