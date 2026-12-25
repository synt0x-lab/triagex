// Package keyring reads and extends the key ring files of TriageX: the audit key ring
// that seals the audit log and the secrets key ring that encrypts stored
// secrets. Both use the same format: one "id:base64-key" per line, the
// last key is the current one, every key stays usable for what it protected earlier.
package keyring

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// idPattern restricts key IDs to what fits a key_id column and a log line.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// MaxIDLength is the longest key ID.
const MaxIDLength = 32

// Key is one key of a key ring.
type Key struct {
	ID     string
	Secret []byte
}

// Ring holds the keys of a key ring file in file order: the last key is the current
// one (it seals or encrypts), all of them verify or decrypt.
type Ring struct {
	keys []Key
	byID map[string][]byte
}

// SizeRule says which key sizes a ring accepts.
type SizeRule struct {
	// Min is the shortest key accepted.
	Min int
	// Exact requires every key to have exactly Min bytes (e.g. AES-256 keys).
	Exact bool
}

func (r SizeRule) check(n int) error {
	switch {
	case r.Exact && n != r.Min:
		return fmt.Errorf("has %d bytes, exactly %d needed", n, r.Min)
	case n < r.Min:
		return fmt.Errorf("has %d bytes, at least %d needed", n, r.Min)
	}
	return nil
}

// Parse reads a key ring: one "id:base64-key" per line; blank lines and lines
// starting with "#" are ignored. Every key must satisfy rule and every ID be unique.
func Parse(r io.Reader, rule SizeRule) (*Ring, error) {
	ring := &Ring{byID: map[string][]byte{}}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, encoded, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("key ring line %d: want id:base64-key", n)
		}
		if !idPattern.MatchString(id) {
			return nil, fmt.Errorf("key ring line %d: invalid key ID %q (letters, digits, '.', '_', '-'; at most %d)", n, id, MaxIDLength)
		}
		secret, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("key ring line %d: key %s is not base64", n, id)
		}
		if err := rule.check(len(secret)); err != nil {
			return nil, fmt.Errorf("key ring line %d: key %s %w", n, id, err)
		}
		if _, dup := ring.byID[id]; dup {
			return nil, fmt.Errorf("key ring line %d: duplicate key ID %s", n, id)
		}
		ring.keys = append(ring.keys, Key{ID: id, Secret: secret})
		ring.byID[id] = secret
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading key ring: %w", err)
	}
	if len(ring.keys) == 0 {
		return nil, errors.New("the key ring has no keys")
	}
	return ring, nil
}

// Load reads the key ring file at path.
func Load(path string, rule SizeRule) (*Ring, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's configuration.
	if err != nil {
		return nil, err
	}
	return Parse(bytes.NewReader(b), rule)
}

// Current returns the newest key.
func (r *Ring) Current() Key { return r.keys[len(r.keys)-1] }

// Secret returns the key with the given ID.
func (r *Ring) Secret(id string) ([]byte, bool) {
	s, ok := r.byID[id]
	return s, ok
}

// IDs returns the key IDs in file order.
func (r *Ring) IDs() []string {
	out := make([]string, len(r.keys))
	for i, k := range r.keys {
		out[i] = k.ID
	}
	return out
}

// Generate appends a new random key of rule.Min bytes to the key ring file at path,
// creating the file (owner-only) if it does not exist, and returns the new key's ID
// ("k1", "k2", ...). The existing keys are kept.
func Generate(path string, rule SizeRule) (string, error) {
	var existing []byte
	switch b, err := os.ReadFile(path); { //nolint:gosec // G304: the path is the operator's configuration.
	case err == nil:
		existing = b
	case errors.Is(err, os.ErrNotExist):
	default:
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	next := 1
	if len(bytes.TrimSpace(existing)) > 0 {
		ring, err := Parse(bytes.NewReader(existing), rule)
		if err != nil {
			return "", fmt.Errorf("%w (%s)", err, path)
		}
		for _, id := range ring.IDs() {
			if n, err := strconv.Atoi(strings.TrimPrefix(id, "k")); err == nil && strings.HasPrefix(id, "k") && n >= next {
				next = n + 1
			}
		}
	}
	secret := make([]byte, rule.Min)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generating a key: %w", err)
	}
	id := "k" + strconv.Itoa(next)
	line := id + ":" + base64.StdEncoding.EncodeToString(secret) + "\n"
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // G304: see above.
	if err != nil {
		return "", fmt.Errorf("opening %s: %w", path, err)
	}
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("writing %s: %w", path, err)
	}
	return id, nil
}
