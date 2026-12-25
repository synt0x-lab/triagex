package audit

import (
	"fmt"
	"io"

	"github.com/synt0x-lab/triagex/internal/platform/keyring"
)

// MinKeySize is the shortest key accepted in a key ring: the size of the HMAC-SHA256
// output, so the key is not the weak part.
const MinKeySize = 32

// keySize is the rule for audit keys.
var keySize = keyring.SizeRule{Min: MinKeySize}

// Key is one key of a key ring.
type Key = keyring.Key

// KeyRing holds the keys of audit.keys_file: the last one seals new events, all of
// them verify. Rotating means appending a key; old keys stay to verify old events.
type KeyRing = keyring.Ring

// ParseKeyRing reads a key ring: one "id:base64-key" per line; blank lines and lines
// starting with "#" are ignored. Every key must be at least MinKeySize bytes and
// every ID unique.
func ParseKeyRing(r io.Reader) (*KeyRing, error) {
	ring, err := keyring.Parse(r, keySize)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	return ring, nil
}

// LoadKeyRing reads the key ring file at path.
func LoadKeyRing(path string) (*KeyRing, error) {
	ring, err := keyring.Load(path, keySize)
	if err != nil {
		return nil, fmt.Errorf("audit: reading audit.keys_file %s: %w", path, err)
	}
	return ring, nil
}

// GenerateKey appends a new random key to the key ring file at path, creating the
// file (owner-only) if it does not exist, and returns the new key's ID ("k1", "k2",
// ...). The existing keys are kept: they verify the events they sealed.
func GenerateKey(path string) (string, error) {
	id, err := keyring.Generate(path, keySize)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	return id, nil
}
