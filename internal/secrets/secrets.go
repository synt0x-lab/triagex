// Package secrets encrypts secrets that TriageX must be able to read back, such as
// the TOTP keys of multi-factor authentication and, later, webhook
// signing secrets.
//
// The keys come from the secrets key ring (secrets.keys_file), a file outside the
// database: a database dump or backup alone does not reveal the secrets. Every
// ciphertext is AES-256-GCM with a random 96-bit nonce under the newest key of the
// ring and records the ID of that key, so keys can be rotated: append a key, run
// `triagex secrets rotate`, then remove the old key. The additional authenticated
// data binds a ciphertext to its purpose and owner, so a ciphertext copied to
// another row, or reused for another purpose, does not decrypt.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"github.com/synt0x-lab/triagex/internal/platform/keyring"
)

// KeySize is the size of every key of the secrets key ring (AES-256).
const KeySize = 32

// keySize is the rule for secrets keys.
var keySize = keyring.SizeRule{Min: KeySize, Exact: true}

// Errors returned by Open.
var (
	// ErrUnknownKey is returned for a ciphertext sealed with a key that is not in
	// the ring (removed before `triagex secrets rotate` re-encrypted it).
	ErrUnknownKey = errors.New("secrets: the ciphertext was sealed with a key that is not in the key ring")
	// ErrDecrypt is returned for a ciphertext that does not decrypt: changed, or
	// sealed for another purpose or owner.
	ErrDecrypt = errors.New("secrets: the ciphertext does not decrypt")
	// ErrNoKeyRing is returned by consumers that need the ring but have none.
	ErrNoKeyRing = errors.New("secrets: no key ring: set secrets.keys_file (create one with `triagex secrets keygen`)")
)

// Purpose names what a secret is for; it is part of the authenticated data.
type Purpose string

// Purposes.
const (
	// PurposeTOTP is the key of a TOTP factor; the owner is the user ID.
	PurposeTOTP Purpose = "totp"
	// PurposeIDToken is the ID token of an SSO session, kept as the hint of
	// RP-initiated logout; the owner is the user ID.
	PurposeIDToken Purpose = "id_token"
)

var purposePattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,31}$`)

// Sealed is an encrypted secret as stored: the key that sealed it and the nonce
// followed by the ciphertext and tag.
type Sealed struct {
	KeyID string
	Data  []byte
}

// Ring is the secrets key ring.
type Ring struct {
	keys *keyring.Ring
}

// Parse reads a key ring: one "id:base64-key" per line, every key exactly KeySize bytes.
func Parse(r io.Reader) (*Ring, error) {
	k, err := keyring.Parse(r, keySize)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	return &Ring{keys: k}, nil
}

// Load reads the key ring file at path.
func Load(path string) (*Ring, error) {
	k, err := keyring.Load(path, keySize)
	if err != nil {
		return nil, fmt.Errorf("secrets: reading secrets.keys_file %s: %w", path, err)
	}
	return &Ring{keys: k}, nil
}

// GenerateKey appends a new random key to the key ring file at path, creating the
// file (owner-only) if needed, and returns its ID. New secrets are sealed with it
// once the server restarts; existing ones until `triagex secrets rotate`.
func GenerateKey(path string) (string, error) {
	id, err := keyring.Generate(path, keySize)
	if err != nil {
		return "", fmt.Errorf("secrets: %w", err)
	}
	return id, nil
}

// CurrentKeyID returns the ID of the key that seals new secrets.
func (r *Ring) CurrentKeyID() string { return r.keys.Current().ID }

// Seal encrypts plaintext for purpose and owner with the newest key.
func (r *Ring) Seal(purpose Purpose, owner int64, plaintext []byte) (Sealed, error) {
	key := r.keys.Current()
	aead, err := newAEAD(key.Secret)
	if err != nil {
		return Sealed{}, err
	}
	ad, err := additionalData(purpose, owner)
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, fmt.Errorf("secrets: generating a nonce: %w", err)
	}
	return Sealed{KeyID: key.ID, Data: aead.Seal(nonce, nonce, plaintext, ad)}, nil
}

// Open decrypts a secret sealed for purpose and owner.
func (r *Ring) Open(purpose Purpose, owner int64, s Sealed) ([]byte, error) {
	secret, ok := r.keys.Secret(s.KeyID)
	if !ok {
		return nil, fmt.Errorf("%w (key %q)", ErrUnknownKey, s.KeyID)
	}
	aead, err := newAEAD(secret)
	if err != nil {
		return nil, err
	}
	ad, err := additionalData(purpose, owner)
	if err != nil {
		return nil, err
	}
	if len(s.Data) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, ct := s.Data[:aead.NonceSize()], s.Data[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// NeedsRotation reports whether s was sealed with another key than the newest.
func (r *Ring) NeedsRotation(s Sealed) bool { return s.KeyID != r.CurrentKeyID() }

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	return aead, nil
}

// additionalData is "purpose:owner"; purposes contain no ':' and owners are
// decimal, so the encoding is unambiguous.
func additionalData(purpose Purpose, owner int64) ([]byte, error) {
	if !purposePattern.MatchString(string(purpose)) {
		return nil, fmt.Errorf("secrets: invalid purpose %q", purpose)
	}
	return []byte(string(purpose) + ":" + strconv.FormatInt(owner, 10)), nil
}
