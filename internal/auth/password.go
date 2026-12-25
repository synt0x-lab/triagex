package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// argonParams are Argon2id cost parameters.
type argonParams struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
	saltLen uint32
	keyLen  uint32
}

// defaultArgonParams follow the OWASP Password Storage Cheat Sheet baseline for
// Argon2id (19 MiB, 2 iterations, 1 thread). They are encoded into every hash, so
// they can be raised later: hashes with weaker parameters are upgraded on login.
// Until then a wrong password for such an account is answered faster than one for an
// unknown user (VerifyDummy uses these parameters), so raising them needs a thought
// about enumeration.
var defaultArgonParams = argonParams{memory: 19 * 1024, time: 2, threads: 1, saltLen: 16, keyLen: 32}

// errMalformedHash is returned for stored hashes that cannot be parsed.
var errMalformedHash = errors.New("auth: malformed password hash")

// PasswordHasher hashes and verifies passwords with Argon2id.
//
// Every hash needs ~19 MiB of memory for ~tens of milliseconds, so the number of
// concurrent hash computations is bounded: a burst of login requests queues up
// instead of exhausting the server's memory.
type PasswordHasher struct {
	params argonParams
	slots  chan struct{}
	// dummyHash is what VerifyDummy compares with; no password matches it.
	dummyHash string
	// derived is called with the parameters of every key derivation (tests count them).
	derived func(argonParams)
}

// NewPasswordHasher returns a hasher with the default parameters.
func NewPasswordHasher() *PasswordHasher {
	return newPasswordHasher(defaultArgonParams)
}

func newPasswordHasher(p argonParams) *PasswordHasher {
	n := min(max(runtime.GOMAXPROCS(0), 2), 8)
	// Random bytes in place of a derived key: building the hash costs nothing, so the
	// first login of an unknown user after a start takes no longer than later ones.
	salt, key := make([]byte, p.saltLen), make([]byte, p.keyLen)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(key)
	return &PasswordHasher{params: p, slots: make(chan struct{}, n), dummyHash: encodeHash(p, salt, key)}
}

// Hash returns the PHC string encoding of the Argon2id hash of password.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, h.params.saltLen)
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = rand.Read(salt)

	key, err := h.derive(ctx, password, salt, h.params)
	if err != nil {
		return "", err
	}
	return encodeHash(h.params, salt, key), nil
}

// Verify reports whether password matches the encoded hash. needsRehash is true when
// the hash was created with different parameters than the current ones.
func (h *PasswordHasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	p, salt, want, err := decodeHash(encoded)
	if err != nil {
		return false, false, err
	}
	got, err := h.derive(ctx, password, salt, p)
	if err != nil {
		return false, false, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, p != h.params, nil
}

// VerifyDummy performs a verification against a fixed hash and discards the result.
// It is used when there is no real hash to check (unknown user, locked account),
// so that the response time does not reveal whether an account exists.
func (h *PasswordHasher) VerifyDummy(ctx context.Context, password string) {
	_, _, _ = h.Verify(ctx, password, h.dummyHash)
}

func (h *PasswordHasher) derive(ctx context.Context, password string, salt []byte, p argonParams) ([]byte, error) {
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("auth: waiting to hash password: %w", ctx.Err())
	}
	defer func() { <-h.slots }()

	if h.derived != nil {
		h.derived(p)
	}
	return argon2.IDKey([]byte(normalizePassword(password)), salt, p.time, p.memory, p.threads, p.keyLen), nil
}

// normalizePassword applies Unicode NFKC normalization (NIST SP 800-63B), so that a
// password typed on different keyboards or operating systems (e.g. "é" as one or
// two code points) yields the same hash.
func normalizePassword(s string) string {
	return norm.NFKC.String(s)
}

func encodeHash(p argonParams, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.memory, p.time, p.threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

func decodeHash(encoded string) (argonParams, []byte, []byte, error) {
	// "", "argon2id", "v=19", "m=...,t=...,p=...", salt, key
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return argonParams{}, nil, nil, errMalformedHash
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return argonParams{}, nil, nil, errMalformedHash
	}

	var p argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return argonParams{}, nil, nil, errMalformedHash
	}
	// Guard against corrupted or hostile stored parameters that would make a single
	// verification exhaust memory or CPU.
	if p.memory < 8*1024 || p.memory > 1024*1024 || p.time < 1 || p.time > 16 || p.threads < 1 {
		return argonParams{}, nil, nil, errMalformedHash
	}

	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return argonParams{}, nil, nil, errMalformedHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return argonParams{}, nil, nil, errMalformedHash
	}
	p.saltLen = uint32(len(salt)) //nolint:gosec // G115: bounded by the decoded string length check above.
	p.keyLen = uint32(len(key))   //nolint:gosec // G115: at most 64, checked above.
	return p, salt, key, nil
}

// MaxPasswordLength bounds password input (in characters). NIST SP 800-63B asks to
// accept at least 64; the limit only prevents abuse with huge request bodies.
const MaxPasswordLength = 256

// Reasons reported by PasswordPolicyError. The web UI translates them.
const (
	PasswordTooShort         = "too_short"
	PasswordTooLong          = "too_long"
	PasswordContainsUsername = "contains_username"
	// PasswordBreached: the password is a common one or known from data breaches.
	PasswordBreached = "breached"
	// PasswordUnchanged: a password change kept the current password, so
	// a temporary password set by an administrator would stay valid.
	PasswordUnchanged = "unchanged"
)

// PasswordPolicyError explains why a new password was rejected.
type PasswordPolicyError struct {
	Reason    string
	MinLength int
}

func (e *PasswordPolicyError) Error() string {
	switch e.Reason {
	case PasswordTooShort:
		return fmt.Sprintf("password must be at least %d characters long", e.MinLength)
	case PasswordTooLong:
		return fmt.Sprintf("password must be at most %d characters long", MaxPasswordLength)
	case PasswordContainsUsername:
		return "password must not contain the username"
	case PasswordBreached:
		return "password is too common or known from data breaches; choose another one"
	case PasswordUnchanged:
		return "the new password must differ from the current one"
	default:
		return "password does not meet the policy"
	}
}

// PasswordPolicy decides which new passwords are acceptable.
//
// Following NIST SP 800-63B, it enforces a minimum length and rejects common
// passwords, but sets no composition rules
// (no "one digit, one special character") and no periodic expiry: those rules push
// users toward predictable patterns without adding real strength.
type PasswordPolicy struct {
	MinLength int
}

// Check validates a new password for the given (normalized) username.
func (p PasswordPolicy) Check(password, username string) error {
	n := utf8.RuneCountInString(normalizePassword(password))
	switch {
	case n < p.MinLength:
		return &PasswordPolicyError{Reason: PasswordTooShort, MinLength: p.MinLength}
	case n > MaxPasswordLength:
		return &PasswordPolicyError{Reason: PasswordTooLong, MinLength: p.MinLength}
	// Very short usernames ("al") would reject many unrelated passwords.
	case len(username) >= 3 && strings.Contains(strings.ToLower(password), username):
		return &PasswordPolicyError{Reason: PasswordContainsUsername, MinLength: p.MinLength}
	// Common passwords (embedded list): attackers try them first.
	case isCommonPassword(password):
		return &PasswordPolicyError{Reason: PasswordBreached, MinLength: p.MinLength}
	}
	return nil
}
