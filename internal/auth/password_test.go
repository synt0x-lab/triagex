package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// testArgonParams keep unit tests fast; production parameters are covered by
// TestDefaultParamsRoundTrip.
var testArgonParams = argonParams{memory: 8 * 1024, time: 1, threads: 1, saltLen: 16, keyLen: 32}

func TestHashAndVerify(t *testing.T) {
	t.Parallel()
	h := newPasswordHasher(testArgonParams)
	ctx := t.Context()

	hash, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Errorf("unexpected hash format: %s", hash)
	}

	ok, rehash, err := h.Verify(ctx, "correct horse battery staple", hash)
	if err != nil || !ok || rehash {
		t.Errorf("Verify(correct) = %v, %v, %v; want true, false, nil", ok, rehash, err)
	}
	ok, _, err = h.Verify(ctx, "Correct horse battery staple", hash)
	if err != nil || ok {
		t.Errorf("Verify(wrong) = %v, %v; want false, nil", ok, err)
	}

	// Two hashes of the same password differ (random salt).
	hash2, _ := h.Hash(ctx, "correct horse battery staple")
	if hash == hash2 {
		t.Error("hashes of the same password are identical; salt missing")
	}
}

func TestDefaultParamsRoundTrip(t *testing.T) {
	t.Parallel()
	h := NewPasswordHasher()

	hash, err := h.Hash(t.Context(), "pässwörd with ümlauts")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("unexpected hash format: %s", hash)
	}
	if ok, _, err := h.Verify(t.Context(), "pässwörd with ümlauts", hash); !ok || err != nil {
		t.Errorf("Verify() = %v, %v", ok, err)
	}
}

func TestVerifyNormalizesUnicode(t *testing.T) {
	t.Parallel()
	h := newPasswordHasher(testArgonParams)

	composed := "café-passphrase"    // "é" as one code point
	decomposed := "café-passphrase" // "e" + combining acute accent
	hash, err := h.Hash(t.Context(), composed)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := h.Verify(t.Context(), decomposed, hash); !ok {
		t.Error("decomposed form of the password was rejected")
	}
}

func TestVerifyReportsRehashForOldParams(t *testing.T) {
	t.Parallel()
	old := newPasswordHasher(testArgonParams)
	current := newPasswordHasher(argonParams{memory: 9 * 1024, time: 1, threads: 1, saltLen: 16, keyLen: 32})

	hash, _ := old.Hash(t.Context(), "a long enough password")
	ok, rehash, err := current.Verify(t.Context(), "a long enough password", hash)
	if !ok || !rehash || err != nil {
		t.Errorf("Verify() = %v, %v, %v; want true, true, nil", ok, rehash, err)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	t.Parallel()
	h := newPasswordHasher(testArgonParams)

	for _, hash := range []string{
		"",
		"plaintext",
		"$2a$10$abcdefghijklmnopqrstuv", // bcrypt
		"$argon2i$v=19$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=16$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		// Hostile cost parameters must not be honored.
		"$argon2id$v=19$m=4194304,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=8192,t=1000,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=8192,t=1,p=1$!!!$a2V5a2V5a2V5a2V5a2V5a2V5",
	} {
		if _, _, err := h.Verify(t.Context(), "x", hash); !errors.Is(err, errMalformedHash) {
			t.Errorf("Verify(%q) error = %v, want errMalformedHash", hash, err)
		}
	}
}

func TestHashHonorsContextWhileQueued(t *testing.T) {
	t.Parallel()
	h := newPasswordHasher(testArgonParams)
	// Occupy every slot so the next call has to wait.
	for range cap(h.slots) {
		h.slots <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := h.Hash(ctx, "whatever"); !errors.Is(err, context.Canceled) {
		t.Errorf("Hash() error = %v, want context.Canceled", err)
	}
}

func TestPasswordPolicy(t *testing.T) {
	t.Parallel()
	p := PasswordPolicy{MinLength: 12}

	tests := []struct {
		password string
		username string
		reason   string // empty: accepted
	}{
		{password: "short", reason: PasswordTooShort},
		{password: "exactly12chr"},
		{password: "ääääääääääää"}, // counted in characters, not bytes
		{password: strings.Repeat("x", MaxPasswordLength)},
		{password: strings.Repeat("x", MaxPasswordLength+1), reason: PasswordTooLong},
		{password: "alice-is-my-password", username: "alice", reason: PasswordContainsUsername},
		{password: "ALICE-is-my-password", username: "alice", reason: PasswordContainsUsername},
		// No composition rules: a long all-lowercase passphrase is fine.
		{password: "correct horse battery staple", username: "bob"},
	}
	for _, tt := range tests {
		err := p.Check(tt.password, tt.username)
		var pe *PasswordPolicyError
		switch {
		case tt.reason == "" && err != nil:
			t.Errorf("Check(%q) error = %v, want nil", tt.password, err)
		case tt.reason != "" && (!errors.As(err, &pe) || pe.Reason != tt.reason):
			t.Errorf("Check(%q) error = %v, want reason %q", tt.password, err, tt.reason)
		}
	}
}
