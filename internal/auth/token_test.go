package auth

import (
	"bytes"
	"strings"
	"testing"
)

func TestAPITokenFormat(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for range 100 {
		token, hash, hint := NewAPIToken()
		if len(token) != APITokenLength || !strings.HasPrefix(token, APITokenPrefix) {
			t.Fatalf("token %q: length %d, want %d with prefix %s", token, len(token), APITokenLength, APITokenPrefix)
		}
		if !strings.HasPrefix(token, hint) || len(hint) != len(APITokenPrefix)+4 {
			t.Errorf("hint %q does not start token %q", hint, token)
		}
		parsed, ok := ParseAPIToken(token)
		if !ok || !bytes.Equal(parsed, hash) {
			t.Fatalf("ParseAPIToken(%q) = %x, %v; want the creation hash", token, parsed, ok)
		}
		if bytes.Contains(hash, []byte(token)) {
			t.Error("the hash must not contain the token")
		}
		if seen[token] {
			t.Fatalf("duplicate token %q", token)
		}
		seen[token] = true
	}
}

func TestParseAPITokenRejects(t *testing.T) {
	t.Parallel()

	token, _, _ := NewAPIToken()
	flip := func(i int) string {
		b := []byte(token)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	for name, candidate := range map[string]string{
		"empty":             "",
		"session token":     strings.Repeat("a", tokenLength),
		"wrong prefix":      "ghp_" + token[len(APITokenPrefix):],
		"truncated":         token[:len(token)-1],
		"extended":          token + "A",
		"lowercase":         APITokenPrefix + strings.ToLower(token[len(APITokenPrefix):]),
		"typo in body":      flip(len(APITokenPrefix) + 3),
		"typo in checksum":  flip(len(token) - 1),
		"invalid character": token[:10] + "1" + token[11:],
	} {
		if _, ok := ParseAPIToken(candidate); ok {
			t.Errorf("%s: ParseAPIToken(%q) accepted", name, candidate)
		}
	}
}

func TestPrincipalHasSession(t *testing.T) {
	t.Parallel()
	if (Principal{UserID: 1, TokenID: 3}).HasSession() {
		t.Error("token principal reports a session")
	}
	_, id := newSessionToken()
	if !(Principal{UserID: 1, sessionID: id}).HasSession() {
		t.Error("session principal reports no session")
	}
}
