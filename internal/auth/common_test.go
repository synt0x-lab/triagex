package auth

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCommonPasswordList: the embedded list is well-formed and contains the passwords
// attackers try first, in any letter case; ordinary passphrases are not on it.
func TestCommonPasswordList(t *testing.T) {
	t.Parallel()

	if n := len(commonPasswords); n%CommonPasswordDigestSize != 0 || n/CommonPasswordDigestSize < 40000 {
		t.Fatalf("list has %d bytes: not a list of 8-byte digests of the generated size", n)
	}
	for i := CommonPasswordDigestSize; i < len(commonPasswords); i += CommonPasswordDigestSize {
		if bytes.Compare(commonPasswords[i-CommonPasswordDigestSize:i], commonPasswords[i:i+CommonPasswordDigestSize]) >= 0 {
			t.Fatalf("list not sorted or not unique at entry %d", i/CommonPasswordDigestSize)
		}
	}
	for _, pw := range []string{"password", "PASSWORD", "12345678", "qwertyuiop", "QwertyUiop", "iloveyou", "11111111"} {
		if !isCommonPassword(pw) {
			t.Errorf("%q is not on the list", pw)
		}
	}
	for _, pw := range []string{"correct horse battery staple", "a much longer new passphrase", "zq-9!kLm3#vX"} {
		if isCommonPassword(pw) {
			t.Errorf("%q is on the list", pw)
		}
	}
}

func TestBuildCommonPasswordList(t *testing.T) {
	t.Parallel()

	list := BuildCommonPasswordList([]string{"short", "longenough", "LongEnough", "ｆｕｌｌｗｉｄｔｈ１"}, 8)
	if len(list) != 2*CommonPasswordDigestSize {
		t.Fatalf("%d entries, want 2 (short dropped, case duplicates merged)", len(list)/CommonPasswordDigestSize)
	}
	// NFKC: full-width characters match their ASCII form.
	for _, pw := range []string{"LONGENOUGH", "fullwidth1"} {
		if !inCommonList(list, pw) {
			t.Errorf("%q not found", pw)
		}
	}
	if inCommonList(list, "short") || inCommonList(nil, "longenough") {
		t.Error("unexpected match")
	}
}

func TestPolicyRejectsCommonPasswords(t *testing.T) {
	t.Parallel()

	p := PasswordPolicy{MinLength: 8}
	var pe *PasswordPolicyError
	if err := p.Check("Password", "alice"); !errors.As(err, &pe) || pe.Reason != PasswordBreached {
		t.Errorf("Check(Password) = %v, want breached", err)
	}
	// Length comes first: a short common password is reported as too short.
	if err := (PasswordPolicy{MinLength: 12}).Check("password", "alice"); !errors.As(err, &pe) || pe.Reason != PasswordTooShort {
		t.Errorf("short common password: %v, want too short", err)
	}
	if err := p.Check("correct horse battery staple", "alice"); err != nil {
		t.Errorf("passphrase: %v", err)
	}
}

func TestClientKey(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"192.0.2.10":           "192.0.2.10",
		"::ffff:192.0.2.10":    "192.0.2.10",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"":                     "",
		"not an address":       "",
		"192.0.2.10:1234":      "",
		"2001:db8:1:3:ffff::":  "2001:db8:1:3::/64",
	} {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHIBP(t *testing.T) {
	t.Parallel()

	const leaked = "my leaked but long passphrase"
	sum := sha1.Sum([]byte(leaked))
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	var gotPath, gotPadding string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotPadding = r.URL.Path, r.Header.Get("Add-Padding")
		w.WriteHeader(status)
		// A padding entry with the leaked suffix but count 0 must not match.
		fmt.Fprintf(w, "%s:0\r\n", "F"+digest[6:])
		if strings.HasSuffix(r.URL.Path, digest[:5]) {
			fmt.Fprintf(w, "%s:3\r\n", strings.ToLower(digest[5:]))
		}
	}))
	defer srv.Close()
	h := &HIBP{URL: srv.URL + "/range/", Client: srv.Client()}
	ctx := context.Background()

	if ok, err := h.Breached(ctx, leaked); err != nil || !ok {
		t.Errorf("Breached(leaked) = %v, %v", ok, err)
	}
	if gotPath != "/range/"+digest[:5] || gotPadding != "true" {
		t.Errorf("request %q (padding %q), want only the prefix %s", gotPath, gotPadding, digest[:5])
	}
	if ok, err := h.Breached(ctx, "something else entirely"); err != nil || ok {
		t.Errorf("Breached(other) = %v, %v", ok, err)
	}
	status = http.StatusServiceUnavailable
	if _, err := h.Breached(ctx, leaked); err == nil {
		t.Error("an error status is not reported")
	}
}
