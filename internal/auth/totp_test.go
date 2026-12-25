package auth

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestHOTPRFC6238Vectors checks the SHA-1 test vectors of RFC 6238 appendix B
// (8 digits, 30-second steps, the ASCII key "12345678901234567890").
func TestHOTPRFC6238Vectors(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		if got := hotp(key, totpStep(time.Unix(unix, 0)), 8); got != want {
			t.Errorf("T=%d: hotp = %s, want %s", unix, got, want)
		}
	}
}

// TestHOTPRFC4226Vectors checks the 6-digit HOTP values of RFC 4226 appendix D.
func TestHOTPRFC4226Vectors(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(key, int64(i), 6); got != w {
			t.Errorf("counter %d: hotp = %s, want %s", i, got, w)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	now := time.Unix(1_700_000_015, 0) // in the middle of a step
	step := totpStep(now)
	for _, tt := range []struct {
		name   string
		offset int64
		ok     bool
	}{
		{"previous step", -1, true},
		{"current step", 0, true},
		{"next step", 1, true},
		{"two steps back", -2, false},
		{"two steps ahead", 2, false},
	} {
		code := hotp(key, step+tt.offset, 6)
		got, ok := verifyTOTP(key, code, now, -1)
		if ok != tt.ok || (ok && got != step+tt.offset) {
			t.Errorf("%s: verifyTOTP = %d, %v; want ok=%v", tt.name, got, ok, tt.ok)
		}
	}
}

func TestVerifyTOTPRejectsReplays(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	now := time.Unix(1_700_000_015, 0)
	step := totpStep(now)
	code := hotp(key, step, 6)
	if _, ok := verifyTOTP(key, code, now, step); ok {
		t.Error("a code of the last used step was accepted")
	}
	if _, ok := verifyTOTP(key, hotp(key, step-1, 6), now, step); ok {
		t.Error("a code of a step before the last used one was accepted")
	}
	if got, ok := verifyTOTP(key, hotp(key, step+1, 6), now, step); !ok || got != step+1 {
		t.Errorf("the next step after the last used one: %d, %v", got, ok)
	}
}

func TestVerifyTOTPInput(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	now := time.Unix(1_700_000_015, 0)
	code := hotp(key, totpStep(now), 6)
	if _, ok := verifyTOTP(key, code[:3]+" "+code[3:], now, -1); !ok {
		t.Error("a code with a space was rejected")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", "١٢٣٤٥٦"} {
		if _, ok := verifyTOTP(key, bad, now, -1); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestTOTPURI(t *testing.T) {
	t.Parallel()
	uri := totpURI("TriageX Prod", "alice", []byte("12345678901234567890"))
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/TriageX Prod:alice" {
		t.Errorf("uri = %s", uri)
	}
	q := u.Query()
	if q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "TriageX Prod" ||
		q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("query = %v", q)
	}
	if strings.Contains(uri, "=") && strings.HasSuffix(q.Get("secret"), "=") {
		t.Error("the secret is padded")
	}
}

func TestRecoveryCodes(t *testing.T) {
	t.Parallel()
	codes, hashes := newRecoveryCodes()
	if len(codes) != recoveryCodeCount || len(hashes) != recoveryCodeCount {
		t.Fatalf("got %d codes, %d hashes", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 {
			t.Errorf("code %q has the wrong form", c)
		}
		n, ok := normalizeRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", " ")))
		if !ok || !bytes.Equal(recoveryCodeHash(n), hashes[i]) {
			t.Errorf("code %q does not match its hash after normalization", c)
		}
		if seen[c] {
			t.Errorf("duplicate code %q", c)
		}
		seen[c] = true
	}
	for _, bad := range []string{"", "ABCD-EFGH-JKLM", "ABCD-EFGH-JKLM-NPQ1", "ABCD-EFGH-JKLM-NPQR-S"} {
		if _, ok := normalizeRecoveryCode(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}
