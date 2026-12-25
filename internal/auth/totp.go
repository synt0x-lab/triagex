package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP uses HMAC-SHA-1, which every authenticator app supports; HMAC-SHA-1 is not affected by SHA-1 collisions.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strings"
	"time"
)

// TOTP (RFC 6238) with the parameters every authenticator app supports: HMAC-SHA-1,
// 6 digits, 30-second steps; the current step and one on either side are accepted
// (clock drift, typing time).
const (
	totpDigits     = 6
	totpPeriod     = 30 * time.Second
	totpSkew       = 1
	totpSecretSize = 20 // 160 bits, the RFC 4226 recommendation
)

// totpEncoding is the base32 form of secrets shown to users (unpadded, RFC 4648).
var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newTOTPSecret returns a random TOTP key.
func newTOTPSecret() []byte {
	b := make([]byte, totpSecretSize)
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = rand.Read(b)
	return b
}

// totpStep returns the time step of t.
func totpStep(t time.Time) int64 {
	return t.Unix() / int64(totpPeriod/time.Second)
}

// hotp is the RFC 4226 HOTP value of key at counter with the given number of digits.
func hotp(key []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter)) //nolint:gosec // G115: time steps are positive.
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	code := []byte(strings.Repeat("0", digits))
	v := value % mod
	for i := digits - 1; i >= 0; i-- {
		code[i] = byte('0' + v%10)
		v /= 10
	}
	return string(code)
}

// normalizeTOTPCode removes spaces (apps show "123 456") and reports whether the
// result has the form of a code.
func normalizeTOTPCode(code string) (string, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return "", false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return code, true
}

// verifyTOTP checks code against the steps around now and returns the step it
// belongs to. Steps at or before lastUsed are replays and never match (pass -1 when
// the factor was never used). Every candidate is compared in constant time.
func verifyTOTP(key []byte, code string, now time.Time, lastUsed int64) (int64, bool) {
	code, ok := normalizeTOTPCode(code)
	if !ok {
		return 0, false
	}
	current := totpStep(now)
	matched := int64(-1)
	for step := current - totpSkew; step <= current+totpSkew; step++ {
		eq := subtle.ConstantTimeCompare([]byte(hotp(key, step, totpDigits)), []byte(code)) == 1
		if eq && step > lastUsed {
			matched = step
		}
	}
	return matched, matched >= 0
}

// totpURI is the otpauth URI that authenticator apps read from the QR code
// (Key Uri Format). The issuer distinguishes several installations in one app.
func totpURI(issuer, username string, key []byte) string {
	q := url.Values{}
	q.Set("secret", totpEncoding.EncodeToString(key))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	label := url.PathEscape(issuer) + ":" + url.PathEscape(username)
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Recovery codes: 80 random bits each, shown as 16 base32 characters in
// groups of four. At this entropy a fast hash cannot be brute-forced.
const (
	recoveryCodeCount = 10
	recoveryCodeBytes = 10
	recoveryCodeChars = 16
)

// newRecoveryCodes returns a new set of recovery codes as shown to the user and
// their hashes as stored.
func newRecoveryCodes() (codes []string, hashes [][]byte) {
	for range recoveryCodeCount {
		b := make([]byte, recoveryCodeBytes)
		_, _ = rand.Read(b)
		raw := totpEncoding.EncodeToString(b)
		codes = append(codes, raw[0:4]+"-"+raw[4:8]+"-"+raw[8:12]+"-"+raw[12:16])
		hashes = append(hashes, recoveryCodeHash(raw))
	}
	return codes, hashes
}

// normalizeRecoveryCode ignores case, spaces and hyphens and reports whether the
// result has the form of a recovery code.
func normalizeRecoveryCode(code string) (string, bool) {
	var b strings.Builder
	for _, c := range strings.ToUpper(code) {
		switch {
		case c == ' ' || c == '-':
		case (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'):
			b.WriteRune(c)
		default:
			return "", false
		}
	}
	if b.Len() != recoveryCodeChars {
		return "", false
	}
	return b.String(), true
}

func recoveryCodeHash(normalized string) []byte {
	sum := sha256.Sum256([]byte(normalized))
	return sum[:]
}
