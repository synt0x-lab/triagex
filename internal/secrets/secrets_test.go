package secrets

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func key(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, KeySize)) }

func mustParse(t *testing.T, s string) *Ring {
	t.Helper()
	r, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	return r
}

func TestSealOpen(t *testing.T) {
	t.Parallel()
	r := mustParse(t, "k1:"+key(1)+"\n")
	plain := []byte("twenty-byte-secret!!")
	s, err := r.Seal(PurposeTOTP, 42, plain)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	if s.KeyID != "k1" || bytes.Contains(s.Data, plain) {
		t.Fatalf("Seal() = %+v: wrong key or plaintext visible", s)
	}
	got, err := r.Open(PurposeTOTP, 42, s)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open() = %q, %v", got, err)
	}
	// A fresh nonce every time: the same secret never gives the same ciphertext.
	s2, _ := r.Seal(PurposeTOTP, 42, plain)
	if bytes.Equal(s.Data, s2.Data) {
		t.Error("two seals of the same plaintext are equal")
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	r := mustParse(t, "k1:"+key(1)+"\n")
	s, err := r.Seal(PurposeTOTP, 42, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	flipped := Sealed{KeyID: s.KeyID, Data: bytes.Clone(s.Data)}
	flipped.Data[len(flipped.Data)-1] ^= 1

	other := mustParse(t, "k1:"+key(2)+"\n") // same ID, different key

	tests := []struct {
		name    string
		ring    *Ring
		purpose Purpose
		owner   int64
		sealed  Sealed
		want    error
	}{
		{"other user (copied row)", r, PurposeTOTP, 43, s, ErrDecrypt},
		{"other purpose", r, Purpose("webhook"), 42, s, ErrDecrypt},
		{"changed ciphertext", r, PurposeTOTP, 42, flipped, ErrDecrypt},
		{"truncated", r, PurposeTOTP, 42, Sealed{KeyID: "k1", Data: s.Data[:10]}, ErrDecrypt},
		{"unknown key ID", r, PurposeTOTP, 42, Sealed{KeyID: "k9", Data: s.Data}, ErrUnknownKey},
		{"wrong key", other, PurposeTOTP, 42, s, ErrDecrypt},
	}
	for _, tt := range tests {
		if _, err := tt.ring.Open(tt.purpose, tt.owner, tt.sealed); !errors.Is(err, tt.want) {
			t.Errorf("%s: Open() error = %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestRotation(t *testing.T) {
	t.Parallel()
	old := mustParse(t, "k1:"+key(1)+"\n")
	s, err := old.Seal(PurposeTOTP, 7, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	both := mustParse(t, "k1:"+key(1)+"\nk2:"+key(2)+"\n")
	if !both.NeedsRotation(s) || both.CurrentKeyID() != "k2" {
		t.Fatalf("NeedsRotation = false or current %s", both.CurrentKeyID())
	}
	plain, err := both.Open(PurposeTOTP, 7, s)
	if err != nil {
		t.Fatalf("old ciphertext with the extended ring: %v", err)
	}
	re, err := both.Seal(PurposeTOTP, 7, plain)
	if err != nil || re.KeyID != "k2" || both.NeedsRotation(re) {
		t.Fatalf("re-seal = %+v, %v", re, err)
	}
	newOnly := mustParse(t, "k2:"+key(2)+"\n")
	if _, err := newOnly.Open(PurposeTOTP, 7, re); err != nil {
		t.Errorf("rotated ciphertext without the old key: %v", err)
	}
	if _, err := newOnly.Open(PurposeTOTP, 7, s); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unrotated ciphertext without the old key: %v, want ErrUnknownKey", err)
	}
}

func TestParseRejectsWrongKeySizes(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"short": "k1:" + base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"long":  "k1:" + base64.StdEncoding.EncodeToString(make([]byte, 48)),
		"empty": "# nothing\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: Parse succeeded", name)
		}
	}
}

func TestGenerateKey(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "secrets.keys")
	for _, want := range []string{"k1", "k2"} {
		id, err := GenerateKey(path)
		if err != nil || id != want {
			t.Fatalf("GenerateKey() = %s, %v; want %s", id, err, want)
		}
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.CurrentKeyID() != "k2" {
		t.Errorf("current = %s", r.CurrentKeyID())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("file mode %v is readable by others", perm)
	}
}

func TestInvalidPurpose(t *testing.T) {
	t.Parallel()
	r := mustParse(t, "k1:"+key(1)+"\n")
	if _, err := r.Seal(Purpose("to:tp"), 1, []byte("x")); err == nil {
		t.Error("Seal with a ':' in the purpose succeeded")
	}
}
