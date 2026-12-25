package audit

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCanonicalJSON(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ in, want string }{
		{`{}`, `{}`},
		{`{"b": 1, "a": [true, null, "x"]}`, `{"a":[true,null,"x"],"b":1}`},
		// MySQL may print numbers differently from Go: one form for both.
		{`{"n": 100.0, "m": 1e2, "f": 0.5, "g": 1.25E-7}`, `{"f":0.5,"g":1.25e-07,"m":100,"n":100}`},
		{`{"big": 18446744073709551615, "neg": -9223372036854775808}`, `{"big":18446744073709551615,"neg":-9223372036854775808}`},
		// HTML characters are not escaped (MySQL does not escape them either).
		{"{\"s\": \"<a&b>\", \"u\": \"\\u00e9\\u2028\"}", "{\"s\":\"<a&b>\",\"u\":\"é\\u2028\"}"},
		{`{"nested": {"z": {"y": 1, "x": 2}}}`, `{"nested":{"z":{"x":2,"y":1}}}`},
	} {
		got, err := canonicalJSON([]byte(tc.in))
		if err != nil {
			t.Errorf("canonicalJSON(%s) error = %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("canonicalJSON(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{``, `{`, `{} {}`, `{"a": 1e999}`} {
		if _, err := canonicalJSON([]byte(bad)); err == nil {
			t.Errorf("canonicalJSON(%q) succeeded, want an error", bad)
		}
	}
}

func testEvent() *sealed {
	return &sealed{
		Seq: 7, KeyID: "k1", OccurredAt: time.Date(2026, 11, 23, 8, 0, 0, 123456000, time.UTC),
		Action: "user.update", Outcome: "success", ActorUserID: sql.NullInt64{Int64: 3, Valid: true},
		ActorName: "alice", TargetType: "user", TargetID: "9", ClientIP: "192.0.2.1", RequestID: "r1",
		Details: []byte(`{"changes":{"email":{"from":"a","to":"b"}}}`),
	}
}

// TestSealCoversEveryField: changing any sealed field, the previous hash or the key
// changes the seal; the encoding of the details does not.
func TestSealCoversEveryField(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{1}, 32)
	prev := bytes.Repeat([]byte{2}, 32)
	base, err := seal(key, prev, testEvent())
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := seal(key, prev, testEvent()); !bytes.Equal(base, again) {
		t.Fatal("seal is not deterministic")
	}
	reformatted := testEvent()
	reformatted.Details = []byte(`{ "changes" : { "email" : { "to" : "b", "from" : "a" } } }`)
	if got, _ := seal(key, prev, reformatted); !bytes.Equal(base, got) {
		t.Error("the encoding of the details changes the seal")
	}

	changes := map[string]func(e *sealed){
		"seq":           func(e *sealed) { e.Seq++ },
		"key_id":        func(e *sealed) { e.KeyID = "k2" },
		"occurred_at":   func(e *sealed) { e.OccurredAt = e.OccurredAt.Add(time.Microsecond) },
		"action":        func(e *sealed) { e.Action = "user.create" },
		"outcome":       func(e *sealed) { e.Outcome = "failure" },
		"actor_user_id": func(e *sealed) { e.ActorUserID = sql.NullInt64{} },
		"actor_user_0":  func(e *sealed) { e.ActorUserID = sql.NullInt64{Valid: true} },
		"actor_name":    func(e *sealed) { e.ActorName = "mallory" },
		"token_id":      func(e *sealed) { e.TokenID = sql.NullInt64{Int64: 1, Valid: true} },
		"target_type":   func(e *sealed) { e.TargetType = "role" },
		"target_id":     func(e *sealed) { e.TargetID = "10" },
		"client_ip":     func(e *sealed) { e.ClientIP = "192.0.2.2" },
		"request_id":    func(e *sealed) { e.RequestID = "r2" },
		"details":       func(e *sealed) { e.Details = []byte(`{}`) },
		// Moving a character between neighboring fields: the length prefixes differ.
		"boundary": func(e *sealed) { e.TargetType, e.TargetID = "user9", "" },
	}
	for name, change := range changes {
		e := testEvent()
		change(e)
		got, err := seal(key, prev, e)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(base, got) {
			t.Errorf("changing %s does not change the seal", name)
		}
	}
	if got, _ := seal(key, nil, testEvent()); bytes.Equal(base, got) {
		t.Error("the previous hash does not change the seal")
	}
	if got, _ := seal(bytes.Repeat([]byte{3}, 32), prev, testEvent()); bytes.Equal(base, got) {
		t.Error("the key does not change the seal")
	}
}

func TestParseKeyRing(t *testing.T) {
	t.Parallel()

	k32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	k31 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 31))
	ring, err := ParseKeyRing(strings.NewReader("# comment\n\nk1:" + k32 + "\r\nk2: " + k32 + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if ring.Current().ID != "k2" || strings.Join(ring.IDs(), ",") != "k1,k2" {
		t.Errorf("ring = %v, current %s", ring.IDs(), ring.Current().ID)
	}
	if _, ok := ring.Secret("k1"); !ok {
		t.Error("k1 missing")
	}
	for name, in := range map[string]string{
		"empty":     "# nothing\n",
		"no colon":  k32 + "\n",
		"short key": "k1:" + k31 + "\n",
		"not b64":   "k1:not base64!\n",
		"bad id":    "k 1:" + k32 + "\n",
		"long id":   strings.Repeat("k", 33) + ":" + k32 + "\n",
		"duplicate": "k1:" + k32 + "\nk1:" + k32 + "\n",
	} {
		if _, err := ParseKeyRing(strings.NewReader(in)); err == nil {
			t.Errorf("%s: ParseKeyRing succeeded, want an error", name)
		}
	}
}

func TestGenerateKey(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.keys")
	for _, want := range []string{"k1", "k2", "k3"} {
		id, err := GenerateKey(path)
		if err != nil {
			t.Fatal(err)
		}
		if id != want {
			t.Errorf("GenerateKey() = %s, want %s", id, want)
		}
	}
	ring, err := LoadKeyRing(path)
	if err != nil {
		t.Fatal(err)
	}
	if ring.Current().ID != "k3" || len(ring.IDs()) != 3 {
		t.Errorf("ring = %v", ring.IDs())
	}
	a, _ := ring.Secret("k1")
	b, _ := ring.Secret("k2")
	if bytes.Equal(a, b) || len(a) != MinKeySize {
		t.Error("keys are not random 32-byte keys")
	}
	// A file without a final newline gets one before the new key.
	b0, _ := os.ReadFile(path)
	if err := os.WriteFile(path, bytes.TrimSuffix(b0, []byte("\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if id, err := GenerateKey(path); err != nil || id != "k4" {
		t.Fatalf("GenerateKey() = %s, %v", id, err)
	}
	if _, err := LoadKeyRing(path); err != nil {
		t.Fatal(err)
	}
}

func TestParseHead(t *testing.T) {
	t.Parallel()

	h := Head{Seq: 42, Hash: bytes.Repeat([]byte{0xab}, 32)}
	got, err := ParseHead(h.String())
	if err != nil || got.Seq != 42 || !bytes.Equal(got.Hash, h.Hash) {
		t.Fatalf("ParseHead(%s) = %v, %v", h, got, err)
	}
	for _, bad := range []string{"", "42", "0:" + strings.Repeat("ab", 32), "42:abcd", "x:" + strings.Repeat("ab", 32)} {
		if _, err := ParseHead(bad); err == nil {
			t.Errorf("ParseHead(%q) succeeded", bad)
		}
	}
}
