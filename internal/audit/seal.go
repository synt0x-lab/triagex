package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync/atomic"
	"time"
)

// The chain: every event is sealed with
//
//	hash = HMAC-SHA256(key, "triagex/audit/v1" || previous hash || event)
//
// where every part is length-prefixed and the event is every column except the
// auto-increment ID (a storage key; seq is the event's position). The key ring is
// process-wide: the composition root installs it once at startup (InstallKeyRing),
// so that no service can write an unsealed event because it was wired without it.

const chainDomain = "triagex/audit/v1"

// ErrNoKeyRing is returned when an event is recorded before a key ring is installed.
var ErrNoKeyRing = errors.New("audit: no key ring installed: set audit.keys_file (create one with `triagex audit keygen`)")

var installed atomic.Pointer[KeyRing]

// InstallKeyRing makes ring the key ring that seals events from now on.
func InstallKeyRing(ring *KeyRing) {
	installed.Store(ring)
}

// InstalledKeyRing returns the installed key ring, or nil.
func InstalledKeyRing() *KeyRing {
	return installed.Load()
}

// sealed are the columns of an event that its hash covers.
type sealed struct {
	Seq         int64
	KeyID       string
	OccurredAt  time.Time
	Action      string
	Outcome     string
	ActorUserID sql.NullInt64
	ActorName   string
	TokenID     sql.NullInt64
	TargetType  string
	TargetID    string
	ClientIP    string
	RequestID   string
	Details     []byte
}

// seal computes the hash of e after prev (nil before the first event).
func seal(secret, prev []byte, e *sealed) ([]byte, error) {
	details, err := canonicalJSON(e.Details)
	if err != nil {
		return nil, fmt.Errorf("audit: details of event %d: %w", e.Seq, err)
	}
	var b encoder
	b.bytes([]byte(chainDomain))
	b.bytes(prev)
	b.int(e.Seq)
	b.str(e.KeyID)
	b.str(formatTime(e.OccurredAt))
	b.str(e.Action)
	b.str(e.Outcome)
	b.nullInt(e.ActorUserID)
	b.str(e.ActorName)
	b.nullInt(e.TokenID)
	b.str(e.TargetType)
	b.str(e.TargetID)
	b.str(e.ClientIP)
	b.str(e.RequestID)
	b.bytes(details)
	mac := hmac.New(sha256.New, secret)
	mac.Write(b.buf.Bytes())
	return mac.Sum(nil), nil
}

// encoder writes length-prefixed fields, so that no two different events encode to
// the same bytes ("ab"+"c" vs "a"+"bc").
type encoder struct{ buf bytes.Buffer }

func (e *encoder) bytes(b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	e.buf.Write(n[:])
	e.buf.Write(b)
}

func (e *encoder) str(s string) { e.bytes([]byte(s)) }

func (e *encoder) int(v int64) { e.str(strconv.FormatInt(v, 10)) }

// nullInt encodes NULL as an empty field and a value as its decimal digits, which
// are never empty.
func (e *encoder) nullInt(v sql.NullInt64) {
	if !v.Valid {
		e.bytes(nil)
		return
	}
	e.int(v.Int64)
}

// timeLayout is the stored precision of DATETIME(6), in UTC.
const timeLayout = "2006-01-02T15:04:05.000000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// storedTime is t as DATETIME(6) stores it: UTC, truncated to microseconds (MySQL
// would round, so the value is truncated before it is written and sealed).
func storedTime(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// canonicalJSON re-encodes a JSON document so that the encoding MySQL returns for a
// JSON column and the one the application wrote seal alike: object keys sorted,
// no insignificant whitespace, strings escaped the same way, numbers in one form
// (integers as integers, other numbers in the shortest form of their float64 value).
func canonicalJSON(doc []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid JSON: trailing data")
	}
	v, err := canonicalNumbers(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func canonicalNumbers(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		return canonicalNumber(x)
	case map[string]any:
		for k, e := range x {
			c, err := canonicalNumbers(e)
			if err != nil {
				return nil, err
			}
			x[k] = c
		}
	case []any:
		for i, e := range x {
			c, err := canonicalNumbers(e)
			if err != nil {
				return nil, err
			}
			x[i] = c
		}
	}
	return v, nil
}

func canonicalNumber(n json.Number) (json.Number, error) {
	s := n.String()
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return json.Number(strconv.FormatInt(i, 10)), nil
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return json.Number(strconv.FormatUint(u, 10)), nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return "", fmt.Errorf("invalid number %q", s)
	}
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		// 100.0 and 1e2 are the integer 100, as MySQL may print either.
		return json.Number(strconv.FormatInt(int64(f), 10)), nil
	}
	return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), nil
}
