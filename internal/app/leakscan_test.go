package app_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// leakScan searches texts for known secrets in every form in which a program is likely
// to write them by mistake: plain (whatever the case), JSON-escaped, quoted,
// URL-encoded, hex, base64 (both alphabets, with or without padding, also as a part of
// a longer encoded text), and as a plain SHA-256, which an attacker can test guesses
// against.
type leakScan struct {
	needles []needle
	known   map[string]bool
}

type needle struct {
	// name says which secret this is, form how it is written.
	name, form string
	text       string
	// fold compares without case; text is lowercase then.
	fold bool
	// digits is set for one-time codes: text must not be a part of a longer number,
	// word or fraction of a second.
	digits *regexp.Regexp
}

// minPart is the length from which a part of a secret counts as the secret.
const minPart = 12

var alphanumeric = regexp.MustCompile(`[0-9A-Za-z]+`)

// add registers a secret text. The longest alphanumeric part of it is searched too: it
// looks the same however the rest is escaped.
func (l *leakScan) add(name, secret string) {
	if secret == "" || l.known[secret] {
		return
	}
	if l.known == nil {
		l.known = map[string]bool{}
	}
	l.known[secret] = true
	if len(secret) < minPart {
		code := regexp.MustCompile(`(?i)(^|[^0-9A-Za-z.])` + regexp.QuoteMeta(secret) + `([^0-9A-Za-z]|$)`)
		l.needles = append(l.needles, needle{name: name, form: "plain", digits: code})
		l.addBytes(name, []byte(secret))
		return
	}
	texts := []string{secret}
	part := ""
	for _, p := range alphanumeric.FindAllString(secret, -1) {
		if len(p) > len(part) {
			part = p
		}
	}
	if len(part) >= minPart && part != secret {
		texts = append(texts, part)
	}
	for _, text := range texts {
		inner := escaped(text, true)
		for _, f := range []struct{ form, text string }{
			{"plain", text},
			{"JSON", inner},
			{"JSON", escaped(text, false)},
			{"JSON in JSON", escaped(inner, true)},
			{"quoted", strings.Trim(strconv.Quote(text), `"`)},
			{"URL-encoded", url.QueryEscape(text)},
			{"URL-encoded", url.PathEscape(text)},
		} {
			l.needle(needle{name: name, form: f.form, text: strings.ToLower(f.text), fold: true})
		}
		l.addBytes(name, []byte(text))
	}
}

// escaped returns text as it stands within a JSON string.
func escaped(text string, html bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(html)
	if err := enc.Encode(text); err != nil {
		panic(err) // a string can always be encoded
	}
	quoted := strings.TrimSuffix(b.String(), "\n")
	return quoted[1 : len(quoted)-1]
}

// addBytes registers the encodings of secret bytes, and of their SHA-256.
func (l *leakScan) addBytes(name string, secret []byte) {
	sum := sha256.Sum256(secret)
	for _, b := range []struct {
		form string
		data []byte
	}{{"", secret}, {"SHA-256 in ", sum[:]}} {
		l.needle(needle{name: name, form: b.form + "hex", text: hex.EncodeToString(b.data), fold: true})
		if len(b.data) >= minPart {
			l.needle(needle{name: name, form: b.form + "bytes", text: string(b.data)})
		}
		// The text is the same for every position modulo 3 in a longer encoded text,
		// without the characters that its neighbors share.
		for offset := range 3 {
			data := append(make([]byte, offset), b.data...)
			from, to := (offset*8+5)/6, len(data)*8/6
			l.needle(needle{name: name, form: b.form + "base64", text: base64.RawStdEncoding.EncodeToString(data)[from:to]})
			l.needle(needle{name: name, form: b.form + "base64url", text: base64.RawURLEncoding.EncodeToString(data)[from:to]})
		}
	}
}

func (l *leakScan) needle(n needle) {
	if !slices.ContainsFunc(l.needles, func(o needle) bool { return o.text == n.text && o.fold == n.fold && o.digits == nil }) {
		l.needles = append(l.needles, n)
	}
}

// find returns the secrets that text contains, as "name (form)" by name.
func (l *leakScan) find(text string) map[string]string {
	found := map[string]string{}
	lower := strings.ToLower(text)
	for _, n := range l.needles {
		if _, ok := found[n.name]; ok {
			continue
		}
		var hit bool
		switch {
		case n.digits != nil:
			hit = n.digits.MatchString(text)
		case n.fold:
			hit = strings.Contains(lower, n.text)
		default:
			hit = strings.Contains(text, n.text)
		}
		if hit {
			found[n.name] = n.form
		}
	}
	return found
}

func TestLeakScan(t *testing.T) {
	t.Parallel()
	// A secret that every escaping changes, and a one-time code.
	secret := `p"ä <&+/` + strings.Repeat("Zq7", 6) + `%\`
	const code = "482913"
	var l leakScan
	l.add("secret", secret)
	l.add("code", code)
	js := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	std := base64.StdEncoding.EncodeToString
	sum := sha256.Sum256([]byte(secret))
	codeSum := sha256.Sum256([]byte(code))
	for name, tt := range map[string]struct{ text, want string }{
		"plain":                  {"x " + secret + " y", "secret"},
		"lowercase":              {strings.ToLower(secret), "secret"},
		"JSON":                   {js(map[string]string{"a": secret}), "secret"},
		"JSON in JSON":           {js(js(map[string]string{"a": secret})), "secret"},
		"quoted":                 {strconv.Quote(secret), "secret"},
		"query":                  {url.Values{"a": {secret}}.Encode(), "secret"},
		"path":                   {url.PathEscape(secret), "secret"},
		"hex":                    {hex.EncodeToString([]byte(secret)), "secret"},
		"uppercase hex":          {strings.ToUpper(hex.EncodeToString([]byte(secret))), "secret"},
		"base64":                 {std([]byte(secret)), "secret"},
		"base64url, no padding":  {base64.RawURLEncoding.EncodeToString([]byte(secret)), "secret"},
		"in longer base64":       {std([]byte("user:" + secret + ":more")), "secret"},
		"in longer base64, +1":   {std([]byte("user1:" + secret + ":more")), "secret"},
		"in longer base64, +2":   {std([]byte("user12:" + secret + ":more")), "secret"},
		"SHA-256 in hex":         {hex.EncodeToString(sum[:]), "secret"},
		"SHA-256 in base64":      {std(sum[:]), "secret"},
		"SHA-256 as bytes":       {string(sum[:]), "secret"},
		"a part":                 {strings.Repeat("Zq7", 6), "secret"},
		"code":                   {`{"code":"482913"}`, "code"},
		"code in a query":        {"code=482913&x=1", "code"},
		"code in base64":         {std([]byte(code)), "code"},
		"code as SHA-256":        {hex.EncodeToString(codeSum[:]), "code"},
		"nothing":                {"2026-12-25T10:00:00Z", ""},
		"code in a time":         {"2026-12-25T10:00:00.482913Z", ""},
		"code in a longer ID":    {`{"id":1482913}`, ""},
		"code in a hexadecimal":  {"a482913f", ""},
		"beginning of the value": {secret[:8], ""},
	} {
		got := l.find(tt.text)
		if _, ok := got[tt.want]; (tt.want != "" && !ok) || len(got) > 1 || (tt.want == "" && len(got) != 0) {
			t.Errorf("%s: found %v in %q, want %q", name, got, tt.text, tt.want)
		}
	}
}
