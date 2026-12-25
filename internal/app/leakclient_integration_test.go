//go:build integration

package app_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/config"
)

// secretName matches the names of fields, parameters and settings that may hold a
// secret. It is wide on purpose: what is no secret is listed with a reason.
var secretName = regexp.MustCompile(`(?i)pass|token|secret|code|key|state|nonce|credential|cookie|otp|ur[il]|hint|challenge|verifier|private|signature|authorization`)

// notSecret names the fields that secretName matches and that hold no secret, as
// "<direction>.<name>" for all operations or "<operation> <direction>.<name>" for one.
// Directions are request and response (bodies), path, query, cookie and header.
var notSecret = map[string]string{
	"path.token_id":               "the ID of a token",
	"cookie.triagex_mfa":          "the name of the cookie without auth.secure_cookie; the test runs with it",
	"cookie.triagex_oidc":         "the name of the cookie without auth.secure_cookie; the test runs with it",
	"upload-scan header.Location": "the address of the scan",

	"request.base_url":    "the address of a Jira site",
	"request.codeowners":  "the CODEOWNERS file of a repository",
	"request.package_url": "a package URL",
	"request.project_key": "the key of a Jira project",
	"request.state":       "the triage state of findings or the life-cycle state of a version",
	"request.key":         "the key of a Jira issue",

	"response.base_url":                 "the address of a Jira site",
	"response.code":                     "the error code of a failed scan",
	"response.codeowners":               "the assets with a CODEOWNERS file",
	"response.codeowners_invalid_lines": "a number of lines",
	"response.fix_state":                "whether a fixed version exists",
	"response.hint":                     "the last characters of an API token, stored and shown to recognize it",
	"response.identity_key":             "the normalized identifier of an asset",
	"response.issue_key":                "the key of a Jira issue",
	"response.key":                      "the key of a Jira issue or project, or of a tag",
	"response.package_key":              "the normalized name of a package",
	"response.package_url":              "a package URL",
	"response.project_key":              "the key of a Jira project",
	"response.recovery_codes_left":      "a number of codes",
	"response.reported_state":           "the triage state last reported to Jira",
	"response.state":                    "the state of a finding, version, issue or run",
	"response.token_id":                 "the ID of a token",
	"response.token_name":               "the name of a token",
	"response.triage_state":             "the triage state of a finding",
	"response.url":                      "the address of a reference or a Jira issue",
	"response.version_state":            "the life-cycle state of a version",
}

func init() {
	for _, op := range []string{"confirm-held-mitigations", "discard-held-mitigations", "get-scan", "list-scans", "upload-scan"} {
		notSecret[op+" response.secret"] = "the number of findings of the kind secret"
	}
}

// secretField is a place in the API where a secret enters or leaves.
type secretField struct{ operation, direction, name string }

func (f secretField) String() string { return f.operation + " " + f.direction + "." + f.name }

// exempt reports whether the field is on the list, and marks the entry as used.
func (f secretField) exempt(used map[string]bool) bool {
	for _, key := range []string{f.String(), f.direction + "." + f.name} {
		if _, ok := notSecret[key]; ok {
			used[key] = true
			return true
		}
	}
	return false
}

// secretFields returns every place of the API description where a secret may enter or
// leave, except those in notSecret; unused entries of notSecret are an error.
func secretFields(t *testing.T, api *huma.OpenAPI) map[secretField]bool {
	t.Helper()
	fields, used := map[secretField]bool{}, map[string]bool{}
	add := func(f secretField) {
		if !f.exempt(used) {
			fields[f] = true
		}
	}
	var walk func(op, direction string, s *huma.Schema, seen []string)
	walk = func(op, direction string, s *huma.Schema, seen []string) {
		if s == nil {
			return
		}
		if s.Ref != "" {
			if slices.Contains(seen, s.Ref) {
				return
			}
			walk(op, direction, api.Components.Schemas.SchemaFromRef(s.Ref), append(slices.Clone(seen), s.Ref))
			return
		}
		for name, p := range s.Properties {
			if secretName.MatchString(name) && p.Type != huma.TypeBoolean {
				add(secretField{op, direction, name})
			}
			walk(op, direction, p, seen)
		}
		walk(op, direction, s.Items, seen)
		if sub, ok := s.AdditionalProperties.(*huma.Schema); ok {
			walk(op, direction, sub, seen)
		}
		for _, sub := range slices.Concat(s.OneOf, s.AnyOf, s.AllOf) {
			walk(op, direction, sub, seen)
		}
	}
	for _, o := range operationsOf(api) {
		op := o.OperationID
		for _, p := range o.Parameters {
			if p.In == "cookie" || secretName.MatchString(p.Name) {
				add(secretField{op, p.In, p.Name})
			}
		}
		if o.RequestBody != nil {
			for _, m := range o.RequestBody.Content {
				walk(op, "request", m.Schema, nil)
			}
		}
		for _, r := range o.Responses {
			for name := range r.Headers {
				if name == "Set-Cookie" || name == "Location" || secretName.MatchString(name) {
					add(secretField{op, "header", name})
				}
			}
			for _, m := range r.Content {
				walk(op, "response", m.Schema, nil)
			}
		}
	}
	for key := range notSecret {
		if !used[key] {
			t.Errorf("notSecret: the API has no %q any more; remove the entry", key)
		}
	}
	return fields
}

func operationsOf(api *huma.OpenAPI) []*huma.Operation {
	var out []*huma.Operation
	for _, p := range api.Paths {
		for _, o := range []*huma.Operation{p.Get, p.Put, p.Post, p.Delete, p.Patch, p.Head, p.Options} {
			if o != nil {
				out = append(out, o)
			}
		}
	}
	return out
}

// client calls the running server like browsers and CI jobs do. It registers the value
// of every secret field that it sends or receives, and notes that the field occurred.
type client struct {
	t    *testing.T
	base string
	ops  map[string]*huma.Operation

	secrets *leakScan
	// seen are the secret fields that occurred, succeeded the operations that did.
	seen      map[secretField]bool
	succeeded map[string]bool
	addresses int
}

// caller is one browser or CI job with its cookies or API token and its address.
type caller struct {
	cookies map[string]string
	token   string
	address string
}

func (c *client) caller() *caller {
	c.addresses++
	return &caller{cookies: map[string]string{}, address: fmt.Sprintf("192.0.2.%d", c.addresses)}
}

// secret registers a secret that the test chose itself.
func (c *client) secret(name, value string) string {
	c.secrets.add(name, value)
	return value
}

// field notes a value of a field and registers it when it is a secret.
func (c *client) field(op, direction, name string, value any) {
	f := secretField{op, direction, name}
	if f.exempt(map[string]bool{}) {
		return
	}
	c.seen[f] = true
	switch v := value.(type) {
	case string:
		c.secrets.add(f.String(), v)
		// People type recovery codes with and without hyphens.
		c.secrets.add(f.String()+" without hyphens", strings.ReplaceAll(v, "-", ""))
	case []any:
		for i, e := range v {
			if s, ok := e.(string); ok {
				c.field(op, direction, name, s)
			} else {
				c.t.Fatalf("%s: element %d is no text", f, i)
			}
		}
	case bool, nil:
	default:
		c.t.Fatalf("%s holds %T: say how the search recognizes it", f, value)
	}
}

func (c *client) walk(op, direction string, v any) {
	switch v := v.(type) {
	case map[string]any:
		for name, e := range v {
			if _, isBool := e.(bool); secretName.MatchString(name) && !isBool {
				c.field(op, direction, name, e)
			}
			c.walk(op, direction, e)
		}
	case []any:
		for _, e := range v {
			c.walk(op, direction, e)
		}
	}
}

// Bodies of requests: raw data of a media type, or anything that becomes JSON.
type raw struct {
	contentType string
	data        []byte
}

type response struct {
	status   int
	body     []byte
	json     map[string]any
	location string
}

func (r response) id() int64 {
	n, _ := r.json["id"].(float64)
	return int64(n)
}

func (r response) text(name string) string {
	s, _ := r.json[name].(string)
	return s
}

// send calls the operation op. Args replace the path parameters in order; url.Values
// are the query.
func (c *client) send(who *caller, op string, body any, args ...any) response {
	c.t.Helper()
	o := c.ops[op]
	if o == nil {
		c.t.Fatalf("no operation %q", op)
	}
	path, query := o.Path, url.Values{}
	for _, a := range args {
		if q, ok := a.(url.Values); ok {
			query = q
			for name, v := range q {
				if secretName.MatchString(name) {
					c.field(op, "query", name, v[0])
				}
			}
			continue
		}
		from, to := strings.Index(path, "{"), strings.Index(path, "}")
		path = path[:from] + fmt.Sprint(a) + path[to+1:]
	}
	var data []byte
	contentType := ""
	switch b := body.(type) {
	case nil:
	case raw:
		contentType, data = b.contentType, b.data
	default:
		contentType = "application/json"
		var err error
		if data, err = json.Marshal(b); err != nil {
			c.t.Fatal(err)
		}
		var v any
		_ = json.Unmarshal(data, &v)
		c.walk(op, "request", v)
	}
	target := c.base + "/api/v1" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(c.t.Context(), o.Method, target, bytes.NewReader(data))
	if err != nil {
		c.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Forwarded-For", who.address)
	if who.token != "" {
		req.Header.Set("Authorization", "Bearer "+who.token)
	}
	for name, value := range who.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
		if slices.ContainsFunc(o.Parameters, func(p *huma.Param) bool { return p.In == "cookie" && p.Name == name }) {
			c.field(op, "cookie", name, value)
		}
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // follows no redirects
	if err != nil {
		c.t.Fatalf("%s: %v", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out := response{status: resp.StatusCode, location: resp.Header.Get("Location")}
	if out.body, err = io.ReadAll(resp.Body); err != nil {
		c.t.Fatalf("%s: %v", op, err)
	}
	for _, ck := range resp.Cookies() {
		c.field(op, "header", "Set-Cookie", ck.Value)
		if ck.MaxAge < 0 {
			delete(who.cookies, ck.Name)
		} else {
			who.cookies[ck.Name] = ck.Value
		}
	}
	if u, err := url.Parse(out.location); err == nil && out.location != "" && u.IsAbs() {
		c.seen[secretField{op, "header", "Location"}] = true
		for name, v := range u.Query() {
			if secretName.MatchString(name) && name != "redirect_uri" && name != "code_challenge_method" {
				c.secrets.add(op+" "+name, v[0])
			}
		}
	} else if out.location != "" {
		c.seen[secretField{op, "header", "Location"}] = true
	}
	var v any
	if json.Unmarshal(out.body, &v) == nil {
		out.json, _ = v.(map[string]any)
		// The content of downloads and exports is data, not fields of the API.
		if resp.StatusCode < 400 && resp.Header.Get("Content-Disposition") == "" {
			c.walk(op, "response", v)
		}
	}
	if resp.StatusCode < 400 {
		c.succeeded[op] = true
	}
	return out
}

// do is send for a call that must succeed.
func (c *client) do(who *caller, op string, body any, args ...any) response {
	c.t.Helper()
	r := c.send(who, op, body, args...)
	if r.status >= 400 {
		c.t.Fatalf("%s: status %d: %s", op, r.status, r.body)
	}
	return r
}

// refused is send for a call that must be refused with status.
func (c *client) refused(who *caller, status int, op string, body any, args ...any) {
	c.t.Helper()
	r := c.send(who, op, body, args...)
	if r.status != status {
		c.t.Fatalf("%s: status %d, want %d: %s", op, r.status, status, r.body)
	}
}

// configSecrets registers the secrets of a configuration, found by the names of the
// settings: the values, and the keys in key ring files. Every setting that may hold one
// must be set, or its file.
func configSecrets(t *testing.T, scan *leakScan, cfg config.Config, readFile func(string) []byte) {
	t.Helper()
	var walk func(prefix string, v reflect.Value)
	walk = func(prefix string, v reflect.Value) {
		siblings := map[string]string{}
		for i := range v.NumField() {
			if v.Field(i).Kind() == reflect.String {
				siblings[v.Type().Field(i).Tag.Get("koanf")] = v.Field(i).String()
			}
		}
		for i := range v.NumField() {
			f, name := v.Field(i), v.Type().Field(i).Tag.Get("koanf")
			key := prefix + name
			switch {
			case f.Kind() == reflect.Struct:
				walk(key+".", f)
			case f.Kind() != reflect.String || !secretName.MatchString(name) || slices.Contains([]string{"public_url", "totp_issuer"}, name):
			case strings.HasSuffix(name, "_file") && f.String() != "":
				for line := range strings.Lines(string(readFile(f.String()))) {
					id, encoded, ok := strings.Cut(strings.TrimSpace(line), ":")
					if !ok || strings.HasPrefix(id, "#") {
						continue
					}
					k, err := base64.StdEncoding.DecodeString(encoded)
					if err != nil || len(k) < 32 {
						t.Fatalf("%s: unexpected line: %v", key, err)
					}
					scan.add(key, encoded)
					scan.addBytes(key, k)
				}
			case strings.HasSuffix(name, "_file"):
				if siblings[strings.TrimSuffix(name, "_file")] == "" {
					t.Errorf("the test sets neither %s nor its value", key)
				}
			case f.String() == "" && siblings[name+"_file"] == "":
				t.Errorf("the test does not set %s", key)
			default:
				scan.add(key, f.String())
			}
		}
	}
	walk("", reflect.ValueOf(cfg))
}

// randomText returns n random letters and digits.
func randomText(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// newPassword returns a random password that every escaping changes.
func newPassword() string { return `é"<&+/% ` + randomText(24) + `\'` }

// logBuffer keeps the server's log.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Collect(strings.Lines(l.buf.String()))
}

// mailServer accepts e-mails without TLS; it refuses the first login with a text that
// repeats the credentials.
type mailServer struct {
	ln net.Listener

	mu       sync.Mutex
	refused  bool
	messages []string
}

func newMailServer(t *testing.T) *mailServer {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mailServer{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(conn)
		}
	}()
	return m
}

func (m *mailServer) port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mailServer) received() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.messages)
}

func (m *mailServer) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	reply := func(l string) { _, _ = io.WriteString(conn, l+"\r\n") }
	reply("220 test ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch line = strings.TrimSpace(line); strings.ToUpper(strings.SplitN(line, " ", 2)[0]) {
		case "EHLO":
			reply("250-test")
			reply("250 AUTH PLAIN")
		case "AUTH":
			m.mu.Lock()
			first := !m.refused
			m.refused = true
			m.mu.Unlock()
			if first {
				b, _ := base64.StdEncoding.DecodeString(line[strings.LastIndex(line, " ")+1:])
				reply("535 5.7.8 refused " + line + " (" + strings.ReplaceAll(string(b), "\x00", " ") + ")")
				continue
			}
			reply("235 ok")
		case "DATA":
			reply("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			m.messages = append(m.messages, b.String())
			m.mu.Unlock()
			reply("250 ok")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("250 ok")
		}
	}
}

// sortedKeys returns the keys of m as sorted texts.
func sortedKeys[K comparable, V any](m map[K]V) []string {
	out := make([]string, 0, len(m))
	for k := range maps.Keys(m) {
		out = append(out, fmt.Sprint(k))
	}
	slices.Sort(out)
	return out
}
