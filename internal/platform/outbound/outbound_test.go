package outbound_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

func TestPublic(t *testing.T) {
	t.Parallel()
	refused := []string{
		"127.0.0.1", "127.255.255.254", "::1", "0.0.0.0", "::",
		"10.0.0.1", "172.16.5.4", "192.168.1.1", "fd00::1", "fc00::1",
		"169.254.169.254", "fe80::1", "fe80::1%eth0",
		"100.64.0.1", "100.127.255.255",
		"224.0.0.1", "ff02::1", "239.255.255.250",
		"192.0.2.10", "198.51.100.1", "203.0.113.7", "2001:db8::1",
		"198.18.0.1", "240.0.0.1", "255.255.255.255",
		// IPv6 forms of internal IPv4 addresses.
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.1.2.3",
		"64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2001:0:4136:e378::1", "::127.0.0.1",
		// Metadata and platform addresses of the clouds, from the vendors' documentation.
		"169.254.169.254",      // AWS, Google Cloud, Azure, Oracle, IBM, DigitalOcean
		"169.254.169.253",      // AWS DNS
		"fd00:ec2::254",        // AWS
		"fd00:ec2::253",        // AWS DNS
		"fd20:ce::254",         // Google Cloud
		"fd00:c1::a9fe:a9fe",   // Oracle Cloud
		"100.100.100.200",      // Alibaba Cloud
		"168.63.129.16",        // Azure platform address, public by range
		"::ffff:168.63.129.16", // the same, IPv4-mapped
	}
	for _, s := range refused {
		if outbound.Public(netip.MustParseAddr(s)) {
			t.Errorf("Public(%s) = true, want false", s)
		}
	}
	allowed := []string{
		"1.1.1.1", "8.8.8.8", "104.192.141.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "100.128.0.1",
		"168.63.129.15", "168.63.129.17", // next to the Azure platform address
	}
	for _, s := range allowed {
		if !outbound.Public(netip.MustParseAddr(s)) {
			t.Errorf("Public(%s) = false, want true", s)
		}
	}
}

func TestAllowedNetworks(t *testing.T) {
	t.Parallel()
	c := outbound.New(outbound.Config{AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}})
	if !c.Allowed(netip.MustParseAddr("10.20.3.4")) || !c.Allowed(netip.MustParseAddr("::ffff:10.20.3.4")) {
		t.Error("an address in an allowed network is refused")
	}
	if c.Allowed(netip.MustParseAddr("10.21.0.1")) || c.Allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("an address outside the allowed networks is allowed")
	}
}

// TestAzurePlatformAddress: the address is refused when connecting to it, written as an
// IPv4 or an IPv4-mapped address or behind a name, and the allowlist permits it.
func TestAzurePlatformAddress(t *testing.T) {
	t.Parallel()
	const azure = "168.63.129.16"
	strict := outbound.New(outbound.Config{Timeout: 5 * time.Second})
	strict.SetResolver(resolverTo(t, netip.MustParseAddr(azure)))
	for _, host := range []string{azure, "[::ffff:" + azure + "]", "jira.example.com"} {
		if err := fail(t, strict, "https://"+host); kindOf(t, err) != outbound.KindRefused {
			t.Errorf("%s: %v, want refused_by_policy", host, err)
		}
	}
	allowing := outbound.New(outbound.Config{AllowedNetworks: []netip.Prefix{netip.MustParsePrefix(azure + "/32")}})
	if !allowing.Allowed(netip.MustParseAddr(azure)) || !allowing.Allowed(netip.MustParseAddr("::ffff:"+azure)) {
		t.Error("an allowed network does not permit the address")
	}
}

// resolverTo returns a resolver that answers every name with the IPv4 address addr,
// from a DNS server on loopback.
func resolverTo(t *testing.T, addr netip.Addr) *net.Resolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// The question is one name (labels up to a zero byte), its type and class.
			end := 12 + bytes.IndexByte(buf[12:n], 0) + 5
			if end > n {
				continue
			}
			isA := binary.BigEndian.Uint16(buf[end-4:]) == 1
			answer := slices.Clone(buf[:end])
			// A response without error to one question, with one answer to a type A
			// question and none to others.
			copy(answer[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
			if isA {
				answer[7] = 1
				ip := addr.As4()
				// The name (a pointer to the question), type A, class IN, a TTL, the address.
				answer = append(answer, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				answer = append(answer, ip[:]...)
			}
			_, _ = conn.WriteTo(answer, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
}

func TestValidateURL(t *testing.T) {
	t.Parallel()
	strict := outbound.New(outbound.Config{})
	lax := outbound.New(outbound.Config{AllowHTTP: true})
	for _, raw := range []string{
		"https://example.atlassian.net", "https://jira.example.com/jira", "https://jira.example.com:8443/",
	} {
		if _, err := strict.ValidateURL(raw); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want ok", raw, err)
		}
	}
	for _, raw := range []string{
		"http://jira.example.com", "ftp://jira.example.com", "file:///etc/passwd", "gopher://x",
		"https://user:pw@jira.example.com", "https://jira.example.com/?a=b", "https://jira.example.com/#x",
		"https://jira.example.com/?", "//jira.example.com", "jira.example.com", "https://", "https://jira.example.com:0",
		"https://jira.example.com:99999", "mailto:a@example.com",
	} {
		_, err := strict.ValidateURL(raw)
		var oe *outbound.Error
		if !errors.As(err, &oe) || oe.Kind != outbound.KindInvalidURL {
			t.Errorf("ValidateURL(%q) = %v, want invalid_url", raw, err)
		}
	}
	if _, err := lax.ValidateURL("http://jira.example.com"); err != nil {
		t.Errorf("http with AllowHTTP: %v", err)
	}
}

func get(t *testing.T, c *outbound.Client, raw string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, raw, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return c.Do(req)
}

// fail requests raw and returns the error; a response, if any, is closed.
func fail(t *testing.T, c *outbound.Client, raw string) error {
	t.Helper()
	resp, err := get(t, c, raw)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func kindOf(t *testing.T, err error) outbound.ErrorKind {
	t.Helper()
	var oe *outbound.Error
	if !errors.As(err, &oe) {
		t.Fatalf("error %v (%T) is not an *outbound.Error", err, err)
	}
	return oe.Kind
}

// loopback is the allowlist of tests: their servers listen on loopback.
var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

func tlsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, outbound.Config) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return srv, outbound.Config{AllowedNetworks: loopback, RootCAs: pool}
}

func TestLoopbackRefusedByDefault(t *testing.T) {
	t.Parallel()
	srv, cfg := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	strict := outbound.New(outbound.Config{RootCAs: cfg.RootCAs})
	err := fail(t, strict, srv.URL)
	if kindOf(t, err) != outbound.KindRefused {
		t.Fatalf("loopback: %v, want refused_by_policy", err)
	}
	// A name that resolves to loopback is refused when connecting, after resolution.
	u, _ := url.Parse(srv.URL)
	err = fail(t, strict, "https://localhost:"+u.Port())
	if kindOf(t, err) != outbound.KindRefused {
		t.Fatalf("localhost: %v, want refused_by_policy", err)
	}
	var oe *outbound.Error
	if errors.As(err, &oe) && oe.Retryable() {
		t.Error("a refused address is retryable")
	}

	resp, err := get(t, outbound.New(cfg), srv.URL) //nolint:bodyclose // ReadBody closes it.
	if err != nil {
		t.Fatalf("allowed loopback: %v", err)
	}
	body, err := outbound.New(cfg).ReadBody(resp)
	if err != nil || string(body) != "ok" {
		t.Fatalf("body %q, %v", body, err)
	}
}

func TestHTTPRefusedWithoutOption(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	err := fail(t, outbound.New(outbound.Config{AllowedNetworks: loopback}), srv.URL)
	if kindOf(t, err) != outbound.KindInvalidURL {
		t.Fatalf("http: %v, want invalid_url", err)
	}
	resp, err := get(t, outbound.New(outbound.Config{AllowedNetworks: loopback, AllowHTTP: true}), srv.URL)
	if err != nil {
		t.Fatalf("http allowed: %v", err)
	}
	_ = resp.Body.Close()
}

func TestRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	followed := false
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	mux.HandleFunc("/target", func(http.ResponseWriter, *http.Request) { followed = true })
	srv, cfg := tlsServer(t, mux.ServeHTTP)
	err := fail(t, outbound.New(cfg), srv.URL+"/start")
	if kindOf(t, err) != outbound.KindRedirect || followed {
		t.Fatalf("redirect: %v, followed %v", err, followed)
	}
}

func TestStatusAndRetryAfter(t *testing.T) {
	t.Parallel()
	srv, cfg := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/limited" {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("secret internal detail"))
	})
	c := outbound.New(cfg)
	err := fail(t, c, srv.URL+"/limited")
	var oe *outbound.Error
	if !errors.As(err, &oe) || oe.Kind != outbound.KindStatus || oe.Status != 429 || oe.RetryAfter != 7*time.Second || !oe.Retryable() {
		t.Fatalf("429: %#v", err)
	}
	err = fail(t, c, srv.URL+"/denied")
	if !errors.As(err, &oe) || oe.Status != 401 || oe.Retryable() {
		t.Fatalf("401: %#v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("the error carries the response body: %v", err)
	}
}

func TestResponseLimit(t *testing.T) {
	t.Parallel()
	srv, cfg := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	})
	cfg.MaxResponse = 1024
	c := outbound.New(cfg)
	resp, err := get(t, c, srv.URL) //nolint:bodyclose // ReadBody closes it.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadBody(resp); kindOf(t, err) != outbound.KindResponse {
		t.Fatalf("oversized body: %v, want response", err)
	}
}

func TestTimeoutAfterSending(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv, cfg := tlsServer(t, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })
	cfg.Timeout = 200 * time.Millisecond
	err := fail(t, outbound.New(cfg), srv.URL)
	var oe *outbound.Error
	if !errors.As(err, &oe) || oe.Kind != outbound.KindTimeout || !oe.Sent || oe.Retryable() {
		t.Fatalf("timeout: %#v", err)
	}
}

func TestContextCanceledBeforeSending(t *testing.T) {
	t.Parallel()
	srv, cfg := tlsServer(t, func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, http.NoBody)
	resp, err := outbound.New(cfg).Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	var oe *outbound.Error
	if !errors.As(err, &oe) || oe.Sent {
		t.Fatalf("canceled request: %#v", err)
	}
}

// A TLS error while reading the answer comes after the request: it keeps Sent, so a
// request with an effect is not repeated.
func TestTLSErrorAfterSending(t *testing.T) {
	t.Parallel()
	srv, cfg := tlsServer(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		// An application data record that does not decrypt, below the TLS layer:
		// the client fails reading the answer (bad record MAC).
		record := append([]byte{0x17, 0x03, 0x03, 0x00, 0x20}, make([]byte, 0x20)...)
		_, _ = conn.(interface{ NetConn() net.Conn }).NetConn().Write(record)
		_ = conn.Close()
	})
	err := fail(t, outbound.New(cfg), srv.URL)
	var oe *outbound.Error
	if !errors.As(err, &oe) || !oe.Sent {
		t.Fatalf("broken answer: %#v", err)
	}
	if oe.RetryableWrite() || !oe.MayHaveBeenProcessed() {
		t.Fatalf("broken answer of %s: retryable write %v, may have been processed %v", oe.Kind, oe.RetryableWrite(), oe.MayHaveBeenProcessed())
	}
}

func TestRetryRules(t *testing.T) {
	t.Parallel()
	status := func(code int) *outbound.Error {
		return &outbound.Error{Kind: outbound.KindStatus, Status: code, Sent: true}
	}
	tests := []struct {
		name                   string
		err                    *outbound.Error
		read, write, processed bool
	}{
		{"connect", &outbound.Error{Kind: outbound.KindConnect}, true, true, false},
		{"dns", &outbound.Error{Kind: outbound.KindDNS}, true, true, false},
		{"handshake", &outbound.Error{Kind: outbound.KindTLS}, true, true, false},
		{"tls after sending", &outbound.Error{Kind: outbound.KindTLS, Sent: true}, true, false, true},
		{"timeout before sending", &outbound.Error{Kind: outbound.KindTimeout}, true, true, false},
		{"timeout after sending", &outbound.Error{Kind: outbound.KindTimeout, Sent: true}, false, false, true},
		{"broken answer", &outbound.Error{Kind: outbound.KindResponse, Sent: true}, false, false, true},
		{"refused", &outbound.Error{Kind: outbound.KindRefused}, false, false, false},
		{"429", status(429), true, true, false},
		{"503", status(503), true, true, false},
		{"502", status(502), true, false, true},
		{"504", status(504), true, false, true},
		{"500", status(500), false, false, true},
		{"400", status(400), false, false, false},
		{"401", status(401), false, false, false},
	}
	for _, tt := range tests {
		if got := tt.err.Retryable(); got != tt.read {
			t.Errorf("%s: Retryable = %v, want %v", tt.name, got, tt.read)
		}
		if got := tt.err.RetryableWrite(); got != tt.write {
			t.Errorf("%s: RetryableWrite = %v, want %v", tt.name, got, tt.write)
		}
		if got := tt.err.MayHaveBeenProcessed(); got != tt.processed {
			t.Errorf("%s: MayHaveBeenProcessed = %v, want %v", tt.name, got, tt.processed)
		}
	}
}
