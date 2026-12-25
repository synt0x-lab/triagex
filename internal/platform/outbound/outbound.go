// Package outbound is the HTTP client for requests to addresses that people typed,
// starting with Jira connections. It protects the network that TriageX
// runs in against server-side request forgery (SSRF):
//
//   - The address is checked when connecting, after DNS resolution, in the dialer's
//     control function. A name that resolves to a public address at validation time
//     and to an internal one at request time (DNS rebinding) is refused, because no
//     check is made earlier and trusted later.
//   - Loopback, private, link-local (including the cloud metadata address
//     169.254.169.254), shared (CGNAT), multicast, reserved and documentation
//     networks, IPv6 forms that embed or translate IPv4 addresses, and the platform
//     address of Azure (public by range) are refused unless the operator allows them
//     in the configuration file (integrations.allowed_networks). No API widens the
//     allowlist.
//   - Only https URLs, unless the operator allows plain http for test setups.
//   - Redirects are not followed: a redirect to an internal address would otherwise
//     only be checked by the dialer, and a Jira API never redirects.
//   - Proxies from the environment (HTTP_PROXY, HTTPS_PROXY) are ignored: through a
//     proxy, the proxy resolves the name and the dialer would check only the proxy.
//   - Connect, TLS handshake, response header and whole-request timeouts; response
//     bodies are read through a size limit.
//
// Errors are classified (Error.Kind) so that callers can show a person what went
// wrong without the response body, the resolved address or other details of the
// internal network; the full error goes to the log.
package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Defaults.
const (
	// DefaultTimeout bounds a whole request including reading the response.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxResponse bounds response bodies read with ReadBody.
	DefaultMaxResponse = 4 << 20
	maxErrorBody       = 64 << 10
	dialTimeout        = 10 * time.Second
	tlsTimeout         = 10 * time.Second
)

// Config configures a Client. The zero value is the strict policy.
type Config struct {
	// AllowedNetworks are networks that are reachable although the policy refuses
	// them, e.g. the network of a Jira Data Center inside the company. Set by the
	// operator only (integrations.allowed_networks).
	AllowedNetworks []netip.Prefix
	// AllowHTTP permits plain http URLs (test setups only).
	AllowHTTP bool
	// Timeout bounds a whole request (default DefaultTimeout).
	Timeout time.Duration
	// MaxResponse bounds the bodies read with ReadBody (default DefaultMaxResponse).
	MaxResponse int64
	// RootCAs replaces the system roots: RootsWith for integrations.ca_file, and
	// tests for their TLS servers. Nil uses the system roots.
	RootCAs *x509.CertPool
}

// Client is the hardened HTTP client.
type Client struct {
	cfg    Config
	http   *http.Client
	dialer *net.Dialer
}

// New returns a client with cfg.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxResponse <= 0 {
		cfg.MaxResponse = DefaultMaxResponse
	}
	c := &Client{cfg: cfg}
	c.dialer = &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: c.control}
	transport := &http.Transport{
		// Never a proxy from the environment: see the package documentation.
		Proxy:                 nil,
		DialContext:           c.dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: cfg.Timeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   4,
		ForceAttemptHTTP2:     true,
	}
	c.http = &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// ErrorKind classifies a failed request for people: what they can act on, without
// details of the network.
type ErrorKind string

// Error kinds.
const (
	// KindInvalidURL: the URL is not an allowed http(s) URL.
	KindInvalidURL ErrorKind = "invalid_url"
	// KindRefused: the address is refused by the policy.
	KindRefused ErrorKind = "refused_by_policy"
	// KindDNS: the name did not resolve.
	KindDNS ErrorKind = "dns"
	// KindConnect: the connection failed (refused, unreachable).
	KindConnect ErrorKind = "connect"
	// KindTLS: the TLS handshake or the certificate failed.
	KindTLS ErrorKind = "tls"
	// KindTimeout: the server did not answer in time. The request may have been
	// processed (see Error.Sent and Error.MayHaveBeenProcessed).
	KindTimeout ErrorKind = "timeout"
	// KindRedirect: the server answered with a redirect, which is not followed.
	KindRedirect ErrorKind = "redirect"
	// KindStatus: the server answered with an error status (Error.Status).
	KindStatus ErrorKind = "status"
	// KindResponse: the response could not be read or was too large.
	KindResponse ErrorKind = "response"
)

// Error is a failed request.
type Error struct {
	Kind ErrorKind
	// Status is the HTTP status of KindStatus and KindRedirect errors.
	Status int
	// RetryAfter is the server's Retry-After of 429 and 503 answers (0 without).
	RetryAfter time.Duration
	// Sent reports whether the request may have reached the server: any failure after
	// the request headers were written (a timeout, a TLS error, a broken connection)
	// leaves it open whether it was processed.
	Sent bool
	// Body is the start of an error response (at most 64 KiB), for callers that
	// read structured error fields from it. It is never part of Error().
	Body []byte
	// Err is the underlying error, for the log only.
	Err error
}

func (e *Error) Error() string {
	switch e.Kind {
	case KindStatus, KindRedirect:
		return fmt.Sprintf("outbound: %s %d", e.Kind, e.Status)
	default:
		if e.Err != nil {
			return fmt.Sprintf("outbound: %s: %v", e.Kind, e.Err)
		}
		return "outbound: " + string(e.Kind)
	}
}

func (e *Error) Unwrap() error { return e.Err }

// Retryable reports whether an idempotent request (GET) can be repeated: the error
// is transient, or the server asked to repeat it later. Requests with an effect
// (creating, commenting) use RetryableWrite.
func (e *Error) Retryable() bool {
	switch e.Kind {
	case KindDNS, KindConnect, KindTLS:
		return true
	case KindStatus:
		return e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable ||
			e.Status == http.StatusBadGateway || e.Status == http.StatusGatewayTimeout
	case KindTimeout:
		return !e.Sent
	default:
		return false
	}
}

// RetryableWrite reports whether a request with an effect (a POST that creates an
// issue or a comment) can be repeated without risking a second effect: it never
// reached the server, or the server refused it before processing (429, 503). A 502
// or 504 is a gateway that gave up or lost the answer while the server behind it may
// have finished the request, like a timeout after sending.
func (e *Error) RetryableWrite() bool {
	switch e.Kind {
	case KindDNS, KindConnect, KindTLS, KindTimeout:
		return !e.Sent
	case KindStatus:
		return e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable
	default:
		return false
	}
}

// MayHaveBeenProcessed reports whether the server may have carried out the request
// although it failed: the request was sent and the failure came after it (a timeout,
// a broken connection, an unreadable answer), or a server error other than 503
// answered it (a gateway's 502 or 504, or a server that failed after doing the work).
func (e *Error) MayHaveBeenProcessed() bool {
	switch e.Kind {
	case KindTimeout, KindTLS, KindResponse:
		return e.Sent
	case KindStatus:
		return e.Status >= 500 && e.Status != http.StatusServiceUnavailable
	default:
		return false
	}
}

// errRefused is returned by the dialer's control function.
var errRefused = errors.New("address refused by the outbound policy")

// ValidateURL checks that raw is an absolute http(s) URL that the client may
// request: https (or http when allowed), a host, no credentials, query or fragment.
// It does not resolve the host; the dialer checks the address of every connection.
func (c *Client) ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" {
		return nil, &Error{Kind: KindInvalidURL, Err: errors.New("not an absolute URL")}
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.cfg.AllowHTTP {
			return nil, &Error{Kind: KindInvalidURL, Err: errors.New("http is not allowed; use https")}
		}
	default:
		return nil, &Error{Kind: KindInvalidURL, Err: fmt.Errorf("scheme %q is not allowed", u.Scheme)}
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Hostname() == "" {
		return nil, &Error{Kind: KindInvalidURL, Err: errors.New("credentials, query and fragment are not allowed, a host is required")}
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, &Error{Kind: KindInvalidURL, Err: errors.New("invalid port")}
		}
	}
	return u, nil
}

// checkRequestURL checks the URL of a request: like ValidateURL, but a request may
// carry a query.
func (c *Client) checkRequestURL(u *url.URL) error {
	base := *u
	base.RawQuery, base.ForceQuery = "", false
	_, err := c.ValidateURL(base.String())
	return err
}

// Do sends req. Errors are *Error; a response with a status of 300 or more is an
// error too (its body is drained and closed). The caller closes the body of a
// successful response, read it with ReadBody.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if err := c.checkRequestURL(req.URL); err != nil {
		return nil, err
	}
	ctx, sent := withSentTrace(req.Context())
	// This is the request the package guards: the dialer checks every address.
	resp, err := c.http.Do(req.WithContext(ctx)) //nolint:gosec // G704: see the package documentation.
	if err != nil {
		return nil, classify(err, sent())
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		_ = resp.Body.Close()
		kind := KindStatus
		if resp.StatusCode < 400 {
			kind = KindRedirect
		}
		return nil, &Error{
			Kind: kind, Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After")), Sent: true, Body: body,
		}
	}
	return resp, nil
}

// ReadBody reads a response body through the client's size limit and closes it.
func (c *Client) ReadBody(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.cfg.MaxResponse+1))
	if err != nil {
		return nil, classify(err, true)
	}
	if int64(len(data)) > c.cfg.MaxResponse {
		return nil, &Error{Kind: KindResponse, Sent: true, Err: fmt.Errorf("response larger than %d bytes", c.cfg.MaxResponse)}
	}
	return data, nil
}

// control is the dialer's control function: it runs after name resolution, for the
// address actually connected to.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	if !c.Allowed(ap.Addr()) {
		return errRefused
	}
	return nil
}

// Allowed reports whether the client may connect to addr.
func (c *Client) Allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range c.cfg.AllowedNetworks {
		if p.Contains(addr) {
			return true
		}
	}
	return Public(addr)
}

// Public reports whether addr is a public unicast address: not one of the networks
// that the policy refuses by default.
func Public(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return false
	}
	for _, p := range refused {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// refused are the special-purpose networks (RFC 6890 and its updates) beyond what the
// netip predicates cover, and cloud platform addresses that are public by range.
var refused = func() []netip.Prefix {
	nets := []string{
		"0.0.0.0/8",          // "this network"
		"100.64.0.0/10",      // shared address space (CGNAT)
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // documentation
		"192.88.99.0/24",     // 6to4 relay anycast
		"198.18.0.0/15",      // benchmarking
		"198.51.100.0/24",    // documentation
		"203.0.113.0/24",     // documentation
		"240.0.0.0/4",        // reserved, including the broadcast address
		"64:ff9b::/96",       // NAT64: translates to IPv4 addresses, internal ones too
		"64:ff9b:1::/48",     // local-use NAT64
		"100::/64",           // discard-only
		"2001::/23",          // IETF protocol assignments, including Teredo (2001::/32)
		"2001:db8::/32",      // documentation
		"2002::/16",          // 6to4: embeds IPv4 addresses
		"3fff::/20",          // documentation
		"5f00::/16",          // segment routing
		"fec0::/10",          // deprecated site-local
		"::/96",              // IPv4-compatible (deprecated), embeds IPv4 addresses
		"::ffff:0:0:0/96",    // IPv4-translated
		"fc00::/7",           // unique local (also IsPrivate)
		"ff00::/8",           // multicast (also IsMulticast)
		"2001:10::/28",       // ORCHID (deprecated)
		"2001:20::/28",       // ORCHIDv2
		"2001:2::/48",        // benchmarking
		"2620:4f:8000::/48",  // AS112-v6
		"192.31.196.0/24",    // AS112-v4
		"192.52.193.0/24",    // AMT
		"192.175.48.0/24",    // direct delegation AS112
		"255.255.255.255/32", // limited broadcast (within 240.0.0.0/4, kept explicit)
		// Azure's platform address in all regions: the agent's WireServer, DNS and
		// health probes, for every virtual machine
		// (learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16).
		// The metadata addresses of the other large clouds are link-local, unique
		// local or shared addresses.
		"168.63.129.16/32",
	}
	out := make([]netip.Prefix, 0, len(nets))
	for _, n := range nets {
		out = append(out, netip.MustParsePrefix(n))
	}
	return out
}()

// classify turns a transport error into an *Error.
func classify(err error, sent bool) *Error {
	var oe *Error
	if errors.As(err, &oe) {
		return oe
	}
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	switch {
	case errors.Is(err, errRefused):
		return &Error{Kind: KindRefused, Err: err}
	case errors.As(err, &dnsErr):
		return &Error{Kind: KindDNS, Err: err}
	case errors.As(err, &certErr), errors.As(err, &recordErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr):
		// Sent is kept: a TLS error while reading the answer comes after the request.
		return &Error{Kind: KindTLS, Sent: sent, Err: err}
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return &Error{Kind: KindTimeout, Sent: sent, Err: err}
	case strings.Contains(err.Error(), "tls:"):
		return &Error{Kind: KindTLS, Sent: sent, Err: err}
	case !sent:
		return &Error{Kind: KindConnect, Err: err}
	default:
		return &Error{Kind: KindResponse, Sent: true, Err: err}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// retryAfter parses a Retry-After header in seconds or as an HTTP date; it returns
// 0 for none and at most an hour.
func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
	}
	return min(max(d, 0), time.Hour)
}
