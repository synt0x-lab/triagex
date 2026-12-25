package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// ClientIP determines the address of the client of a request. Behind reverse
// proxies the TCP peer is the proxy; the address the proxy received the request
// from is taken from a header, but only if the peer is one of the trusted proxies.
// Trusting the header blindly would let every client choose the address recorded
// in the audit log.
type ClientIP struct {
	trusted []netip.Prefix
	header  string
}

// NewClientIP returns a resolver that honors header (config.HeaderXForwardedFor or
// config.HeaderXRealIP) from the trusted proxies. Without trusted proxies the TCP
// peer is always the client.
func NewClientIP(trusted []netip.Prefix, header string) *ClientIP {
	return &ClientIP{trusted: trusted, header: header}
}

// Resolve returns the client address of r.
func (c *ClientIP) Resolve(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host // not an IP connection (e.g. tests or a Unix socket)
	}
	peer = peer.Unmap()
	if c == nil || !c.isTrusted(peer) {
		return peer.String()
	}

	if c.header == config.HeaderXRealIP {
		if a, ok := parseHop(r.Header.Get(config.HeaderXRealIP)); ok {
			return a.String()
		}
		return peer.String()
	}

	// X-Forwarded-For lists the addresses a request passed through, each proxy
	// appending the address it received the request from. Walking from the right,
	// trusted proxies are skipped; the first untrusted address is the client.
	// Everything left of it may be forged by the client and is never used. A
	// malformed entry ends the walk at the last trusted hop.
	var hops []string
	for _, v := range r.Header.Values(config.HeaderXForwardedFor) {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := parseHop(hops[i])
		if !ok {
			break
		}
		client = a
		if !c.isTrusted(a) {
			break
		}
	}
	return client.String()
}

func (c *ClientIP) isTrusted(a netip.Addr) bool {
	for _, p := range c.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseHop parses an address from a forwarding header. Some proxies add the port.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// RequestMeta stores the request ID, client address and user agent in the request
// context (see package requestmeta), e.g. for the audit log. It must run after
// RequestID. A nil resolver uses the TCP peer as the client address.
func RequestMeta(clientIP *ClientIP) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := requestmeta.With(r.Context(), requestmeta.Meta{
				RequestID: RequestIDFrom(r.Context()),
				ClientIP:  clientIP.Resolve(r),
				UserAgent: r.UserAgent(),
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
