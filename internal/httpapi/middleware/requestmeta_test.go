package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

func TestClientIP(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.1/32"),
		netip.MustParsePrefix("fd00::/8"),
	}
	xff := NewClientIP(trusted, config.HeaderXForwardedFor)
	realIP := NewClientIP(trusted, config.HeaderXRealIP)

	tests := []struct {
		name     string
		resolver *ClientIP
		peer     string
		headers  map[string][]string
		want     string
	}{
		{
			name: "no resolver uses the peer", resolver: nil, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, want: "10.1.1.1",
		},
		{
			name: "untrusted peer: header ignored", resolver: xff, peer: "203.0.113.9:1234",
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, want: "203.0.113.9",
		},
		{name: "trusted peer without header", resolver: xff, peer: "10.1.1.1:1234", want: "10.1.1.1"},
		{
			name: "single hop", resolver: xff, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.7"}}, want: "198.51.100.7",
		},
		{
			name: "spoofed entries left of the client are ignored", resolver: xff, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"1.2.3.4, 198.51.100.7, 10.2.2.2"}}, want: "198.51.100.7",
		},
		{
			name: "several headers are one list", resolver: xff, peer: "192.0.2.1:443",
			headers: map[string][]string{"X-Forwarded-For": {"1.2.3.4, 198.51.100.7", "10.2.2.2"}}, want: "198.51.100.7",
		},
		{
			name: "only trusted hops: leftmost", resolver: xff, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"10.3.3.3, 10.2.2.2"}}, want: "10.3.3.3",
		},
		{
			name: "malformed entry stops at the last trusted hop", resolver: xff, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.7, garbage, 10.2.2.2"}}, want: "10.2.2.2",
		},
		{
			name: "entries with ports", resolver: xff, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Forwarded-For": {"198.51.100.7:5555, [fd00::1]:443"}}, want: "198.51.100.7",
		},
		{
			name: "IPv6 client behind IPv6 proxy", resolver: xff, peer: "[fd00::5]:1234",
			headers: map[string][]string{"X-Forwarded-For": {"2001:db8::1"}}, want: "2001:db8::1",
		},
		{
			name: "IPv4-mapped peer is trusted", resolver: xff, peer: "[::ffff:10.1.1.1]:1234",
			headers: map[string][]string{"X-Forwarded-For": {"::ffff:198.51.100.7"}}, want: "198.51.100.7",
		},
		{
			name: "X-Real-IP from trusted peer", resolver: realIP, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Real-Ip": {"198.51.100.7"}, "X-Forwarded-For": {"1.2.3.4"}}, want: "198.51.100.7",
		},
		{
			name: "malformed X-Real-IP", resolver: realIP, peer: "10.1.1.1:1234",
			headers: map[string][]string{"X-Real-Ip": {"nope"}}, want: "10.1.1.1",
		},
		{
			name: "X-Real-IP from untrusted peer", resolver: realIP, peer: "203.0.113.9:1234",
			headers: map[string][]string{"X-Real-Ip": {"198.51.100.7"}}, want: "203.0.113.9",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = tt.peer
			for k, vs := range tt.headers {
				for _, v := range vs {
					r.Header.Add(k, v)
				}
			}
			if got := tt.resolver.Resolve(r); got != tt.want {
				t.Errorf("Resolve() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRequestMetaStoresClientIP(t *testing.T) {
	t.Parallel()

	var got requestmeta.Meta
	h := RequestID(RequestMeta(NewClientIP([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, config.HeaderXForwardedFor))(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = requestmeta.From(r.Context()) })))

	r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("User-Agent", "pipeline/1.0")
	h.ServeHTTP(httptest.NewRecorder(), r)

	if got.ClientIP != "198.51.100.7" || got.UserAgent != "pipeline/1.0" || got.RequestID == "" {
		t.Errorf("meta = %+v", got)
	}
}
