package outbound_test

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

func TestRootsWithAddsTheFile(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool, n, err := outbound.RootsWith(file)
	if err != nil || n != 1 {
		t.Fatalf("RootsWith() = %d, %v", n, err)
	}
	c := outbound.New(outbound.Config{
		AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, RootCAs: pool,
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("request with the added CA: %v", err)
	}
	_ = resp.Body.Close()

	// Without the file the server's certificate is unknown.
	c = outbound.New(outbound.Config{AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if resp, err := c.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("request without the CA succeeded")
	}
}

func TestRootsWithRefusesBadFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, path := range map[string]string{
		"missing":     filepath.Join(dir, "nope.pem"),
		"empty":       write("empty.pem", ""),
		"no pem":      write("text.pem", "not a certificate"),
		"private key": write("key.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"broken cert": write("broken.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		"too large":   write("large.pem", strings.Repeat("x", 1<<20+1)),
	} {
		if _, _, err := outbound.RootsWith(path); err == nil || !strings.HasPrefix(err.Error(), "integrations.ca_file:") {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
