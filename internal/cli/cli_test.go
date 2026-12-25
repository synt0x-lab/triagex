package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := Execute(context.Background(), args, &stdout, &stderr)
	return stdout.String(), err
}

func TestVersion(t *testing.T) {
	t.Parallel()

	out, err := run(t, "version")
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.HasPrefix(out, "triagex ") {
		t.Errorf("unexpected output: %q", out)
	}
}

func TestOpenAPIYAML(t *testing.T) {
	t.Parallel()

	out, err := run(t, "openapi", "--format", "yaml")
	if err != nil {
		t.Fatalf("openapi: %v", err)
	}
	for _, want := range []string{"openapi: 3.1.0", "TriageX API", "/api/v1"} {
		if !strings.Contains(out, want) {
			t.Errorf("OpenAPI output missing %q", want)
		}
	}
}

func TestOpenAPIRejectsUnknownFormat(t *testing.T) {
	t.Parallel()

	if _, err := run(t, "openapi", "--format", "xml"); err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestLocalURL(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:8080":   "http://127.0.0.1:8080/healthz",
		"[::]:8080":      "http://127.0.0.1:8080/healthz",
		"10.0.0.5:9000":  "http://10.0.0.5:9000/healthz",
		"localhost:8080": "http://localhost:8080/healthz",
	}
	for addr, want := range tests {
		got, err := localURL(addr, "/healthz")
		if err != nil {
			t.Errorf("localURL(%q) error = %v", addr, err)
			continue
		}
		if got != want {
			t.Errorf("localURL(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestMetricsBackfillValidatesDatesBeforeConnecting(t *testing.T) {
	t.Parallel()

	// No database is configured: each case must fail on its arguments first.
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"missing since": {[]string{"metrics", "backfill"}, `"since" not set`},
		"bad since":     {[]string{"metrics", "backfill", "--since", "2026-13-01"}, "--since: want a date"},
		"bad until":     {[]string{"metrics", "backfill", "--since", "2026-01-01", "--until", "yesterday"}, "--until: want a date"},
	} {
		if _, err := run(t, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want %q", name, err, c.want)
		}
	}
}
