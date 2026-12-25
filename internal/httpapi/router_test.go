package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakePinger struct{ err error }

func (f fakePinger) PingContext(context.Context) error { return f.err }

func newTestRouter(db Pinger) http.Handler {
	h, _, err := NewRouter(Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DB:     db,
	})
	if err != nil {
		panic(err)
	}
	return h
}

func TestHealthEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
		db   Pinger
		want int
	}{
		{name: "liveness ok", path: "/healthz", db: nil, want: http.StatusOK},
		{name: "readiness ok", path: "/readyz", db: fakePinger{}, want: http.StatusOK},
		{name: "readiness db down", path: "/readyz", db: fakePinger{err: errors.New("down")}, want: http.StatusServiceUnavailable},
		{name: "readiness no db", path: "/readyz", db: nil, want: http.StatusServiceUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			newTestRouter(tt.db).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, http.NoBody))

			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
			if rec.Header().Get("X-Request-ID") == "" {
				t.Error("X-Request-ID header missing")
			}
			if rec.Header().Get("Content-Security-Policy") == "" {
				t.Error("security headers missing")
			}
		})
	}
}

func TestOpenAPIServedWithNoStore(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	newTestRouter(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, APIPrefix+"/openapi.json", http.NoBody))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestUnknownRouteReturns404(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	newTestRouter(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/does-not-exist", http.NoBody))

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}
