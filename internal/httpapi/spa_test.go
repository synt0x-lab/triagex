package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

const testIndex = `<!doctype html><html><head><script type="module" src="/assets/index-abc123.js"></script></head></html>`

func newTestUI() fstest.MapFS {
	return fstest.MapFS{
		"index.html":             {Data: []byte(testIndex)},
		"favicon.svg":            {Data: []byte("<svg/>")},
		"assets/index-abc123.js": {Data: []byte("console.log(1)")},
		"assets/app-def456.css":  {Data: []byte("body{}")},
		".gitkeep":               {Data: nil},
	}
}

func newTestRouterWithUI(t *testing.T) http.Handler {
	t.Helper()
	h, _, err := NewRouter(Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		UI:     newTestUI(),
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return h
}

func TestSPA(t *testing.T) {
	t.Parallel()

	const html = "text/html,application/xhtml+xml"

	tests := []struct {
		name        string
		method      string
		path        string
		accept      string
		wantStatus  int
		wantCType   string
		wantCache   string
		wantIndex   bool
		wantNoStore bool
	}{
		{name: "root serves index", path: "/", accept: html, wantStatus: 200, wantCType: "text/html; charset=utf-8", wantCache: "no-cache", wantIndex: true},
		{name: "index.html directly", path: "/index.html", wantStatus: 200, wantCache: "no-cache", wantIndex: true},
		{name: "client route falls back to index", path: "/findings/42", accept: html, wantStatus: 200, wantIndex: true, wantCache: "no-cache"},
		{name: "client route without html accept", path: "/findings/42", accept: "application/json", wantStatus: 404},
		{name: "hashed asset is immutable", path: "/assets/index-abc123.js", wantStatus: 200, wantCType: "text/javascript; charset=utf-8", wantCache: "public, max-age=31536000, immutable"},
		{name: "stylesheet content type", path: "/assets/app-def456.css", wantStatus: 200, wantCType: "text/css; charset=utf-8"},
		{name: "unhashed file revalidates", path: "/favicon.svg", wantStatus: 200, wantCType: "image/svg+xml", wantCache: "no-cache"},
		{name: "missing asset is 404 not index", path: "/assets/missing.js", accept: html, wantStatus: 404},
		{name: "file extension never falls back", path: "/robots.txt", accept: html, wantStatus: 404},
		{name: "dotfiles are hidden", path: "/.gitkeep", accept: html, wantStatus: 404},
		{name: "path traversal is contained", path: "/assets/../../etc/passwd", accept: html, wantStatus: 200, wantIndex: true},
		{name: "unknown api version is 404", path: "/api/v2/findings", accept: html, wantStatus: 404},
		{name: "unknown api route is 404", path: "/api/v1/nope", accept: html, wantStatus: 404},
		{name: "api keeps no-store and requires a session", path: "/api/v1/system/version", wantStatus: 401, wantNoStore: true},
		{name: "probes still win", path: "/healthz", accept: html, wantStatus: 200, wantCType: "text/plain; charset=utf-8"},
		{name: "head is allowed", method: http.MethodHead, path: "/", wantStatus: 200},
		{name: "post is rejected", method: http.MethodPost, path: "/", wantStatus: 405},
	}

	router := newTestRouterWithUI(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			method := tt.method
			if method == "" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, tt.path, http.NoBody)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantCType != "" && rec.Header().Get("Content-Type") != tt.wantCType {
				t.Errorf("Content-Type = %q, want %q", rec.Header().Get("Content-Type"), tt.wantCType)
			}
			if tt.wantCache != "" && rec.Header().Get("Cache-Control") != tt.wantCache {
				t.Errorf("Cache-Control = %q, want %q", rec.Header().Get("Cache-Control"), tt.wantCache)
			}
			if tt.wantNoStore && rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
			}
			if tt.wantIndex && rec.Body.String() != testIndex {
				t.Errorf("body is not index.html: %q", rec.Body.String())
			}
			if rec.Header().Get("Content-Security-Policy") == "" {
				t.Error("Content-Security-Policy missing")
			}
		})
	}
}

func TestSPAConditionalRequest(t *testing.T) {
	t.Parallel()

	router := newTestRouterWithUI(t)

	first := httptest.NewRecorder()
	router.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("ETag missing")
	}

	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	req.Header.Set("If-None-Match", etag)
	second := httptest.NewRecorder()
	router.ServeHTTP(second, req)

	if second.Code != http.StatusNotModified {
		t.Errorf("status = %d, want 304", second.Code)
	}
}

func TestSPARequiresIndex(t *testing.T) {
	t.Parallel()

	_, _, err := NewRouter(Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		UI:     fstest.MapFS{"assets/app.js": {Data: []byte("x")}},
	})
	if err == nil {
		t.Fatal("expected an error for a UI without index.html")
	}
}

func TestRouterWithoutUIReturns404ForPages(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "/findings", http.NoBody)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	newTestRouter(nil).ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}
