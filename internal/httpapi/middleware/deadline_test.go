package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestExtendDeadlines runs a server whose write timeout is shorter than the handler:
// the response only arrives because the handler extended its deadlines.
func TestExtendDeadlines(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(Deadlines(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := ExtendDeadlines(r.Context(), 5*time.Second); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	})))
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed despite extended deadline: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "done" {
		t.Errorf("body = %q", body)
	}
}

func TestExtendDeadlinesWithoutMiddleware(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	if err := ExtendDeadlines(req.Context(), time.Second); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("ExtendDeadlines() without middleware = %v", err)
	}
	// Writers without deadline support (httptest) are accepted.
	rec := httptest.NewRecorder()
	Deadlines(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if err := ExtendDeadlines(r.Context(), time.Second); err != nil {
			t.Errorf("ExtendDeadlines() with a recorder = %v", err)
		}
	})).ServeHTTP(rec, req)
}
