package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/triagex/internal/httpapi/middleware"
)

const (
	livenessPath     = "/healthz"
	readinessPath    = "/readyz"
	readinessTimeout = 2 * time.Second
)

// registerHealth adds unauthenticated probe endpoints for orchestrators.
// They intentionally return no version or dependency details to avoid
// information disclosure.
//
//   - /healthz (liveness): the process is running and serving HTTP.
//   - /readyz (readiness): the instance can serve traffic (database reachable).
func registerHealth(r chi.Router, opts Options) {
	r.Get(livenessPath, func(w http.ResponseWriter, _ *http.Request) {
		writeProbe(w, http.StatusOK, "ok")
	})

	r.Get(readinessPath, func(w http.ResponseWriter, req *http.Request) {
		if opts.DB == nil {
			writeProbe(w, http.StatusServiceUnavailable, "unavailable")
			return
		}

		ctx, cancel := context.WithTimeout(req.Context(), readinessTimeout)
		defer cancel()

		if err := opts.DB.PingContext(ctx); err != nil {
			opts.Logger.WarnContext(ctx, "readiness check failed",
				slog.String("request_id", middleware.RequestIDFrom(ctx)),
				slog.String("dependency", "database"),
				slog.Any("error", err),
			)
			writeProbe(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeProbe(w, http.StatusOK, "ok")
	})
}

func writeProbe(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
