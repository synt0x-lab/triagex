package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

type deadlineKey struct{}

// Deadlines lets handlers extend the server's read and write timeouts for their
// request (see ExtendDeadlines). Long uploads need more time than the server-wide
// timeouts allow, which protect every other endpoint from slow clients.
func Deadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), deadlineKey{}, rc)))
	})
}

// ExtendDeadlines sets the read and write deadlines of the current request to d from
// now. Call it only after the request is authenticated and authorized, so that
// anonymous clients cannot hold connections open. Writers that do not support
// deadlines (tests) are ignored.
func ExtendDeadlines(ctx context.Context, d time.Duration) error {
	rc, ok := ctx.Value(deadlineKey{}).(*http.ResponseController)
	if !ok {
		return errors.New("middleware: Deadlines is not installed")
	}
	deadline := time.Now().Add(d)
	if err := rc.SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return fmt.Errorf("setting read deadline: %w", err)
	}
	if err := rc.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return fmt.Errorf("setting write deadline: %w", err)
	}
	return nil
}
