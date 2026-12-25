// Package requestmeta carries information about the origin of a request (request ID,
// client address, user agent) through the context, so that domain packages such as
// the audit log can record it without depending on the HTTP layer.
package requestmeta

import "context"

// Meta describes where a request came from. Zero values mean "unknown"; requests
// that do not originate from HTTP (e.g. CLI commands) carry an empty Meta.
type Meta struct {
	RequestID string
	ClientIP  string
	UserAgent string
	// TokenID is the API token that authenticated the request; 0 for sessions and
	// unauthenticated requests. The audit log records it with every event.
	TokenID int64
}

type ctxKey struct{}

// With returns a copy of ctx carrying m.
func With(ctx context.Context, m Meta) context.Context {
	return context.WithValue(ctx, ctxKey{}, m)
}

// From returns the Meta stored in ctx, or an empty Meta.
func From(ctx context.Context) Meta {
	m, _ := ctx.Value(ctxKey{}).(Meta)
	return m
}
