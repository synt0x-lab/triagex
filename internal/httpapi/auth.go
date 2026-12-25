package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// AuthService is the authentication service used by the HTTP layer.
type AuthService interface {
	v1.AuthService
	Authenticate(ctx context.Context, token string) (auth.Principal, error)
	AuthenticateToken(ctx context.Context, token string) (auth.Principal, error)
}

// invalidTokenChallenge answers requests with a wrong, expired or revoked API
// token (RFC 6750).
const invalidTokenChallenge = `Bearer error="invalid_token"` //nolint:gosec // G101: an error code, not a credential.

// authenticate resolves the caller of a request and stores it in the request
// context, together with a per-request cache for the caller's role assignments
// (authz.WithCache). It never rejects a request: whether an operation requires a
// caller is decided by requireAuth.
//
// An Authorization header selects API token authentication (service accounts); the
// session cookie is then ignored, so a bad token never falls back to
// a browser session. Otherwise the session cookie is used; a cookie that no longer
// refers to a valid session is deleted from the browser.
func authenticate(svc AuthService, cookie v1.SessionCookie, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if header := r.Header.Get("Authorization"); header != "" {
				next.ServeHTTP(w, authenticateToken(w, r, svc, header, logger))
				return
			}

			c, err := r.Cookie(cookie.Name())
			if err != nil || c.Value == "" || svc == nil {
				next.ServeHTTP(w, r)
				return
			}
			p, err := svc.Authenticate(r.Context(), c.Value)
			switch {
			case err == nil:
				r = r.WithContext(authz.WithCache(auth.WithPrincipal(r.Context(), p)))
			case errors.Is(err, auth.ErrUnauthenticated):
				http.SetCookie(w, cookie.Clear())
			default:
				// Treat as unauthenticated rather than failing every request; the
				// readiness probe reports database problems.
				logger.ErrorContext(r.Context(), "session lookup failed", slog.Any("error", err))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// authenticateToken returns r with the service account of a bearer token as the
// caller, or r unchanged (unauthenticated) if the token is not valid.
func authenticateToken(w http.ResponseWriter, r *http.Request, svc AuthService, header string, logger *slog.Logger) *http.Request {
	scheme, token, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Bearer") || svc == nil {
		w.Header().Set("WWW-Authenticate", invalidTokenChallenge)
		return r
	}
	p, err := svc.AuthenticateToken(r.Context(), strings.TrimSpace(token))
	switch {
	case err == nil:
		ctx := authz.WithCache(auth.WithPrincipal(r.Context(), p))
		// The audit log records which token was used.
		meta := requestmeta.From(ctx)
		meta.TokenID = p.TokenID
		return r.WithContext(requestmeta.With(ctx, meta))
	case errors.Is(err, auth.ErrUnauthenticated):
		// Not audited: unauthenticated clients could otherwise fill the audit log.
		w.Header().Set("WWW-Authenticate", invalidTokenChallenge)
	default:
		logger.ErrorContext(r.Context(), "API token lookup failed", slog.Any("error", err))
	}
	return r
}

// requireAuth rejects requests without a caller for every operation that is not
// explicitly public, and API token callers for operations that only make sense for
// browser sessions. Authentication is opt-out, so a newly added operation can
// never be exposed by forgetting a check.
//
// It also decides whether the MFA setting requires a factor for the caller and
// rejects restricted sessions (a password to change, a factor to set up)
// for every operation that does not allow their restriction, with 403 and the
// restriction's reason. The decision is made per request from the session row and
// the caller's roles, so a changed setting or role applies at once.
func requireAuth(api huma.API, privs v1.PrivilegeSource, logger *slog.Logger) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		if v1.IsPublic(op) {
			next(ctx)
			return
		}
		p, ok := auth.PrincipalFrom(ctx.Context())
		if !ok {
			_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, "Authentication required.")
			return
		}
		if p.TokenID != 0 && v1.IsSessionOnly(op) {
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, "This operation is not available with API tokens.")
			return
		}
		if p.HasSession() {
			resolved, err := v1.ResolvePrincipal(ctx.Context(), privs, p)
			if err != nil {
				logger.ErrorContext(ctx.Context(), "reading the caller's roles failed", slog.Any("error", err))
				_ = huma.WriteErr(api, ctx, http.StatusInternalServerError, "Internal error.")
				return
			}
			ctx = huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), resolved))
			if r := resolved.Restriction(); !v1.AllowsRestriction(op, r) {
				msg, detail := v1.RestrictedProblem(r)
				_ = huma.WriteErr(api, ctx, http.StatusForbidden, msg, detail)
				return
			}
		}
		next(ctx)
	}
}

// csrfProtection rejects cross-origin state-changing browser requests using the
// Fetch metadata (Sec-Fetch-Site) and Origin headers (Go's http.CrossOriginProtection).
// Together with the SameSite=Lax session cookie this replaces CSRF tokens.
func csrfProtection(next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"title":"Forbidden","status":403,"detail":"Cross-origin request rejected."}`))
	}))
	return cop.Handler(next)
}
