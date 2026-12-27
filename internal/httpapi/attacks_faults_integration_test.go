//go:build integration

package httpapi_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
)

// The faults that TestAttacks puts in the place of a defense. They are mistakes that a
// real application can have.

// cachedLogins remembers who a session belongs to, and never asks the database again.
type cachedLogins struct {
	httpapi.AuthService
	seen sync.Map
}

func (c *cachedLogins) Authenticate(ctx context.Context, token string) (auth.Principal, error) {
	if p, ok := c.seen.Load(token); ok {
		return p.(auth.Principal), nil
	}
	p, err := c.AuthService.Authenticate(ctx, token)
	if err == nil {
		c.seen.Store(token, p)
	}
	return p, err
}

// cachedRoles remembers what a user may do in the whole instance, and never asks the
// database again.
type cachedRoles struct {
	authz.Authorizer
	seen sync.Map
}

func (c *cachedRoles) Authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	p, _ := auth.PrincipalFrom(ctx)
	key := [2]any{p.UserID, perm}
	if _, ok := c.seen.Load(key); ok && res == authz.Global {
		return nil
	}
	err := c.Authorizer.Authorize(ctx, perm, res)
	if err == nil && res == authz.Global {
		c.seen.Store(key, true)
	}
	return err
}

// tellingLogin says when no account has the name. Only account exists.
type tellingLogin struct {
	httpapi.AuthService
	account string
}

func (l tellingLogin) Login(ctx context.Context, username, password string) (auth.LoginResult, error) {
	res, err := l.AuthService.Login(ctx, username, password)
	if errors.Is(err, auth.ErrInvalidCredentials) && username != l.account {
		err = huma.Error401Unauthorized("There is no such user.")
	}
	return res, err
}

// keepSessionID answers like the application, but a login goes on with the session ID
// that the browser sent, and gives it no new one.
func (w *world) keepSessionID(rw http.ResponseWriter, r *http.Request) {
	answer := httptest.NewRecorder()
	w.h.ServeHTTP(answer, r)
	name := v1.SessionCookie{Secure: true}.Name()
	if old, err := r.Cookie(name); err == nil && r.URL.Path == httpapi.APIPrefix+"/auth/login" {
		for _, c := range answer.Result().Cookies() {
			if c.Name == name && c.Value != "" {
				w.renameSession(c.Value, old.Value)
				answer.Header().Del("Set-Cookie")
			}
		}
	}
	maps.Copy(rw.Header(), answer.Header())
	rw.WriteHeader(answer.Code)
	_, _ = answer.Body.WriteTo(rw)
}

// renameSession gives the session of the cookie from the cookie to, and ends the session
// that had to before.
func (w *world) renameSession(from, to string) {
	was, is := sha256.Sum256([]byte(from)), sha256.Sum256([]byte(to)) // the database knows only the hash
	_, err := w.db.ExecContext(w.ctx, "DELETE FROM sessions WHERE id = ?", is[:])
	check(w.t, err)
	_, err = w.db.ExecContext(w.ctx, "UPDATE sessions SET id = ? WHERE id = ?", is[:], was[:])
	check(w.t, err)
}

// actAsOwner signs the sender of a change to a saved filter or to a comment in as its
// owner. The application then finds that it is their own, as if it did not check that.
func (w *world) actAsOwner(r *http.Request) {
	kind, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, httpapi.APIPrefix+"/"), "/")
	query := map[string]string{
		"saved-filters": "SELECT user_id FROM saved_filters WHERE id = ?",
		"comments":      "SELECT author_id FROM finding_comments WHERE id = ?",
	}[kind]
	if query == "" || r.Header.Get("Cookie") == "" {
		return
	}
	var owner int64
	if w.db.QueryRowContext(w.ctx, query, id).Scan(&owner) == nil {
		r.Header.Del("Cookie")
		r.AddCookie(w.newSession(owner))
	}
}
