//go:build integration

package httpapi_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/synt0x-lab/gohardenx/attack"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/manual"
)

// The people and objects of TestAttacks, on top of the world of the authorization matrix.

// missing is the ID of an object that does not exist, as it stands in an address.
var missing = strconv.Itoa(missingID)

// attackers are the people of the test, with their user IDs by name.
type attackers struct {
	w   *world
	ids map[string]int64
}

// add creates a person with a role of TriageX in scope. The rules call them role.
func (p attackers) add(name, role string, grant authz.Role, scope authz.Scope) attack.Actor {
	id := p.w.newUser(name, grant, scope)
	p.ids[name] = id
	return attack.Actor{
		Name: name, Role: role,
		Sees: `"username":"` + name + `"`, // the session shows it to this person only
		Login: func() (attack.Auth, error) {
			cookie := p.w.newSession(id)
			return func(r *http.Request) error { r.AddCookie(cookie); return nil }, nil
		},
	}
}

// newSession creates a session as the login does after it checked the password. The
// attacks sign in some hundred times, and each check of a password is slow on purpose.
func (w *world) newSession(userID int64) *http.Cookie {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // never fails
	token := base64.RawURLEncoding.EncodeToString(secret)
	id := sha256.Sum256([]byte(token)) // the database knows only the hash
	now := time.Now().UTC()
	_, err := w.db.ExecContext(w.ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, client_ip, user_agent)
		VALUES (?, ?, ?, ?, ?, '192.0.2.1', 'TestAttacks')`, id[:], userID, now, now, now.Add(time.Hour))
	check(w.t, err)
	return v1.SessionCookie{Secure: true}.New(token)
}

// newFinding creates a finding of team A with marker in its title.
func (p attackers) newFinding(_, marker string) (attack.Params, error) {
	content := manualContent(teamA, p.w.next())
	content.Title = marker
	id, err := p.w.manual.Create(p.w.as(p.w.assessor), manual.CreateInput{AssetID: p.w.teams[teamA].assetID, Content: content})
	return attack.Params{"id": format(id)}, err
}

// newComment creates a finding of team A with a comment that owner wrote.
func (p attackers) newComment(owner, marker string) (attack.Params, error) {
	id := p.w.newManual(teamA)
	c, err := p.w.findings.AddComment(p.w.as(p.ids[owner]), id, marker, nil)
	return attack.Params{"id": format(id), "commentId": format(c.ID)}, err
}

// newFile creates a finding of team A with a file. Everybody on the finding sees a file
// once it belongs to a comment.
func (p attackers) newFile(_, marker string) (attack.Params, error) {
	id := p.w.newManual(teamA)
	file, err := p.w.attachments.Upload(p.w.as(p.w.assessor), id, marker+".txt", strings.NewReader(marker))
	if err != nil {
		return nil, err
	}
	_, err = p.w.findings.AddComment(p.w.as(p.w.assessor), id, "See the file.", []int64{file.ID})
	return attack.Params{"id": format(id), "fileId": format(file.ID)}, err
}

// newFilter saves a filter of owner. A person may have 50, so it first deletes all but the
// latest 20.
func (p attackers) newFilter(owner, marker string) (attack.Params, error) {
	_, err := p.w.db.ExecContext(p.w.ctx, `DELETE FROM saved_filters WHERE user_id = ? AND id <
		(SELECT id FROM (SELECT id FROM saved_filters WHERE user_id = ? ORDER BY id DESC LIMIT 1 OFFSET 19) kept)`, p.ids[owner], p.ids[owner])
	if err != nil {
		return nil, err
	}
	f, err := p.w.findings.CreateSavedFilter(p.w.as(p.ids[owner]), finding.SavedFilterInput{Name: marker, Query: "triage=active"})
	return attack.Params{"id": format(f.ID)}, err
}

func format(id int64) string { return strconv.FormatInt(id, 10) }

// changeRequests lets change edit every request before the application sees it.
func changeRequests(next http.Handler, change func(*http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		change(r)
		next.ServeHTTP(w, r)
	})
}

// dropHeaders removes headers from every answer.
func dropHeaders(next http.Handler, names ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := httptest.NewRecorder()
		next.ServeHTTP(answer, r)
		maps.Copy(w.Header(), answer.Header())
		for _, name := range names {
			w.Header().Del(name)
		}
		w.WriteHeader(answer.Code)
		_, _ = answer.Body.WriteTo(w)
	})
}

// actAsFilterOwner signs the sender of a change to a saved filter in as its owner. The
// application then finds that the filter is their own, as if it did not check the owner.
func (w *world) actAsFilterOwner(r *http.Request) {
	id, found := strings.CutPrefix(r.URL.Path, httpapi.APIPrefix+"/saved-filters/")
	if !found || r.Header.Get("Cookie") == "" {
		return
	}
	var owner int64
	if w.db.QueryRowContext(w.ctx, "SELECT user_id FROM saved_filters WHERE id = ?", id).Scan(&owner) == nil {
		r.Header.Del("Cookie")
		r.AddCookie(w.newSession(owner))
	}
}

// apiRoutes returns the operation ID of every route of the API.
func apiRoutes(api huma.API) map[string]string {
	routes := map[string]string{}
	for path, item := range api.OpenAPI().Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op != nil {
				routes[op.Method+" "+httpapi.APIPrefix+path] = op.OperationID
			}
		}
	}
	return routes
}
