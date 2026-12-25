//go:build integration

package httpapi_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
)

// checkRestrictedSessions sends every operation outside the allow list of a
// restriction as a restricted session, with the matrix's fixtures, and
// requires 403 with the restriction's reason for all of them: a session that must
// change its password or set up a second factor can do nothing else, whatever its
// roles. The allowed operations are not sent (logout and the password change would
// end the restriction); TestRestrictedAllowList pins them.
//
// It runs after the matrix on its world and switches the MFA setting to its
// default, so that the privileged principal without a factor is restricted.
func checkRestrictedSessions(t *testing.T, w *world, ops map[string]*operation) {
	t.Helper()
	_, api, err := httpapi.NewRouter(httpapi.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*huma.Operation{}
	for _, item := range api.OpenAPI().Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op != nil {
				byID[op.OperationID] = op
			}
		}
	}

	if _, err := w.authSvc.SetMFAPolicy(w.ctx, auth.MFARequiredForPrivileged); err != nil {
		t.Fatal(err)
	}
	// A team owner whose password an administrator reset, and a global security lead
	// (privileged) without a factor: both may otherwise do a lot.
	pwc := &principal{key: "pwc", role: authz.RoleTeamOwner, scope: scopeTeamA, username: "restricted-pwc"}
	pwc.user = w.newUser(pwc.username, pwc.role, authz.TeamScope(w.teams[teamA].id))
	check(t, w.authSvc.SetPassword(w.ctx, pwc.username, password, true))
	pwc.cookie = w.login(pwc.username)
	enr := &principal{key: "enr", role: authz.RoleSecurityLead, scope: scopeGlobal, username: "restricted-enr"}
	enr.user = w.newUser(enr.username, enr.role, authz.GlobalScope)
	enr.cookie = w.login(enr.username)

	for _, c := range []struct {
		p           *principal
		restriction auth.Restriction
		reason      string
	}{
		{pwc, auth.RestrictionPasswordChange, v1.ReasonPasswordChangeRequired},
		{enr, auth.RestrictionMFAEnrollment, v1.ReasonMFAEnrollmentRequired},
	} {
		// The session reports its restriction.
		res := w.send(c.p, &request{method: http.MethodGet, path: "/auth/session"})
		var info v1.SessionInfo
		if res.status != http.StatusOK || json.Unmarshal(res.body, &info) != nil || info.Restriction != string(c.restriction) {
			t.Errorf("%s: get-session = %d %s, want restriction %s", c.p.key, res.status, res.body, c.restriction)
		}
		sent := 0
		for _, name := range slices.Sorted(maps.Keys(ops)) {
			op := byID[name]
			if op == nil || v1.IsPublic(op) || v1.AllowsRestriction(op, c.restriction) {
				continue
			}
			variants := ops[name].build(c.p)
			for i := range variants {
				v := &variants[i]
				sent++
				res := w.send(c.p, &v.req)
				var problem struct {
					Errors []struct {
						Value struct {
							Reason string `json:"reason"`
						} `json:"value"`
					} `json:"errors"`
				}
				_ = json.Unmarshal(res.body, &problem)
				if res.status != http.StatusForbidden || len(problem.Errors) != 1 || problem.Errors[0].Value.Reason != c.reason {
					t.Errorf("%s: %s %s as a session restricted to %s: %d %s, want 403 %s",
						c.p.key, name, v.name, c.restriction, res.status, res.body, c.reason)
				}
			}
		}
		if sent < 100 {
			t.Errorf("%s: only %d requests sent", c.p.key, sent)
		}
	}
}
