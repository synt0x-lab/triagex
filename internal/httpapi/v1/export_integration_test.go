//go:build integration

package v1_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestExportAPI checks the HTTP side of exports: parameters, headers and the empty
// files; the rows are tested in package finding and in the authorization matrix.
func TestExportAPI(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
	_, api := humatest.New(t)
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 1, Username: "alice"})))
	})
	v1.Register(api, v1.Deps{Findings: svc, Export: v1.ExportConfig{PublicURL: "https://triagex.example.com/"}})

	resp := api.Get("/findings/export?output=csv&severity=critical&format=trivy&sort=id")
	expect(t, resp, http.StatusOK)
	if ct := resp.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	cd := resp.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, "attachment; filename=triagex-findings-") || !strings.HasSuffix(cd, "Z.csv") {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if body := resp.Body.String(); !strings.HasPrefix(body, "\ufeffid,link,title,severity,") || strings.Count(body, "\n") != 1 {
		t.Errorf("empty CSV export = %q, want the byte order mark and the header", body)
	}

	resp = api.Get("/findings/export?output=json")
	expect(t, resp, http.StatusOK)
	if ct := resp.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if body := resp.Body.String(); body != "[]\n" {
		t.Errorf("empty JSON export = %q", body)
	}

	// The output is required and the list's parameters are validated like the list's.
	for _, q := range []string{"", "output=xlsx", "output=csv&severity=severe", "output=csv&sort=title"} {
		if resp := api.Get("/findings/export?" + q); resp.Code != http.StatusUnprocessableEntity {
			t.Errorf("%q: status %d, want 422; %s", q, resp.Code, resp.Body)
		}
	}

	// Without finding.export anywhere.
	_, denied := humatest.New(t)
	denied.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(ctx, auth.WithPrincipal(ctx.Context(), auth.Principal{UserID: 2, Username: "bob"})))
	})
	v1.Register(denied, v1.Deps{Findings: finding.NewService(finding.Options{DB: db, Authorizer: authz.NewRBAC(noRoles{})})})
	expect(t, denied.Get("/findings/export?output=csv"), http.StatusForbidden)
}

// noRoles is an assignment source in which nobody holds a role.
type noRoles struct{}

func (noRoles) AssignmentsOf(context.Context, int64) ([]authz.Assignment, error) { return nil, nil }
