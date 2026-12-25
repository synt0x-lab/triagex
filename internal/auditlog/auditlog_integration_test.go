//go:build integration

package auditlog_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// as returns a context in which a new user with the given role assignment is the caller.
func as(t *testing.T, db *sql.DB, username string, role authz.Role, scope authz.Scope) context.Context {
	t.Helper()
	res, err := db.ExecContext(t.Context(), "INSERT INTO users (username, display_name) VALUES (?, ?)", username, username)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if role != "" {
		system := access.NewService(access.Options{DB: db, Authorizer: authz.System{}})
		if _, err := system.Grant(t.Context(), access.AssignmentInput{UserID: id, Role: role, Scope: scope}); err != nil {
			t.Fatal(err)
		}
	}
	return auth.WithPrincipal(t.Context(), auth.Principal{UserID: id, Username: username})
}

func TestAuditLog(t *testing.T) {
	t.Parallel()
	db := dbtest.OpenMigrated(t)
	svc := auditlog.NewService(db, authz.NewRBAC(access.NewAssignmentSource(db)))
	ctx := t.Context()

	// The team is needed for a team-scoped auditor.
	if _, err := db.ExecContext(ctx, "INSERT INTO teams (id, slug, name, description) VALUES (1, 't', 'T', '')"); err != nil {
		t.Fatal(err)
	}
	admin := as(t, db, "admin", authz.RoleInstanceAdmin, authz.GlobalScope)
	auditor := as(t, db, "auditor", authz.RoleSecurityAuditor, authz.GlobalScope)
	teamAuditor := as(t, db, "team-auditor", authz.RoleSecurityAuditor, authz.TeamScope(1))
	owner := as(t, db, "owner", authz.RoleTeamOwner, authz.TeamScope(1))
	nobody := as(t, db, "nobody", "", authz.Scope{})

	// Ten events at the same instant test the keyset tie-break on the ID. They lie
	// in the future, after the role grants above (which are audited).
	base := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	same := audit.NewRecorder(func() time.Time { return base })
	for i := range 10 {
		outcome := audit.OutcomeSuccess
		if i%2 == 1 {
			outcome = audit.OutcomeFailure
		}
		if err := same.Record(ctx, db, audit.Event{
			Action: audit.ActionLogin, Outcome: outcome, ActorUserID: int64(100 + i%3), ActorName: fmt.Sprint("u", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	later := audit.NewRecorder(func() time.Time { return base.Add(time.Hour) })
	tokenCtx := requestmeta.With(ctx, requestmeta.Meta{TokenID: 77, ClientIP: "198.51.100.7", RequestID: "r1"})
	if err := later.Record(tokenCtx, db, audit.Event{
		Action: audit.ActionServiceAccountUpdate, Outcome: audit.OutcomeSuccess, ActorUserID: 5, ActorName: "ci",
		TargetType: audit.TargetTypeServiceAccount, TargetID: "5", Details: map[string]any{"username": "ci"},
	}); err != nil {
		t.Fatal(err)
	}

	// Access: global audit.view only.
	for name, c := range map[string]context.Context{"admin": admin, "auditor": auditor} {
		if _, err := svc.List(c, auditlog.ListOptions{}); err != nil {
			t.Errorf("List(%s) error = %v", name, err)
		}
	}
	for name, c := range map[string]context.Context{"team auditor": teamAuditor, "team owner": owner, "nobody": nobody} {
		if _, err := svc.List(c, auditlog.ListOptions{}); !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("List(%s) error = %v, want ErrForbidden", name, err)
		}
	}

	// Newest first; pages do not overlap or skip events with equal timestamps.
	seen := map[int64]bool{}
	var cursor string
	pages := 0
	for {
		page, err := svc.List(auditor, auditlog.ListOptions{Category: "auth", Limit: 3, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range page.Items {
			if seen[e.ID] {
				t.Fatalf("event %d listed twice", e.ID)
			}
			seen[e.ID] = true
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if len(seen) != 10 || pages != 4 {
		t.Errorf("listed %d auth events on %d pages, want 10 on 4", len(seen), pages)
	}

	all, _ := svc.List(auditor, auditlog.ListOptions{})
	if len(all.Items) < 11 || all.Items[0].Action != audit.ActionServiceAccountUpdate {
		t.Fatalf("List() first = %+v", all.Items[0])
	}
	first := all.Items[0]
	if first.TokenID != 77 || first.ClientIP != "198.51.100.7" || first.TargetID != "5" {
		t.Errorf("token event = %+v", first)
	}

	tests := []struct {
		name string
		opts auditlog.ListOptions
		want int
	}{
		{"category", auditlog.ListOptions{Category: "service_account"}, 1},
		{"category does not match by prefix only", auditlog.ListOptions{Category: "user"}, 0},
		{"action", auditlog.ListOptions{Action: audit.ActionLogin}, 10},
		{"outcome", auditlog.ListOptions{Outcome: audit.OutcomeFailure}, 5},
		{"actor", auditlog.ListOptions{ActorUserID: 100}, 4},
		{"target", auditlog.ListOptions{TargetType: audit.TargetTypeServiceAccount, TargetID: "5"}, 1},
		{"from", auditlog.ListOptions{From: base.Add(time.Minute)}, 1},
		{"from and to", auditlog.ListOptions{From: base, To: base.Add(time.Minute)}, 10},
		{"to", auditlog.ListOptions{To: base}, 4}, // the role grants
		{"combined", auditlog.ListOptions{Category: "auth", Outcome: audit.OutcomeSuccess, ActorUserID: 100}, 2},
	}
	for _, tt := range tests {
		tt.opts.Limit = 200
		page, err := svc.List(auditor, tt.opts)
		if err != nil {
			t.Errorf("%s: error = %v", tt.name, err)
			continue
		}
		if len(page.Items) != tt.want {
			t.Errorf("%s: %d events, want %d", tt.name, len(page.Items), tt.want)
		}
	}

	for name, opts := range map[string]auditlog.ListOptions{
		"category":  {Category: "nope"},
		"outcome":   {Outcome: "maybe"},
		"target_id": {TargetID: "5"},
		"to":        {From: base, To: base},
		"cursor":    {Cursor: "!!"},
	} {
		var ve *auditlog.ValidationError
		if _, err := svc.List(auditor, opts); !errors.As(err, &ve) || ve.Field != name {
			t.Errorf("%s: error = %v, want validation error", name, err)
		}
	}
}
