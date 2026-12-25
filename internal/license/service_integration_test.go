//go:build integration

package license_test

import (
	"errors"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/license/db"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// TestPolicyStore: the default policy until changed; changes need the current
// revision, are validated and audited with the old and new document; the evaluated
// state tells the job what is pending, and every change enqueues it.
func TestPolicyStore(t *testing.T) {
	t.Parallel()
	conn := dbtest.OpenMigrated(t)
	ctx := t.Context()
	if _, err := conn.ExecContext(ctx, "INSERT INTO users (id, username, display_name) VALUES (1, 'lead', 'Lead')"); err != nil {
		t.Fatal(err)
	}
	ctx = auth.WithPrincipal(ctx, auth.Principal{UserID: 1, Username: "lead"})
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	svc := license.NewService(license.Options{DB: conn, Authorizer: authz.System{}, Queue: jobs.NewQueue(conn), Now: func() time.Time { return now }})
	queued := func(want int) {
		t.Helper()
		var n int
		if err := conn.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE kind = ? AND state = 'pending'", license.JobReevaluate).Scan(&n); err != nil || n != want {
			t.Errorf("queued re-evaluations = %d, %v; want %d", n, err, want)
		}
	}

	st, err := svc.Policy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	def := license.DefaultPolicy()
	if st.Revision != 0 || st.UpdatedBy != nil || st.Licenses["GPL-3.0-only"] != license.Denied || len(st.Licenses) != len(def.Licenses) || !st.Pending() {
		t.Fatalf("initial policy = %+v", st)
	}

	p := def
	p.Licenses = map[string]license.Category{"MIT": license.Denied, "LicenseRef-acme": license.Allowed}
	p.IncludeOSPackages = true
	if _, err := svc.SetPolicy(ctx, p, 1); !errors.Is(err, license.ErrStaleRevision) {
		t.Errorf("stale revision: %v", err)
	}
	queued(0)
	bad := p
	bad.Licenses = map[string]license.Category{"gpl-3.0-only": license.Denied}
	var ve *license.ValidationError
	if _, err := svc.SetPolicy(ctx, bad, 0); !errors.As(err, &ve) || ve.Field != "licenses.gpl-3.0-only" {
		t.Errorf("misspelled license: %v", err)
	}
	st, err = svc.SetPolicy(ctx, p, 0)
	if err != nil {
		t.Fatal(err)
	}
	queued(1)
	if st.Revision != 1 || st.UpdatedBy == nil || st.UpdatedBy.Username != "lead" || !st.UpdatedAt.Equal(now) ||
		len(st.Licenses) != 2 || st.Licenses["MIT"] != license.Denied || !st.IncludeOSPackages {
		t.Errorf("stored = %+v", st)
	}
	var from, to int
	if err := conn.QueryRowContext(ctx, `SELECT JSON_LENGTH(details, '$.from.licenses'), JSON_LENGTH(details, '$.to.licenses')
		FROM audit_events WHERE action = 'license_policy.update'`).Scan(&from, &to); err != nil || from != len(def.Licenses) || to != 2 {
		t.Errorf("audit: from %d, to %d licenses, %v", from, to, err)
	}

	// The job applied revision 1; a newer normalizer would evaluate again.
	if err := license.MarkEvaluated(ctx, db.New(conn), &st.Policy, st.Revision, now); err != nil {
		t.Fatal(err)
	}
	if st, err = license.Load(ctx, db.New(conn)); err != nil || st.Pending() || st.Evaluated.Licenses["MIT"] != license.Denied {
		t.Errorf("evaluated = %+v, %v", st.Evaluated, err)
	}
	// The job of revision 1 ran: its unique key stays taken until it is pruned, so the
	// next change needs a key of its own.
	if _, err := conn.ExecContext(ctx, "UPDATE jobs SET state = 'succeeded' WHERE kind = ?", license.JobReevaluate); err != nil {
		t.Fatal(err)
	}
	queued(0)
	if _, err := svc.SetPolicy(ctx, def, 1); err != nil {
		t.Fatal(err)
	}
	if st, err = license.Load(ctx, db.New(conn)); err != nil || !st.Pending() || st.Evaluated.Revision != 1 {
		t.Errorf("after another change = %+v, %v", st, err)
	}
	queued(1)
}
