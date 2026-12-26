//go:build integration

package finding_test

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// Findings count for SLAs and dashboards only while neither their asset nor its product
// or team is archived.

var archiveLevels = []string{"asset", "product", "team"}

// setArchived archives or restores the fixture's asset, product or team.
func (fx *fixture) setArchived(t *testing.T, level string, archived bool) {
	t.Helper()
	ctx := t.Context()
	var err error
	switch level {
	case "asset":
		_, err = fx.cat.UpdateAsset(ctx, fx.asset.ID, catalog.AssetPatch{Archived: &archived})
	case "product":
		_, err = fx.cat.UpdateProduct(ctx, fx.product.ID, catalog.ProductPatch{Archived: &archived})
	default:
		_, err = fx.cat.UpdateTeam(ctx, fx.product.Team.ID, catalog.TeamPatch{Archived: &archived})
	}
	if err != nil {
		t.Fatalf("archived=%v of the %s: %v", archived, level, err)
	}
}

func TestArchivedFindingsStopCounting(t *testing.T) {
	t.Parallel()
	for _, level := range archiveLevels {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			tf := newTriageFixture(t)
			high := vuln("trivy", "CVE-2026-0200", "pkg:npm/x", severity.High)
			fixed := vuln("trivy", "CVE-2026-0201", "pkg:npm/y", severity.High)
			tf.mustApply(t, scan{findings: []*parser.Finding{high, fixed}})
			tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{high}})
			tf.mustApply(t, scan{findings: []*parser.Finding{high}})
			id, first := tf.byTitle(t)[high.Title], tf.get(t, tf.byTitle(t)[high.Title]).FirstSeenAt
			tf.now = first.AddDate(0, 0, 61)
			tf.decide(t, id, finding.DecisionInput{State: finding.TriageConfirmed})
			before := tf.slaOf(t, id)
			if before.Status != sla.StatusOverdue {
				t.Fatalf("before: %+v", before)
			}

			tf.setArchived(t, level, true)
			var counted, overdue int
			if err := tf.db.QueryRowContext(t.Context(),
				"SELECT JSON_EXTRACT(details, '$.counted_findings'), JSON_EXTRACT(details, '$.overdue_findings') FROM audit_events WHERE action = ?",
				level+".archive").Scan(&counted, &overdue); err != nil || counted != 1 || overdue == 0 {
				t.Errorf("audit event: %d counted, %d overdue, %v; want 1 and 1", counted, overdue, err)
			}
			tf.recompute(t)
			d := tf.get(t, id)
			if got := tf.slaOf(t, id); got.Status != sla.StatusNone {
				t.Errorf("archived: %+v", got)
			}
			// The finding itself does not change.
			if d.TriageState != finding.TriageConfirmed || d.OpenCount != 2 || d.ActiveCount != 2 || !d.FirstSeenAt.Equal(first) {
				t.Errorf("archived finding = %s, open %d, active %d, first seen %v", d.TriageState, d.OpenCount, d.ActiveCount, d.FirstSeenAt)
			}
			if n := len(tf.titles(t, finding.ListOptions{Counted: true})); n != 0 {
				t.Errorf("%d findings still count", n)
			}
			if got := tf.eventTypes(t, id); len(got) != 1 {
				t.Errorf("history = %q, want the decision only", got)
			}

			tf.setArchived(t, level, false)
			tf.recompute(t)
			if got := tf.slaOf(t, id); got.Status != sla.StatusOverdue || !got.DueAt.Equal(before.DueAt) {
				t.Errorf("restored: %+v, want %+v", got, before)
			}
			if got := tf.titles(t, finding.ListOptions{Counted: true}); !slices.Equal(got, []string{high.Title}) {
				t.Errorf("restored: %q count", got)
			}
		})
	}
}

// TestArchivedInsideArchived restores the levels one by one: findings count again only
// when nothing above them is archived any more.
func TestArchivedInsideArchived(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	tf.mustApply(t, scan{findings: []*parser.Finding{vuln("trivy", "CVE-2026-0210", "pkg:npm/x", severity.High)}})
	counted := func() int { return len(tf.titles(t, finding.ListOptions{Counted: true})) }
	for _, level := range archiveLevels {
		tf.setArchived(t, level, true)
		tf.recompute(t)
	}
	for i, level := range slices.Backward(archiveLevels) {
		if n := counted(); n != 0 {
			t.Errorf("%d findings count before the %s is restored", n, level)
		}
		tf.setArchived(t, level, false)
		tf.recompute(t)
		if want := map[bool]int{true: 1}[i == 0]; counted() != want {
			t.Errorf("%d findings count after the %s was restored, want %d", counted(), level, want)
		}
	}
	// An end-of-life version stays out when its asset is restored.
	eol := catalog.VersionEndOfLife
	dev := vuln("trivy", "CVE-2026-0211", "pkg:npm/y", severity.High)
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{dev}})
	if _, err := tf.cat.UpdateVersion(t.Context(), tf.dev, catalog.VersionPatch{State: &eol}); err != nil {
		t.Fatal(err)
	}
	tf.setArchived(t, "asset", true)
	tf.recompute(t)
	tf.setArchived(t, "asset", false)
	tf.recompute(t)
	if got := tf.titles(t, finding.ListOptions{Counted: true}); !slices.Equal(got, []string{"CVE-2026-0210"}) {
		t.Errorf("counted after the asset was restored = %q", got)
	}
}

// runningImport starts an import and writes n new findings, without finishing it.
func (fx *fixture) runningImport(t *testing.T, version int64, prefix string, n int) (*sql.Tx, *finding.Import) {
	t.Helper()
	ctx := t.Context()
	fx.clock = fx.clock.Add(time.Minute)
	scanID := fx.insertScan(t, fx.clock, version)
	tx, err := fx.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	imp, err := fx.svc.BeginImport(ctx, tx, finding.ImportParams{
		ScanID: scanID, UploadedAt: fx.clock, ProductID: fx.product.ID, AssetID: fx.asset.ID, VersionID: version,
		Format: parser.FormatSARIF, Tools: []string{"gosec"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		if err := imp.Add(ctx, weakness("gosec", "G101", fmt.Sprintf("%s%04d.go", prefix, i))); err != nil {
			t.Fatal(err)
		}
	}
	return tx, imp
}

func finish(t *testing.T, tx *sql.Tx, imp *finding.Import) {
	t.Helper()
	if _, err := imp.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := imp.Settle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestTeamArchivedDuringImport archives the team while an import has written a batch of
// new findings, which the recompute job cannot see, and expects right counts afterwards;
// and the same for restoring it, and for both between two batches.
func TestTeamArchivedDuringImport(t *testing.T) {
	t.Parallel()
	const batch = 500 // findings per write
	for name, steps := range map[string][]bool{
		"archived": {true}, "archived and restored": {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tf := newTriageFixture(t)
			tf.mustApply(t, scan{findings: []*parser.Finding{weakness("gosec", "G101", "old.go")}})
			tx, imp := tf.runningImport(t, tf.main, "new", batch)
			recompute := func() {
				if _, err := tf.tsvc.RecomputeSLA(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			for i, archived := range steps {
				tf.setArchived(t, "team", archived)
				recompute()
				// Another batch, counted under the state of this moment.
				for k := range batch {
					if err := imp.Add(t.Context(), weakness("gosec", "G101", fmt.Sprintf("more%d-%04d.go", i, k))); err != nil {
						t.Fatal(err)
					}
				}
			}
			finish(t, tx, imp)
			tf.recompute(t) // checks the counts
			var counted int
			if err := tf.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM findings WHERE counted_active_count > 0").Scan(&counted); err != nil {
				t.Fatal(err)
			}
			want := 0
			if !steps[len(steps)-1] {
				want = 1 + batch*(1+len(steps))
			}
			if counted != want {
				t.Errorf("%d findings count, want %d", counted, want)
			}
		})
	}
}

// TestArchivingWaitsForImport: an import with new findings keeps its asset and product
// from being archived until it commits; the archiving then sees all its findings.
func TestArchivingWaitsForImport(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"asset", "product"} {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			tf := newTriageFixture(t)
			tx, imp := tf.runningImport(t, tf.main, "new", 500)
			done := make(chan struct{})
			go func() {
				defer close(done)
				tf.setArchived(t, level, true)
			}()
			select {
			case <-done:
				t.Error("archived while the import was running")
			case <-time.After(300 * time.Millisecond):
			}
			finish(t, tx, imp)
			<-done
			tf.recompute(t)
			if n := len(tf.titles(t, finding.ListOptions{Counted: true})); n != 0 {
				t.Errorf("%d findings count", n)
			}
			var findings int64
			if err := tf.db.QueryRowContext(t.Context(),
				"SELECT JSON_EXTRACT(details, '$.counted_findings') FROM audit_events WHERE action = ?", level+".archive").Scan(&findings); err != nil || findings != 500 {
				t.Errorf("the audit event names %d findings, %v; want 500", findings, err)
			}
		})
	}
}

// TestArchivingAfterRestoreInBetween: the findings are counted before the lock, and not at
// all for something archived; when it was restored by the time the lock is there, the
// archiving still names what stops counting.
func TestArchivingAfterRestoreInBetween(t *testing.T) {
	t.Parallel()
	for _, level := range archiveLevels {
		t.Run(level, func(t *testing.T) {
			t.Parallel()
			tf := newTriageFixture(t)
			ctx := t.Context()
			tf.mustApply(t, scan{findings: []*parser.Finding{vuln("trivy", "CVE-2026-0210", "pkg:npm/x", severity.High)}})
			id := map[string]int64{"asset": tf.asset.ID, "product": tf.product.ID, "team": tf.product.Team.ID}[level]
			if _, err := tf.db.ExecContext(ctx, "UPDATE "+level+"s SET archived_at = ? WHERE id = ?", tf.now, id); err != nil {
				t.Fatal(err)
			}
			tx, err := tf.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, "UPDATE "+level+"s SET archived_at = NULL WHERE id = ?", id); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				tf.setArchived(t, level, true)
			}()
			select {
			case <-done:
				t.Error("archived while the restore was running")
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			<-done
			var findings int64
			if err := tf.db.QueryRowContext(ctx,
				"SELECT JSON_EXTRACT(details, '$.counted_findings') FROM audit_events WHERE action = ?", level+".archive").Scan(&findings); err != nil || findings != 1 {
				t.Errorf("the audit event names %d findings, %v; want 1", findings, err)
			}
		})
	}
}

// TestReactivatedVersionCountsAgain: a scan makes an archived version active again; the
// findings of other tools in it count again too.
func TestReactivatedVersionCountsAgain(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	other := weakness("semgrep", "R1", "a.go")
	tf.mustApply(t, scan{version: tf.dev, findings: []*parser.Finding{other}})
	archived := catalog.VersionArchived
	if _, err := tf.cat.UpdateVersion(t.Context(), tf.dev, catalog.VersionPatch{State: &archived}); err != nil {
		t.Fatal(err)
	}
	tf.recompute(t)
	res, err := tf.cat.ResolveImportTarget(t.Context(), catalog.ImportTarget{
		ProductID: tf.product.ID, AssetType: catalog.AssetRepository, IdentityKey: tf.asset.IdentityKey, Version: "dev",
	}, catalog.Actor{Name: "ci"})
	if err != nil || !res.VersionReactivated {
		t.Fatalf("ResolveImportTarget() = %+v, %v", res, err)
	}
	tf.recompute(t)
	if got := tf.titles(t, finding.ListOptions{Counted: true}); !slices.Equal(got, []string{other.Title}) {
		t.Errorf("counted = %q", got)
	}
}

// TestDuplicateDefaultPolicy: by default a team member proposes a duplicate, and a
// Security Champion decides and approves up to high.
func TestDuplicateDefaultPolicy(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	original := pf.finding(t, "CVE-2026-0300", severity.High)
	duplicate := finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: original}
	proposal := finding.ProposalInput{Kind: finding.ProposalDecision, Decision: duplicate}
	for i, tt := range []struct {
		level    severity.Level
		champion finding.Outcome
	}{
		{severity.Low, finding.OutcomeApply},
		{severity.High, finding.OutcomeApply},
		{severity.Critical, finding.OutcomePropose},
		{severity.Unknown, finding.OutcomePropose},
	} {
		id := pf.finding(t, fmt.Sprintf("CVE-2026-031%d", i), tt.level)
		if got := pf.detail(t, pf.member, id).TriageOptions.Decisions[finding.TriageDuplicate]; got != finding.OutcomePropose {
			t.Errorf("%s: member's outcome = %s", tt.level, got)
		}
		if err := pf.decideAs(pf.member, id, t, duplicate); !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("%s: member Decide() = %v", tt.level, err)
		}
		if got := pf.detail(t, pf.champion, id).TriageOptions.Decisions[finding.TriageDuplicate]; got != tt.champion {
			t.Errorf("%s: champion's outcome = %s, want %s", tt.level, got, tt.champion)
		}
		p := pf.mustPropose(t, pf.member, id, proposal)
		_, err := pf.svc.Approve(as(t.Context(), pf.champion), p.ID)
		if ok := tt.champion == finding.OutcomeApply; ok != (err == nil) || (!ok && !errors.Is(err, authz.ErrForbidden)) {
			t.Errorf("%s: champion Approve() = %v", tt.level, err)
		}
	}
}

// TestDuplicateNeedsAnActiveOriginal closes the original, or takes it out of the counted
// ones, in every way, before the decision or proposal and between proposal and approval.
func TestDuplicateNeedsAnActiveOriginal(t *testing.T) {
	t.Parallel()
	version := func(state catalog.VersionState) func(*testing.T, *policyFixture, int64) {
		return func(t *testing.T, pf *policyFixture, _ int64) {
			if _, err := pf.cat.UpdateVersion(t.Context(), pf.dev, catalog.VersionPatch{State: &state}); err != nil {
				t.Fatal(err)
			}
		}
	}
	decide := func(in finding.DecisionInput) func(*testing.T, *policyFixture, int64) {
		return func(t *testing.T, pf *policyFixture, original int64) {
			in.Justification = "x"
			if in.State == finding.TriageRiskAccepted {
				in.ExpiresAt = pf.now.Add(24 * time.Hour)
			}
			if in.State == finding.TriageDuplicate {
				in.DuplicateOf = pf.byTitle(t)["CVE-2026-0402"]
			}
			if err := pf.decideAs(pf.lead, original, t, in); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, tt := range map[string]struct {
		deactivate func(*testing.T, *policyFixture, int64)
		reason     string
	}{
		"mitigated": {func(t *testing.T, pf *policyFixture, _ int64) {
			pf.mustApply(t, scan{version: pf.dev, tools: []string{"trivy"}})
		}, "it is mitigated"},
		"false positive":      {decide(finding.DecisionInput{State: finding.TriageFalsePositive}), "new or confirmed"},
		"not applicable":      {decide(finding.DecisionInput{State: finding.TriageNotApplicable}), "new or confirmed"},
		"risk accepted":       {decide(finding.DecisionInput{State: finding.TriageRiskAccepted}), "new or confirmed"},
		"duplicate":           {decide(finding.DecisionInput{State: finding.TriageDuplicate}), "new or confirmed"},
		"archived version":    {version(catalog.VersionArchived), "archived or end of life"},
		"end-of-life version": {version(catalog.VersionEndOfLife), "archived or end of life"},
		"archived asset": {func(t *testing.T, pf *policyFixture, _ int64) {
			archived := true
			if _, err := pf.cat.UpdateAsset(t.Context(), pf.asset.ID, catalog.AssetPatch{Archived: &archived}); err != nil {
				t.Fatal(err)
			}
		}, "asset, product or team is archived"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pf := newPolicyFixture(t)
			// The original is on dev only, the others on main.
			pf.mustApply(t, scan{version: pf.dev, findings: []*parser.Finding{vuln("trivy", "CVE-2026-0400", "pkg:npm/o", severity.High)}})
			original := pf.byTitle(t)["CVE-2026-0400"]
			id, pending := pf.finding(t, "CVE-2026-0401", severity.High), pf.finding(t, "CVE-2026-0403", severity.High)
			pf.finding(t, "CVE-2026-0402", severity.High)
			in := finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: original}
			proposal := finding.ProposalInput{Kind: finding.ProposalDecision, Decision: in}
			p := pf.mustPropose(t, pf.member, pending, proposal)

			tt.deactivate(t, pf, original)
			check := func(what string, err error) {
				t.Helper()
				var ve *finding.ValidationError
				if !errors.As(err, &ve) || !strings.HasSuffix(ve.Field, "duplicate_of") || !strings.Contains(ve.Reason, tt.reason) {
					t.Errorf("%s = %v, want a reason with %q", what, err, tt.reason)
				}
			}
			for who, user := range map[string]int64{"lead": pf.lead, "analyst": pf.analyst, "champion": pf.champion} {
				check(who+" Decide()", pf.decideAs(user, id, t, in))
			}
			_, err := pf.propose(t, pf.member, id, proposal)
			check("member Propose()", err)
			_, err = pf.svc.Approve(as(t.Context(), pf.lead), p.ID)
			check("lead Approve()", err)
		})
	}
}

// TestDuplicatesOfEachOther marks pairs of findings as duplicates of each other at the same
// time: one decision of each pair wins (the foreign key of the decision locks the original), so
// that one finding of it stays active.
func TestDuplicatesOfEachOther(t *testing.T) {
	t.Parallel()
	tf := newTriageFixture(t)
	const pairs = 12
	all := make([]*parser.Finding, 0, 2*pairs)
	for i := range 2 * pairs {
		all = append(all, weakness("gosec", "G101", fmt.Sprintf("f%02d.go", i)))
	}
	tf.mustApply(t, scan{findings: all})
	found := ids(tf.list(t, finding.ListOptions{}))
	for i := 0; i < len(found); i += 2 {
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for k := range errs {
			wg.Go(func() {
				_, errs[k] = tf.tsvc.Decide(as(t.Context(), tf.alice), found[i+k],
					finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: found[i+1-k]})
			})
		}
		wg.Wait()
		var ve *finding.ValidationError
		if (errs[0] == nil) == (errs[1] == nil) || !errors.As(errors.Join(errs...), &ve) {
			t.Errorf("pair %d: %v, %v; want one duplicate and one refused", i/2, errs[0], errs[1])
		}
	}
	tf.check(t)
}

// TestOriginalOfAnotherProduct is reported like a missing one, whatever its state.
func TestOriginalOfAnotherProduct(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	id, foreign := pf.finding(t, "CVE-2026-0500", severity.High), pf.finding(t, "CVE-2026-0501", severity.High)
	other, err := pf.cat.CreateProduct(t.Context(), catalog.ProductInput{TeamID: pf.product.Team.ID, Slug: "other", Name: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pf.db.ExecContext(t.Context(), "UPDATE findings SET product_id = ?, open_count = 0, active_count = 0, counted_active_count = 0 WHERE id = ?", other.ID, foreign); err != nil {
		t.Fatal(err)
	}
	reason := func(original int64) string {
		var ve *finding.ValidationError
		if _, err := pf.svc.Decide(as(t.Context(), pf.lead), id, finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: original}); !errors.As(err, &ve) {
			t.Fatalf("Decide(duplicate of %d) = %v", original, err)
		}
		return ve.Reason
	}
	if got, want := reason(foreign), reason(foreign+1000); got != want {
		t.Errorf("reason for a finding of another product = %q, for a missing one %q", got, want)
	}
}
