//go:build integration

package finding_test

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// files returns n gosec weaknesses, in files f00.go to f(n-1).go.
func files(n int) []*parser.Finding {
	out := make([]*parser.Finding, 0, n)
	for i := range n {
		out = append(out, weakness("gosec", "G101", fmt.Sprintf("f%02d.go", i)))
	}
	return out
}

// open counts the open occurrences of the fixture's main version.
func (fx *fixture) open(t *testing.T) int {
	t.Helper()
	var n int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM occurrences WHERE version_id = ? AND status = 'open'", fx.main).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// confirm confirms the held mitigations of a scan as by, like the importer does.
func (fx *fixture) confirm(t *testing.T, scanID, by int64) (int, error) {
	t.Helper()
	ctx := t.Context()
	var at sql.NullTime
	if err := fx.db.QueryRowContext(ctx, "SELECT uploaded_at FROM scans WHERE id = ?", scanID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	tx, err := fx.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	n, err := fx.svc.ConfirmHeld(ctx, tx, finding.HeldParams{
		ScanID: scanID, ProductID: fx.product.ID, UploadedAt: at.Time, By: by,
	})
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	fx.verify(t)
	return n, nil
}

// lead creates the user "lead" (a person other than the uploader) and returns its ID.
func (fx *fixture) lead(t *testing.T) int64 {
	t.Helper()
	res, err := fx.db.ExecContext(t.Context(), "INSERT INTO users (username, display_name) VALUES ('lead', 'lead')")
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (fx *fixture) heldStatus(t *testing.T, scanID int64) string {
	t.Helper()
	var s sql.NullString
	if err := fx.db.QueryRowContext(t.Context(), "SELECT held_status FROM scans WHERE id = ?", scanID).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s.String
}

// TestMitigationHoldThresholds: a scope's mitigations are held when they reach both
// min_percent and min_count of its open occurrences (default 50 % and 10).
func TestMitigationHoldThresholds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		before, after int // findings of the first and the second scan (a prefix)
		hold          *finding.MitigationHold
		mitigated     int
		held          int
	}{
		{name: "both limits reached", before: 20, after: 10, held: 10},
		{name: "empty report", before: 12, after: 0, held: 12},
		{name: "fewer than min_count", before: 9, after: 0, mitigated: 9},
		{name: "below min_percent", before: 21, after: 11, mitigated: 10},
		{name: "disabled", before: 12, after: 0, hold: &finding.MitigationHold{MinPercent: 50, MinCount: 10}, mitigated: 12},
		{name: "stricter rule", before: 4, after: 2, hold: &finding.MitigationHold{Enabled: true, MinPercent: 50, MinCount: 2}, held: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			if tt.hold != nil {
				fx.setHold(t, *tt.hold)
			}
			fx.mustApply(t, scan{findings: files(tt.before)})
			got := fx.mustApply(t, scan{tools: []string{"gosec"}, findings: files(tt.after)})
			if got.Mitigated != tt.mitigated || got.Held != tt.held || got.Unchanged != tt.after {
				t.Errorf("second scan: %+v, want %d mitigated, %d held", got, tt.mitigated, tt.held)
			}
			if open := fx.open(t); open != tt.before-tt.mitigated {
				t.Errorf("open occurrences = %d, want %d (held ones stay open)", open, tt.before-tt.mitigated)
			}
		})
	}
}

// TestMitigationHoldCountsOnlyWhatWouldBeMitigated: findings that another tool
// still reports are not mitigated, so they neither count nor hold.
func TestMitigationHoldCountsOnlyWhatWouldBeMitigated(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	var trivy, grype []*parser.Finding
	for i := range 12 {
		purl := fmt.Sprintf("pkg:npm/lib%02d@1.0.0", i)
		trivy = append(trivy, vuln("Trivy", fmt.Sprintf("CVE-2026-%04d", i), purl, severity.High))
		grype = append(grype, vuln("grype", fmt.Sprintf("CVE-2026-%04d", i), purl, severity.High))
	}
	fx.mustApply(t, scan{findings: trivy})
	fx.mustApply(t, scan{findings: grype}) // the same 12 findings, a second source each
	// Trivy reports nothing any more, grype still reports everything: nothing would
	// be mitigated, so nothing is held; Trivy's sources become absent.
	got := fx.mustApply(t, scan{tools: []string{"Trivy"}})
	if got.Held != 0 || got.Mitigated != 0 {
		t.Errorf("empty Trivy scan: %+v, want neither held nor mitigated", got)
	}
	var present int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM occurrence_sources WHERE present").Scan(&present); err != nil {
		t.Fatal(err)
	}
	if present != 12 {
		t.Errorf("present sources = %d, want 12 (grype's)", present)
	}
	// Now grype stops as well: all 12 would be mitigated, and are held.
	if got := fx.mustApply(t, scan{tools: []string{"grype"}}); got.Held != 12 {
		t.Errorf("empty grype scan: %+v, want 12 held", got)
	}
}

// TestConfirmHeld: confirming mitigates what was held, records the confirming
// person on the occurrence and in the history, and lists the scan's mitigations.
func TestConfirmHeld(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	lead := fx.lead(t)
	fx.mustApply(t, scan{findings: files(12)})
	if got := fx.mustApply(t, scan{tools: []string{"gosec"}, findings: files(1)}); got.Held != 11 {
		t.Fatalf("second scan: %+v, want 11 held", got)
	}
	held := fx.lastScan

	page, err := fx.svc.ScanMitigations(t.Context(), held, finding.ScanMitigationOptions{View: finding.MitigationsHeld, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 5 || page.NextCursor == "" || page.Items[0].Status != finding.StatusOpen {
		t.Fatalf("held page 1: %d items, cursor %q, %+v", len(page.Items), page.NextCursor, page.Items)
	}
	all := len(page.Items)
	for page.NextCursor != "" {
		if page, err = fx.svc.ScanMitigations(t.Context(), held, finding.ScanMitigationOptions{View: finding.MitigationsHeld, Limit: 5, Cursor: page.NextCursor}); err != nil {
			t.Fatal(err)
		}
		all += len(page.Items)
	}
	if all != 11 {
		t.Errorf("held findings listed = %d, want 11", all)
	}

	n, err := fx.confirm(t, held, lead)
	if err != nil || n != 11 {
		t.Fatalf("ConfirmHeld() = %d, %v, want 11", n, err)
	}
	if open := fx.open(t); open != 1 {
		t.Errorf("open occurrences = %d, want 1", open)
	}
	page, err = fx.svc.ScanMitigations(t.Context(), held, finding.ScanMitigationOptions{View: finding.MitigationsMitigated, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 11 || page.Items[0].ConfirmedBy == nil || page.Items[0].ConfirmedBy.ID != lead ||
		page.Items[0].Status != finding.StatusMitigated {
		t.Fatalf("mitigated by the held scan: %d items, first %+v", len(page.Items), page.Items[0])
	}

	// The finding names the scan and the confirming person, the history the actor.
	d := fx.get(t, page.Items[0].Finding.ID)
	o := d.Occurrences[0]
	if o.Status != finding.StatusMitigated || o.MitigatedScanID != held || o.MitigationConfirmedBy == nil || o.MitigationConfirmedBy.ID != lead {
		t.Errorf("occurrence = %+v", o)
	}
	found := false
	for _, s := range d.Scans {
		found = found || (s.ID == held && s.UploaderName == "test" && !s.Partial)
	}
	if !found {
		t.Errorf("the mitigating scan is not among the finding's scans: %+v", d.Scans)
	}
	events, err := fx.svc.Events(t.Context(), d.ID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if e := events.Items[0]; e.Type != finding.EventOccurrenceMitigated || e.Actor == nil || e.Actor.ID != lead || e.Details["held"] != true {
		t.Errorf("newest event = %+v", e)
	}

	// Confirmed rows are not confirmed twice.
	if n, err := fx.confirm(t, held, lead); err != nil || n != 0 {
		t.Errorf("second ConfirmHeld() = %d, %v, want nothing", n, err)
	}
}

// TestNewerScanVoidsHeld: a newer scan of the scope decides; what the older scan
// held can no longer be confirmed (out-of-order protection: only the newest scan of a
// scope changes it).
func TestNewerScanVoidsHeld(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	lead := fx.lead(t)
	fx.mustApply(t, scan{findings: files(12)})
	fx.mustApply(t, scan{tools: []string{"gosec"}}) // empty: 12 held
	held := fx.lastScan
	// Another tool's scan of the version leaves the hold alone.
	fx.mustApply(t, scan{findings: []*parser.Finding{weakness("semgrep", "R1", "x.go")}})
	if s := fx.heldStatus(t, held); s != "held" {
		t.Fatalf("held_status after another tool's scan = %q, want held", s)
	}
	// The fix was real for half of them: the next gosec scan reports six.
	got := fx.mustApply(t, scan{findings: files(6)})
	if got.Held != 0 || got.Mitigated != 6 {
		t.Errorf("newer scan: %+v, want 6 mitigated", got)
	}
	if s := fx.heldStatus(t, held); s != "void" {
		t.Errorf("held_status = %q, want void", s)
	}
	var rows int
	if err := fx.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM held_mitigations WHERE scan_id = ? AND status = 'void'", held).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 12 {
		t.Errorf("void rows = %d, want 12", rows)
	}
	if n, err := fx.confirm(t, held, lead); err != nil || n != 0 {
		t.Errorf("ConfirmHeld() after void = %d, %v, want nothing", n, err)
	}
	if open := fx.open(t); open != 7 {
		t.Errorf("open occurrences = %d, want 7 (6 gosec, 1 semgrep)", open)
	}
}

// TestConfirmHeldChecksTheScope: confirming fails when the scan is not the last of
// a held scope any more, even if the rows were not voided (defense in depth).
func TestConfirmHeldChecksTheScope(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	lead := fx.lead(t)
	fx.mustApply(t, scan{findings: files(12)})
	fx.mustApply(t, scan{tools: []string{"gosec"}})
	held := fx.lastScan
	newer := fx.insertScan(t, fx.clock.Add(time.Hour), fx.main)
	if _, err := fx.db.ExecContext(t.Context(), "UPDATE scan_scopes SET last_scan_id = ?", newer); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.confirm(t, held, lead); !errors.Is(err, finding.ErrHeldSuperseded) {
		t.Errorf("ConfirmHeld() = %v, want ErrHeldSuperseded", err)
	}
	if open := fx.open(t); open != 12 {
		t.Errorf("open occurrences = %d, want 12", open)
	}
}
