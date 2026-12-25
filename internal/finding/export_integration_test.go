//go:build integration

package finding_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// exportAll reads an export to the end and closes it.
func exportAll(ctx context.Context, t *testing.T, exp *finding.Export) []finding.ExportRow {
	t.Helper()
	defer exp.Close()
	var out []finding.ExportRow
	for range 1000 {
		batch, err := exp.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(batch) == 0 {
			return out
		}
		out = append(out, batch...)
	}
	t.Fatal("export does not end")
	return nil
}

func exportIDs(rows []finding.ExportRow) []int64 {
	out := make([]int64, len(rows))
	for i := range rows {
		out[i] = rows[i].ID
	}
	return out
}

// newExportFixture: findings of team A's product in main and dev; xz and lodash
// open, a weakness mitigated in main.
func newExportFixture(t *testing.T) (*sharedFilterFixture, map[string]int64) {
	t.Helper()
	sf := newSharedFilterFixture(t)
	xz := fixVuln("Trivy", "CVE-2024-3094", "pkg:deb/debian/xz-utils@5.6.0", "5.6.0", severity.Critical, parser.FixAvailable, "5.6.1")
	lodash := fixVuln("Trivy", "CVE-2021-23337", "pkg:npm/lodash@4.17.20", "4.17.20", severity.High, parser.FixAvailable, "4.17.21")
	weak := weakness("gosec", "G101", "a.go")
	sf.mustApply(t, scan{findings: []*parser.Finding{xz, lodash}})
	sf.mustApply(t, scan{findings: []*parser.Finding{weak}})
	devLodash := fixVuln("Trivy", "CVE-2021-23337", "pkg:npm/lodash@4.17.19", "4.17.19", severity.High, parser.FixAvailable, "4.17.21")
	sf.mustApply(t, scan{version: sf.dev, findings: []*parser.Finding{devLodash}})
	sf.mustApply(t, scan{tools: []string{"gosec"}}) // mitigates the weakness in main

	byTitle := map[string]int64{}
	page, err := sf.svc.List(as(t.Context(), sf.lead), finding.ListOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for i := range page.Items {
		byTitle[page.Items[i].Title] = page.Items[i].ID
	}
	if len(byTitle) != 3 {
		t.Fatalf("fixture findings = %v", byTitle)
	}
	return sf, byTitle
}

func TestExport(t *testing.T) {
	t.Parallel()
	sf, ids := newExportFixture(t)
	ctx := as(t.Context(), sf.owner)
	finding.SetExportBatchSize(sf.svc, 2) // several batches

	exp, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV})
	if err != nil {
		t.Fatal(err)
	}
	if exp.Rows() != 3 {
		t.Errorf("Rows() = %d, want 3", exp.Rows())
	}
	rows := exportAll(ctx, t, exp)
	// The list's default sort: the most severe first.
	want := []int64{ids["CVE-2024-3094"], ids["CVE-2021-23337"], ids["G101 in a.go"]}
	if !slices.Equal(exportIDs(rows), want) {
		t.Fatalf("exported %v, want %v", exportIDs(rows), want)
	}
	byID := map[int64]*finding.ExportRow{}
	for i := range rows {
		byID[rows[i].ID] = &rows[i]
	}
	lodash, weak := byID[ids["CVE-2021-23337"]], byID[ids["G101 in a.go"]]
	if !slices.Equal(lodash.Tools, []string{"Trivy"}) || !slices.Equal(lodash.InstalledVersions, []string{"4.17.19", "4.17.20"}) {
		t.Errorf("lodash tools %v, installed %v", lodash.Tools, lodash.InstalledVersions)
	}
	if lodash.Version.ID != 0 || !lodash.MitigatedAt.IsZero() || lodash.Product.Name != "App" {
		t.Errorf("lodash = %+v", lodash)
	}
	if weak.Status != finding.StatusMitigated || weak.MitigatedAt.IsZero() || len(weak.InstalledVersions) != 0 {
		t.Errorf("mitigated weakness: status %s, mitigated at %v, installed %v", weak.Status, weak.MitigatedAt, weak.InstalledVersions)
	}

	// A version: its installed versions and name; the list's filters and sort apply.
	exp, err = sf.svc.Export(ctx, finding.ExportOptions{
		Format: finding.ExportJSON, ListOptions: finding.ListOptions{VersionID: sf.dev, Sort: finding.Sort{Key: finding.SortID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rows = exportAll(ctx, t, exp)
	if len(rows) != 1 || rows[0].Version.Name != "dev" || !slices.Equal(rows[0].InstalledVersions, []string{"4.17.19"}) {
		t.Errorf("dev export = %+v", rows)
	}
	exp, err = sf.svc.Export(ctx, finding.ExportOptions{
		Format: finding.ExportCSV, ListOptions: finding.ListOptions{Severities: []severity.Level{severity.Critical}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rows := exportAll(ctx, t, exp); !slices.Equal(exportIDs(rows), []int64{ids["CVE-2024-3094"]}) {
		t.Errorf("critical export = %v", exportIDs(rows))
	}

	// Every export is audited with its format, filters and rows.
	entries, err := audit.List(t.Context(), sf.db, audit.Filter{Category: "finding", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("audit events = %d, want 3", len(entries))
	}
	e := entries[0] // newest first
	var details struct {
		Format string         `json:"format"`
		Rows   int            `json:"rows"`
		Sort   string         `json:"sort"`
		Filter map[string]any `json:"filter"`
	}
	if err := json.Unmarshal(e.Details, &details); err != nil {
		t.Fatal(err)
	}
	if e.Action != audit.ActionFindingExport || e.ActorUserID != sf.owner || details.Format != "csv" || details.Rows != 1 ||
		details.Sort != "-risk" || len(details.Filter) != 1 || details.Filter["severity"] == nil {
		t.Errorf("audit event %+v, details %+v", e, details)
	}
}

func TestExportPermission(t *testing.T) {
	t.Parallel()
	sf, _ := newExportFixture(t)
	count := func(user int64) (int, error) {
		ctx := as(t.Context(), user)
		exp, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV})
		if err != nil {
			return 0, err
		}
		return len(exportAll(ctx, t, exp)), nil
	}
	// The roles of roles.md's "Generate / export reports", in their scope only.
	for name, user := range map[string]int64{
		"lead": sf.lead, "global analyst": sf.globalAnalyst, "auditor": sf.auditor, "owner": sf.owner,
		"champion": sf.champion, "product champion": sf.productChampion, "product analyst": sf.productAnalyst,
	} {
		if n, err := count(user); err != nil || n != 3 {
			t.Errorf("%s exports %d, %v; want 3", name, n, err)
		}
	}
	if n, err := count(sf.ownerB); err != nil || n != 0 {
		t.Errorf("owner of team B exports %d, %v; want 0", n, err)
	}
	for name, user := range map[string]int64{"member": sf.member, "product viewer": sf.productViewer, "nobody": sf.nobody} {
		if _, err := count(user); !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("%s: %v, want ErrForbidden", name, err)
		}
	}
	if _, err := sf.svc.Export(t.Context(), finding.ExportOptions{Format: finding.ExportCSV}); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("without a caller: %v, want ErrUnauthenticated", err)
	}
}

// TestExportScopeOfThePermission: a person who views a team's findings but exports
// only another's exports nothing of the first.
func TestExportScopeOfThePermission(t *testing.T) {
	t.Parallel()
	sf, _ := newExportFixture(t)
	user := sf.user(t, "both")
	roles := roleSource{user: {
		{Role: authz.RoleTeamMember, Scope: authz.TeamScope(sf.teamA)},
		{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(sf.teamB)},
	}}
	svc := finding.NewService(finding.Options{DB: sf.db, Authorizer: authz.NewRBAC(roles)})
	ctx := as(t.Context(), user)
	page, err := svc.List(ctx, finding.ListOptions{})
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("the member lists %d, %v", len(page.Items), err)
	}
	exp, err := svc.Export(ctx, finding.ExportOptions{Format: finding.ExportJSON, ListOptions: finding.ListOptions{ProductIDs: []int64{sf.productA}}})
	if err != nil {
		t.Fatal(err)
	}
	if rows := exportAll(ctx, t, exp); len(rows) != 0 || exp.Rows() != 0 {
		t.Errorf("exported %d rows of a team the person only views", len(rows))
	}
}

func TestExportLimits(t *testing.T) {
	t.Parallel()
	sf, _ := newExportFixture(t)
	ctx := as(t.Context(), sf.lead)

	small := finding.NewService(finding.Options{DB: sf.db, Authorizer: authz.System{}, ExportMaxRows: 2})
	var tl *finding.ExportTooLargeError
	if _, err := small.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV}); !errors.As(err, &tl) || tl.MaxRows != 2 {
		t.Errorf("3 rows with a limit of 2: %v", err)
	}
	exp, err := small.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV, ListOptions: finding.ListOptions{Status: finding.StatusOpen}})
	if err != nil {
		t.Fatalf("2 rows with a limit of 2: %v", err)
	}
	exp.Close()

	// One export per person at a time; a closed one frees the slot.
	first, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportJSON}); !errors.Is(err, finding.ErrExportBusy) {
		t.Errorf("second export at once: %v, want ErrExportBusy", err)
	}
	other, err := sf.svc.Export(as(t.Context(), sf.auditor), finding.ExportOptions{Format: finding.ExportJSON})
	if err != nil {
		t.Errorf("another person's export: %v", err)
	} else {
		other.Close()
	}
	first.Close()
	first.Close() // idempotent
	again, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV})
	if err != nil {
		t.Fatalf("export after closing: %v", err)
	}
	again.Close()

	// Refused exports and invalid input are not audited.
	var ve *finding.ValidationError
	if _, err := sf.svc.Export(ctx, finding.ExportOptions{Format: "xlsx"}); !errors.As(err, &ve) || ve.Field != "output" {
		t.Errorf("unknown format: %v", err)
	}
	entries, err := audit.List(t.Context(), sf.db, audit.Filter{Category: "finding", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Errorf("audit events = %d, want 4 (the exports that started)", len(entries))
	}
}

// TestExportReadView: findings that change during an export neither repeat nor go
// missing, and new ones do not appear: every batch reads the view of the count.
func TestExportReadView(t *testing.T) {
	t.Parallel()
	sf, ids := newExportFixture(t)
	ctx := as(t.Context(), sf.lead)
	finding.SetExportBatchSize(sf.svc, 1)
	exp, err := sf.svc.Export(ctx, finding.ExportOptions{Format: finding.ExportCSV})
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()
	first, err := exp.Next(ctx)
	if err != nil || len(first) != 1 || first[0].ID != ids["CVE-2024-3094"] {
		t.Fatalf("first batch = %v, %v", exportIDs(first), err)
	}

	// Meanwhile: a new high finding, which sorts after the first batch, and lodash (not
	// exported yet) drops to low.
	sf.mustApply(t, scan{findings: []*parser.Finding{vuln("Trivy", "CVE-2026-0001", "pkg:npm/new@1.0.0", severity.High)}, partial: true})
	lodash := sf.get(t, ids["CVE-2021-23337"])
	if _, err := sf.tsvc.SetSeverityOverride(as(t.Context(), sf.alice), lodash.ID, severity.Low, "test", lodash.TriageRevision); err != nil {
		t.Fatal(err)
	}

	rows := slices.Concat(first, exportAll(ctx, t, exp))
	want := []int64{ids["CVE-2024-3094"], ids["CVE-2021-23337"], ids["G101 in a.go"]}
	if !slices.Equal(exportIDs(rows), want) {
		t.Errorf("exported %v, want the view of the start %v", exportIDs(rows), want)
	}
	if exp.Rows() != 3 {
		t.Errorf("Rows() = %d", exp.Rows())
	}
}
