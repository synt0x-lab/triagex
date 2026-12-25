//go:build integration

package importer_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// Reports with several scan targets.

// nessusHost is a host of a generated Nessus report: its name, whether the
// credentialed checks failed, and the plugin IDs and severities it reports.
type nessusHost struct {
	name     string
	noCreds  bool
	findings map[int]int
}

func nessusReport(hosts ...nessusHost) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><NessusClientData_v2><Report name="weekly">`)
	for _, h := range hosts {
		fmt.Fprintf(&b, `<ReportHost name=%q>`, h.name)
		if h.noCreds {
			b.WriteString(`<ReportItem port="0" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information">` +
				"<plugin_output>Nessus version : 10.8.3\nCredentialed checks : no\n</plugin_output></ReportItem>")
		}
		ids := make([]int, 0, len(h.findings))
		for id := range h.findings {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			fmt.Fprintf(&b, `<ReportItem port="443" protocol="tcp" severity="%d" pluginID="%d" pluginName="Plugin %d"><solution>Upgrade.</solution></ReportItem>`,
				h.findings[id], id, id)
		}
		b.WriteString(`</ReportHost>`)
	}
	b.WriteString(`</Report></NessusClientData_v2>`)
	return []byte(b.String())
}

var (
	hostA = nessusHost{name: "a.example.internal", noCreds: true, findings: map[int]int{100: 3, 101: 2}}
	hostB = nessusHost{name: "b.example.internal", findings: map[int]int{100: 4}}
)

// target returns the scan's target of the asset with this name.
func target(t *testing.T, s importer.Scan, asset string) importer.ScanTarget {
	t.Helper()
	for _, st := range s.Targets {
		if st.Asset.Name == asset {
			return st
		}
	}
	t.Fatalf("scan %d has no target %s: %+v", s.ID, asset, s.Targets)
	return importer.ScanTarget{}
}

func TestImportSeveralTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	ctx := t.Context()

	first := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(hostA, hostB)).ID)
	if first.Status != importer.StatusSucceeded || first.TargetCount != 2 || len(first.Targets) != 2 {
		t.Fatalf("scan = %+v", first)
	}
	// A scan of several targets has no single asset or version.
	if first.Asset.ID != 0 || first.Version.ID != 0 {
		t.Errorf("asset %+v, version %+v; want none", first.Asset, first.Version)
	}
	a, b := target(t, first, hostA.name), target(t, first, hostB.name)
	if a.Asset.Type != catalog.AssetHost || a.Status != importer.TargetApplied || a.Findings != 2 || a.Changes == nil || a.Changes.New != 2 {
		t.Errorf("target a = %+v", a)
	}
	if b.Status != importer.TargetApplied || b.Findings != 1 || b.Changes == nil || b.Changes.New != 1 {
		t.Errorf("target b = %+v", b)
	}
	if c := first.Stats.Changes; c == nil || c.New != 3 || first.Stats.Findings != 3 {
		t.Errorf("stats = %+v, changes %+v", first.Stats, first.Stats.Changes)
	}
	wantWarn := []importer.Warning{{Code: parser.WarnCredentialedChecksFailed, AssetType: catalog.AssetHost, Asset: hostA.name}}
	if !slices.Equal(first.Stats.Warnings, wantWarn) || first.Stats.Skipped[parser.SkipInformational] != 1 {
		t.Errorf("warnings %+v, skipped %v", first.Stats.Warnings, first.Stats.Skipped)
	}
	if got := e.findings(t, finding.ListOptions{AssetID: a.Asset.ID}); len(got) != 2 {
		t.Errorf("findings of a = %d, want 2", len(got))
	}
	// The scan is listed for each of its assets.
	for _, st := range []importer.ScanTarget{a, b} {
		page, err := e.svc.List(ctx, importer.ListOptions{AssetID: st.Asset.ID, VersionID: st.Version.ID})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != first.ID || page.Items[0].TargetCount != 2 {
			t.Errorf("scans of %s = %+v, %v", st.Asset.Name, page.Items, err)
		}
	}

	// Each target closes its own missing findings: 101 is gone from a only (whose
	// credentialed checks work now; a host without them is imported as partial).
	fixed := hostA
	fixed.noCreds, fixed.findings = false, map[int]int{100: 3}
	second := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(fixed, hostB)).ID)
	a2, b2 := target(t, second, hostA.name), target(t, second, hostB.name)
	if a2.Changes == nil || *a2.Changes != (finding.Counts{Unchanged: 1, Mitigated: 1}) {
		t.Errorf("target a = %+v", a2.Changes)
	}
	if b2.Changes == nil || *b2.Changes != (finding.Counts{Unchanged: 1}) {
		t.Errorf("target b = %+v", b2.Changes)
	}
	if a2.Asset.ID != a.Asset.ID || b2.Asset.ID != b.Asset.ID {
		t.Errorf("assets %d %d, want %d %d", a2.Asset.ID, b2.Asset.ID, a.Asset.ID, b.Asset.ID)
	}

	// The gate sums over the targets and reports each of them.
	svc := finding.NewService(finding.Options{DB: e.db, Authorizer: authz.System{}})
	rule, err := finding.ParseGateRule("active:high")
	if err != nil {
		t.Fatal(err)
	}
	g, err := svc.Gate(ctx, second.ID, []finding.GateRule{rule}, finding.GateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if g.Passed || g.Rules[0].Count != 2 || len(g.Rules[0].Findings) != 2 || len(g.Targets) != 2 || g.Version.ID != 0 {
		t.Errorf("gate = %+v", g)
	}
	if g.Rules[0].Findings[0].Severity != "critical" {
		t.Errorf("gate findings = %+v; want the critical one first", g.Rules[0].Findings)
	}
}

func TestImportNamedTargetOfSeveral(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	report := nessusReport(hostA, hostB)

	// The asset named on upload selects its findings; the other host's are skipped.
	named := importer.Target{AssetType: catalog.AssetHost, Asset: "B.example.internal"}
	scan := e.wait(t, e.uploadTo(t, named, parser.FormatNessus, report).ID)
	if scan.Status != importer.StatusSucceeded || scan.TargetCount != 1 || scan.Asset.Name != hostB.name {
		t.Fatalf("scan = %+v", scan)
	}
	if scan.Stats.Findings != 1 || scan.Stats.Skipped[parser.SkipOtherTarget] != 2 || scan.Stats.Changes.New != 1 {
		t.Errorf("stats = %+v", scan.Stats)
	}
	// The single target's scan names its asset and version as before.
	if scan.Version.ID == 0 || scan.Targets[0].Version.ID != scan.Version.ID {
		t.Errorf("version = %+v, targets %+v", scan.Version, scan.Targets)
	}

	missing := importer.Target{AssetType: catalog.AssetHost, Asset: "c.example.internal"}
	if s := e.wait(t, e.uploadTo(t, missing, parser.FormatNessus, report).ID); s.ErrorCode != importer.CodeTargetNotInReport {
		t.Errorf("asset not in the report: %+v", s)
	}
	// With one target, the named asset is used whatever the report says.
	single := e.wait(t, e.uploadTo(t, missing, parser.FormatNessus, nessusReport(hostA)).ID)
	if single.Status != importer.StatusSucceeded || single.Asset.Name != "c.example.internal" || single.Stats.Findings != 2 {
		t.Errorf("single target = %+v", single)
	}
}

func TestImportTooManyTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{MaxTargetsPerScan: 1})
	s := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(hostA, hostB)).ID)
	if s.Status != importer.StatusFailed || s.ErrorCode != importer.CodeTooManyTargets {
		t.Errorf("scan = %+v", s)
	}
	// Nothing was created.
	var assets int
	if err := e.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM assets").Scan(&assets); err != nil || assets != 0 {
		t.Errorf("assets = %d, %v", assets, err)
	}
}

// TestImportTargetSuperseded: an older report of two hosts is processed after a newer
// one of one host. It is superseded on that host and applied on the other.
func TestImportTargetSuperseded(t *testing.T) {
	t.Parallel()
	e := setupStopped(t, importer.Limits{})
	ctx := t.Context()
	emptyA := hostA
	emptyA.noCreds, emptyA.findings = false, nil
	older := e.upload(t, parser.FormatNessus, nessusReport(emptyA, hostB))
	newer := e.upload(t, parser.FormatNessus, nessusReport(hostA))
	if _, err := e.db.ExecContext(ctx, `UPDATE jobs o JOIN jobs n ON JSON_EXTRACT(n.payload, '$.scan_id') = ?
		SET o.run_at = n.run_at + INTERVAL 1 SECOND WHERE JSON_EXTRACT(o.payload, '$.scan_id') = ?`, newer.ID, older.ID); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	runner := jobs.NewRunner(jobs.NewQueue(e.db), jobs.Config{
		Workers: 1, PollInterval: 20 * time.Millisecond, Lease: time.Minute, Logger: logger,
	}, e.svc.JobHandlers())
	runner.Start(ctx)
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = runner.Stop(stopCtx)
	})

	if s := e.wait(t, newer.ID); s.Status != importer.StatusSucceeded {
		t.Fatalf("newer = %+v", s)
	}
	s := e.wait(t, older.ID)
	if s.Status != importer.StatusSucceeded || len(s.Targets) != 2 {
		t.Fatalf("older = %+v", s)
	}
	a, b := target(t, s, hostA.name), target(t, s, hostB.name)
	if a.Status != importer.TargetSuperseded || a.Changes != nil {
		t.Errorf("target a = %+v", a)
	}
	if b.Status != importer.TargetApplied || b.Changes == nil || b.Changes.New != 1 {
		t.Errorf("target b = %+v", b)
	}
	// The empty older report of a would have mitigated a's findings.
	if open := e.findings(t, finding.ListOptions{AssetID: a.Asset.ID, Status: finding.StatusOpen}); len(open) != 2 {
		t.Errorf("open findings of a = %d, want 2", len(open))
	}
	if s.Stats.Changes == nil || *s.Stats.Changes != (finding.Counts{New: 1}) {
		t.Errorf("changes = %+v", s.Stats.Changes)
	}
}

// TestImportHTTPMessages: a report with HTTP messages is sensitive.
func TestImportHTTPMessages(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	report, err := os.ReadFile(filepath.Join("parser", "burp", "testdata", "reports", "burp-1.6.05-bodgeit-defectdojo.xml"))
	if err != nil {
		t.Fatal(err)
	}
	s := e.wait(t, e.upload(t, parser.FormatBurpXML, report).ID)
	if s.Status != importer.StatusSucceeded || s.Asset.Type != catalog.AssetWebApplication || s.Stats.Findings == 0 {
		t.Fatalf("scan = %+v", s)
	}
	if containsSecrets(s) != "true" {
		t.Errorf("contains_secrets = %s, want true", containsSecrets(s))
	}
	// Locations carry the request line, not the message.
	fs := e.findings(t, finding.ListOptions{AssetID: s.Asset.ID})
	if len(fs) == 0 || fs[0].RuleID == "" {
		t.Errorf("findings = %+v", fs)
	}
}
