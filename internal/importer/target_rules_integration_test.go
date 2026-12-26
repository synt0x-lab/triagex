//go:build integration

package importer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Which targets of a report with several of them are imported, skipped or held.

// zapSite is a site of a generated ZAP JSON report with one medium alert per path.
type zapSite struct {
	origin string
	paths  []string
}

func zapReport(sites ...zapSite) []byte {
	type instance struct {
		URI    string `json:"uri"`
		Method string `json:"method"`
	}
	type alert struct {
		PluginID   string     `json:"pluginid"`
		Alert      string     `json:"alert"`
		RiskCode   string     `json:"riskcode"`
		Confidence string     `json:"confidence"`
		Instances  []instance `json:"instances"`
	}
	type site struct {
		Name   string  `json:"@name"`
		Alerts []alert `json:"alerts"`
	}
	report := struct {
		Version string `json:"@version"`
		Site    []site `json:"site"`
	}{Version: "2.17.1"}
	for _, s := range sites {
		out := site{Name: s.origin, Alerts: []alert{}}
		if len(s.paths) > 0 {
			a := alert{PluginID: "10020", Alert: "Missing Anti-clickjacking Header", RiskCode: "2", Confidence: "2"}
			for _, p := range s.paths {
				a.Instances = append(a.Instances, instance{URI: s.origin + p, Method: "GET"})
			}
			out.Alerts = append(out.Alerts, a)
		}
		report.Site = append(report.Site, out)
	}
	data, err := json.Marshal(report)
	if err != nil {
		panic(err)
	}
	return data
}

// assetCount counts the assets of the test product.
func (e *env) assetCount(t *testing.T) int {
	t.Helper()
	return e.count(t, "SELECT COUNT(*) FROM assets")
}

// gate evaluates rules against a scan.
func (e *env) gate(t *testing.T, scanID int64, rules ...string) finding.GateResult {
	t.Helper()
	parsed := make([]finding.GateRule, len(rules))
	for i, r := range rules {
		var err error
		if parsed[i], err = finding.ParseGateRule(r); err != nil {
			t.Fatal(err)
		}
	}
	svc := finding.NewService(finding.Options{DB: e.db, Authorizer: authz.System{}})
	g, err := svc.Gate(t.Context(), scanID, parsed, finding.GateOptions{})
	if err != nil {
		t.Fatalf("gate of scan %d: %v", scanID, err)
	}
	return g
}

// TestImportCleanTargets: a target without findings closes the findings of an
// existing asset and never creates one.
func TestImportCleanTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	hostC := nessusHost{name: "c.example.internal", findings: map[int]int{100: 3}}
	if s := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(hostC, hostB)).ID); s.TargetCount != 2 {
		t.Fatalf("first scan = %+v", s)
	}

	clean := hostC
	clean.findings = nil
	unknown := nessusHost{name: "d.example.internal"}
	s := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(clean, hostB, unknown)).ID)
	if s.Status != importer.StatusSucceeded || s.TargetCount != 2 {
		t.Fatalf("scan = %+v", s)
	}
	if c := target(t, s, hostC.name).Changes; c == nil || *c != (finding.Counts{Mitigated: 1}) {
		t.Errorf("clean host c: changes %+v, want one mitigated", c)
	}
	// The clean unknown host was not created and is not worth a warning.
	if n := e.assetCount(t); n != 2 {
		t.Errorf("assets = %d, want 2", n)
	}
	if len(s.Stats.Warnings) != 0 || s.Stats.UnknownTargets != 0 || s.Stats.Skipped[parser.SkipOtherTarget] != 0 {
		t.Errorf("stats = %+v", s.Stats)
	}

	// A report with a single clean target creates its asset as before: a clean first
	// scan no longer fails with no_asset.
	single := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(zapSite{origin: "https://shop.example"})).ID)
	if single.Status != importer.StatusSucceeded || single.Asset.Name != "https://shop.example" || single.Stats.Findings != 0 ||
		!single.Stats.AssetCreated {
		t.Errorf("single clean site = %+v", single)
	}
}

// TestImportDASTTargets: a DAST report with several targets imports existing assets
// only and warns about the others.
func TestImportDASTTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	if _, err := e.db.ExecContext(t.Context(), "INSERT INTO users (id, username, display_name) VALUES (1, 'lead', 'lead')"); err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 1, Username: "lead"})

	// A real ZAP report of a scanned site and a site without alerts: nothing exists
	// yet, so nothing is imported, and the scan passes finding rules.
	sample, err := os.ReadFile(filepath.Join("parser", "zap", "testdata", "reports", "zap-2.17.1-two-sites-one-clean.json"))
	if err != nil {
		t.Fatal(err)
	}
	first := e.wait(t, e.upload(t, parser.FormatZAPJSON, sample).ID)
	want := []importer.Warning{{Code: parser.WarnUnknownTarget, AssetType: catalog.AssetWebApplication, Asset: "http://triagex-zap-target"}}
	if first.Status != importer.StatusSucceeded || first.TargetCount != 0 || first.Stats.Findings != 0 ||
		first.Stats.UnknownTargets != 1 || !slices.Equal(first.Stats.Warnings, want) ||
		first.Stats.Skipped[parser.SkipOtherTarget] == 0 || first.Stats.Changes == nil || *first.Stats.Changes != (finding.Counts{}) {
		t.Fatalf("first scan = %+v, stats %+v", first, first.Stats)
	}
	if n := e.assetCount(t); n != 0 {
		t.Errorf("assets = %d, want 0", n)
	}
	if g := e.gate(t, first.ID, "new:info", "active:info"); !g.Passed || len(g.Targets) != 0 {
		t.Errorf("gate without targets = %+v", g)
	}
	if g := e.gate(t, first.ID, "new:info", "warnings"); g.Passed || g.Rules[1].Count != 1 || !g.Rules[0].Passed {
		t.Errorf("warnings gate = %+v", g.Rules)
	}

	// Naming the asset imports it; the clean site is another target.
	named := importer.Target{AssetType: catalog.AssetWebApplication, Asset: "http://triagex-zap-target"}
	second := e.wait(t, e.uploadTo(t, named, parser.FormatZAPJSON, sample).ID)
	if second.Status != importer.StatusSucceeded || second.Stats.Findings != first.Stats.Skipped[parser.SkipOtherTarget] ||
		!second.Stats.AssetCreated || len(second.Stats.Warnings) != 0 {
		t.Fatalf("named scan = %+v, stats %+v", second, second.Stats)
	}
	// From now on the report applies to the existing asset; the clean site stays unknown
	// without a warning.
	third := e.wait(t, e.upload(t, parser.FormatZAPJSON, sample).ID)
	if third.TargetCount != 1 || third.Stats.Changes.Unchanged != second.Stats.Changes.New || len(third.Stats.Warnings) != 0 {
		t.Errorf("third scan = %+v, stats %+v", third, third.Stats)
	}

	// Generated reports: the application exists, a CDN does not.
	app := zapSite{origin: "https://app.example", paths: []string{"/", "/login"}}
	cdn := zapSite{origin: "https://cdn.example", paths: []string{"/lib.js"}}
	if s := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(zapSite{origin: app.origin})).ID); !s.Stats.AssetCreated {
		t.Fatalf("single clean app = %+v", s.Stats)
	}
	s := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(app, cdn)).ID)
	if s.TargetCount != 1 || s.Asset.Name != app.origin || s.Stats.Changes.New != 2 || s.Stats.Skipped[parser.SkipOtherTarget] != 1 ||
		len(s.Stats.Warnings) != 1 || s.Stats.Warnings[0].Asset != cdn.origin {
		t.Errorf("app and cdn = %+v, stats %+v", s, s.Stats)
	}
	// The application was fixed: its findings close, the CDN still warns.
	fixed := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(zapSite{origin: app.origin}, cdn)).ID)
	if c := fixed.Stats.Changes; c == nil || *c != (finding.Counts{Mitigated: 2}) || fixed.Stats.UnknownTargets != 1 {
		t.Errorf("fixed app = %+v, changes %+v", fixed.Stats, fixed.Stats.Changes)
	}

	// An archived asset is how a team removes a third-party origin: it is skipped like
	// an unknown one instead of failing the scan.
	asset, err := e.catalog.CreateAsset(ctx, catalog.AssetInput{ProductID: e.product.ID, Type: catalog.AssetWebApplication, Identifier: cdn.origin})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.catalog.UpdateAsset(ctx, asset.ID, catalog.AssetPatch{Archived: new(true)}); err != nil {
		t.Fatal(err)
	}
	archived := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(app, cdn)).ID)
	if archived.Status != importer.StatusSucceeded || archived.TargetCount != 1 || archived.Stats.UnknownTargets != 1 {
		t.Errorf("archived cdn = %+v, stats %+v", archived, archived.Stats)
	}

	// At most 20 unknown targets are named, sorted; all are counted.
	sites := []zapSite{app}
	for i := range 25 {
		sites = append(sites, zapSite{origin: fmt.Sprintf("https://t%02d.example", i), paths: []string{"/"}})
	}
	many := e.wait(t, e.upload(t, parser.FormatZAPJSON, zapReport(sites...)).ID)
	if many.Stats.UnknownTargets != 25 || len(many.Stats.Warnings) != 20 || many.Stats.Warnings[0].Asset != "https://t00.example" ||
		many.Stats.Warnings[19].Asset != "https://t19.example" || many.Stats.Skipped[parser.SkipOtherTarget] != 25 {
		t.Errorf("many unknown targets: %+v", many.Stats)
	}
	if g := e.gate(t, many.ID, "warnings"); g.Passed || g.Rules[0].Count != 25 {
		t.Errorf("warnings gate = %+v", g.Rules)
	}
}

// TestImportPartialTargets: a host whose credentialed checks failed mitigates
// nothing.
func TestImportPartialTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	first := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(hostA, hostB)).ID)
	if a, b := target(t, first, hostA.name), target(t, first, hostB.name); !a.Partial || b.Partial {
		t.Errorf("partial: a %v, b %v", a.Partial, b.Partial)
	}

	// Plugin 101 is gone from a and 100 from b: only b closes it.
	lessA, emptyB := hostA, hostB
	lessA.findings, emptyB.findings = map[int]int{100: 3}, nil
	s := e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(lessA, emptyB)).ID)
	a, b := target(t, s, hostA.name), target(t, s, hostB.name)
	if !a.Partial || a.Changes == nil || *a.Changes != (finding.Counts{Unchanged: 1}) {
		t.Errorf("target a = %+v, changes %+v", a, a.Changes)
	}
	if b.Partial || b.Changes == nil || *b.Changes != (finding.Counts{Mitigated: 1}) {
		t.Errorf("target b = %+v, changes %+v", b, b.Changes)
	}
	if open := e.findings(t, finding.ListOptions{AssetID: a.Asset.ID, Status: finding.StatusOpen}); len(open) != 2 {
		t.Errorf("open findings of a = %d, want 2", len(open))
	}
	// The warning does not fail finding rules; the warnings rule fails on it.
	if g := e.gate(t, s.ID, "new:info"); !g.Passed {
		t.Errorf("new:info gate = %+v", g.Rules)
	}
	if g := e.gate(t, s.ID, "warnings"); g.Passed || g.Rules[0].Count != 1 || g.Rules[0].Rule.String() != "warnings" {
		t.Errorf("warnings gate = %+v", g.Rules)
	}

	// Once the login works again, a's missing finding closes.
	fixedA := lessA
	fixedA.noCreds = false
	s = e.wait(t, e.upload(t, parser.FormatNessus, nessusReport(fixedA, emptyB)).ID)
	if a := target(t, s, hostA.name); a.Partial || a.Changes == nil || a.Changes.Mitigated != 1 {
		t.Errorf("target a with credentials = %+v, changes %+v", a, a.Changes)
	}
}

// TestHeldAcrossTargets: the mitigation hold of a scan with several targets is per
// target, its confirmation locks and mitigates every held target and only those, and
// newer scans void it per target.
func TestHeldAcrossTargets(t *testing.T) {
	t.Parallel()
	e := setup(t, importer.Limits{})
	if _, err := e.db.ExecContext(t.Context(), "INSERT INTO users (id, username, display_name) VALUES (1, 'lead', 'lead')"); err != nil {
		t.Fatal(err)
	}
	lead := auth.WithPrincipal(t.Context(), auth.Principal{UserID: 1, Username: "lead"})
	plugins := func(from, n int) map[int]int {
		m := map[int]int{}
		for i := range n {
			m[from+i] = 2
		}
		return m
	}
	full := []nessusHost{
		{name: "a.example.internal", findings: plugins(200, 12)},
		{name: "b.example.internal", findings: plugins(300, 12)},
		{name: "c.example.internal", findings: plugins(400, 12)},
	}
	report := nessusReport
	emptied := func(h nessusHost) nessusHost { h.findings = nil; return h }
	open := func(asset int64) int {
		t.Helper()
		return len(e.findings(t, finding.ListOptions{AssetID: asset, Status: finding.StatusOpen}))
	}
	first := e.wait(t, e.upload(t, parser.FormatNessus, report(full...)).ID)
	if first.TargetCount != 3 {
		t.Fatalf("first scan = %+v", first)
	}
	a, b, c := target(t, first, full[0].name).Asset.ID, target(t, first, full[1].name).Asset.ID, target(t, first, full[2].name).Asset.ID

	// a and b are emptied (held: 12 of 12), c loses one finding (mitigated).
	cLess := full[2]
	cLess.findings = plugins(400, 11)
	held := e.wait(t, e.upload(t, parser.FormatNessus, report(emptied(full[0]), emptied(full[1]), cLess)).ID)
	if held.Held == nil || held.Held.Status != finding.HeldPending || held.Held.Count != 24 {
		t.Fatalf("held scan = %+v", held.Held)
	}
	for name, want := range map[string]finding.Counts{
		full[0].name: {Held: 12}, full[1].name: {Held: 12}, full[2].name: {Unchanged: 11, Mitigated: 1},
	} {
		if got := target(t, held, name).Changes; got == nil || *got != want {
			t.Errorf("target %s: changes %+v, want %+v", name, got, want)
		}
	}
	if g := e.gate(t, held.ID, "new:critical"); g.Passed || g.Held == nil {
		t.Errorf("gate of a held scan = %+v", g)
	}
	if open(a) != 12 || open(b) != 12 || open(c) != 11 {
		t.Errorf("open: a %d, b %d, c %d", open(a), open(b), open(c))
	}

	// The confirmation waits for an import of any held asset, the last one included.
	locker, err := database.NewLocker(t.Context(), e.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := locker.Lock(t.Context(), "import/asset/"+strconv.FormatInt(max(a, b), 10), time.Second); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(lead, 2*time.Second)
	_, err = e.svc.ConfirmHeld(short, held.ID)
	cancel()
	if err == nil {
		t.Fatal("confirmation succeeded while an import of a held asset was running")
	}
	if err := locker.Close(); err != nil {
		t.Fatal(err)
	}

	// A newer scan of c only does not touch the hold; one of a voids a's part.
	if s := e.wait(t, e.upload(t, parser.FormatNessus, report(cLess)).ID); s.Status != importer.StatusSucceeded {
		t.Fatalf("scan of c = %+v", s)
	}
	if s, err := e.svc.Get(t.Context(), held.ID); err != nil || s.Held.Status != finding.HeldPending {
		t.Fatalf("hold after a scan of c = %+v, %v", s.Held, err)
	}
	if s := e.wait(t, e.upload(t, parser.FormatNessus, report(full[0])).ID); s.Status != importer.StatusSucceeded {
		t.Fatalf("scan of a = %+v", s)
	}
	if s, err := e.svc.Get(t.Context(), held.ID); err != nil || s.Held.Status != finding.HeldPending {
		t.Fatalf("hold after a scan of a = %+v, %v; want still held for b", s.Held, err)
	}

	// Confirming mitigates what is still held: b's findings, not a's.
	confirmed, err := e.svc.ConfirmHeld(lead, held.ID)
	if err != nil || confirmed.Held.Status != finding.HeldConfirmed {
		t.Fatalf("confirm = %+v, %v", confirmed.Held, err)
	}
	if open(a) != 12 || open(b) != 0 || open(c) != 11 {
		t.Errorf("open after confirmation: a %d, b %d, c %d", open(a), open(b), open(c))
	}
	if g := e.gate(t, held.ID, "new:critical"); !g.Passed {
		t.Errorf("gate of a confirmed scan = %+v", g)
	}

	// Discarding mitigates nothing, and a newer scan of the held host voids the hold.
	discard := e.wait(t, e.upload(t, parser.FormatNessus, report(emptied(full[0]), cLess)).ID)
	if discard.Held == nil || discard.Held.Count != 12 {
		t.Fatalf("second held scan = %+v", discard.Held)
	}
	if s, err := e.svc.DiscardHeld(lead, discard.ID); err != nil || s.Held.Status != finding.HeldDiscarded || open(a) != 12 {
		t.Errorf("discard = %+v, %v; open a %d", s.Held, err, open(a))
	}
	void := e.wait(t, e.upload(t, parser.FormatNessus, report(emptied(full[0]), cLess)).ID)
	if void.Held == nil || void.Held.Status != finding.HeldPending {
		t.Fatalf("third held scan = %+v", void.Held)
	}
	e.wait(t, e.upload(t, parser.FormatNessus, report(full[0])).ID)
	s, err := e.svc.Get(t.Context(), void.ID)
	if err != nil || s.Held.Status != finding.HeldVoid {
		t.Errorf("hold after a newer scan of a = %+v, %v", s.Held, err)
	}
	if _, err := e.svc.ConfirmHeld(lead, void.ID); !errors.As(err, new(*importer.ConflictError)) {
		t.Errorf("confirming a void hold: %v", err)
	}
}
