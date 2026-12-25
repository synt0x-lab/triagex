//go:build integration

package assign_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// TestImportPerformance measures the cost of assignment rules on an import of
// 50,000 new findings (under 5% of the import with 500 rules). It runs
// only with TRIAGEX_PERF=1 and prints the processing times:
//
//	TRIAGEX_PERF=1 go test -tags integration -run TestImportPerformance -v -timeout 30m ./internal/assign/
func TestImportPerformance(t *testing.T) {
	if os.Getenv("TRIAGEX_PERF") != "1" {
		t.Skip("set TRIAGEX_PERF=1 to measure")
	}
	const findings = 50_000
	e := setup(t)
	paths := make([]string, findings)
	for i := range paths {
		paths[i] = fmt.Sprintf("src/area%d/module%d/file%d.go", i%50, i%997, i)
	}
	data := report(paths...)
	codeowners := []byte(codeownersLines(200))

	run := func(name string, rules []assign.RuleInput, owners []byte) time.Duration {
		t.Helper()
		product, err := e.catalog.CreateProduct(t.Context(), catalog.ProductInput{TeamID: e.product.Team.ID, Slug: name, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) > 0 {
			if _, err := e.assign.PutRules(e.actor, product.ID, rules); err != nil {
				t.Fatal(err)
			}
		}
		up, err := e.importer.PrepareUpload(e.actor, importer.UploadRequest{
			Product: name, Format: parser.FormatSARIF, Target: importer.Target{
				AssetType: catalog.AssetRepository, Asset: "https://github.com/acme/" + name,
			}, CloseMissing: new(true), Codeowners: owners,
		})
		if err != nil {
			t.Fatal(err)
		}
		scan, err := up.Store(e.actor, strings.NewReader(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		scan = e.waitLong(t, scan.ID)
		d := scan.FinishedAt.Sub(scan.StartedAt)
		assigned := 0
		if scan.Stats.Changes != nil {
			assigned = scan.Stats.Changes.Assigned
		}
		t.Logf("%-28s %8s  new %d, assigned %d", name, d.Round(time.Millisecond), scan.Stats.Changes.New, assigned)
		return d
	}
	none := make([]assign.RuleInput, 0, assign.MaxRules)
	all := make([]assign.RuleInput, 0, assign.MaxRules)
	for i := range assign.MaxRules {
		// Rules that match nothing: every finding is matched against all of them.
		none = append(none, assign.RuleInput{Pattern: fmt.Sprintf("/other%d/", i), AssigneeID: e.bob})
		// The last rule matches everything: all findings are assigned.
		pattern := fmt.Sprintf("*.ext%d", i)
		if i == assign.MaxRules-1 {
			pattern = "/src/"
		}
		all = append(all, assign.RuleInput{Pattern: pattern, AssigneeID: e.bob})
	}
	run("warmup", nil, nil)
	base := run("baseline", nil, nil)
	unmatched := run("500-rules-none-match", none, nil)
	assigned := run("500-rules-all-assigned", all, nil)
	co := run("codeowners-all-assigned", nil, codeowners)
	for _, c := range []struct {
		name string
		d    time.Duration
	}{{"no match", unmatched}, {"all assigned", assigned}, {"CODEOWNERS", co}} {
		t.Logf("%-14s %+6.1f%% of the baseline", c.name, 100*(float64(c.d)-float64(base))/float64(base))
	}
}

// codeownersLines returns n CODEOWNERS lines of directories that the measured
// findings do not have, and a last line that owns everything.
func codeownersLines(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "/other%d/ @bob\n", i)
	}
	b.WriteString("/src/ @alice\n")
	return b.String()
}

func (e *env) waitLong(t *testing.T, id int64) importer.Scan {
	t.Helper()
	deadline := time.Now().Add(20 * time.Minute)
	for {
		scan, err := e.importer.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		switch scan.Status {
		case importer.StatusSucceeded:
			return scan
		case importer.StatusFailed, importer.StatusSuperseded:
			t.Fatalf("scan %d %s: %s", id, scan.Status, scan.ErrorMessage)
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %d still %s", id, scan.Status)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
