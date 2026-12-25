//go:build integration

package finding_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TestRuleGroups covers the findings list grouped by tool and rule.
func TestRuleGroups(t *testing.T) {
	t.Parallel()
	fx := newFixture(t)
	ctx := t.Context()

	high := weakness("ZAP", "10038-1", "/b")
	high.Severity = severity.High
	fx.mustApply(t, scan{findings: []*parser.Finding{
		weakness("ZAP", "10038-1", "/a"), high, weakness("ZAP", "10020-1", "/a"),
	}})
	unrated := weakness("Semgrep", "go.lang.x", "/c")
	unrated.Severity = severity.Unknown
	fx.mustApply(t, scan{findings: []*parser.Finding{unrated}})

	type group struct {
		tool, rule string
		findings   int
		worst      severity.Level
	}
	product := []int64{fx.product.ID}
	groups := func(opts finding.ListOptions) []group {
		t.Helper()
		if opts.AssetID == 0 && opts.VersionID == 0 {
			opts.ProductIDs = product
		}
		res, err := fx.svc.RuleGroups(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		if res.Truncated {
			t.Errorf("truncated")
		}
		out := make([]group, len(res.Groups))
		for i, g := range res.Groups {
			if g.Assets != 1 || g.Title == "" || g.Kind != parser.KindWeakness {
				t.Errorf("group %+v", g)
			}
			out[i] = group{g.Tool, g.RuleID, g.Findings, g.Severity}
		}
		return out
	}

	// Unknown sorts first, like in the list; then the worst severity.
	want := []group{
		{"Semgrep", "go.lang.x", 1, severity.Unknown},
		{"ZAP", "10038-1", 2, severity.High},
		{"ZAP", "10020-1", 1, severity.Medium},
	}
	if got := groups(finding.ListOptions{}); !slices.Equal(got, want) {
		t.Errorf("groups = %v, want %v", got, want)
	}
	// The list's filters apply, and a tool filter keeps only that tool's groups.
	if got := groups(finding.ListOptions{Tools: []string{"ZAP"}, Severities: []severity.Level{severity.Medium}}); !slices.Equal(got,
		[]group{{"ZAP", "10020-1", 1, severity.Medium}, {"ZAP", "10038-1", 1, severity.Medium}}) {
		t.Errorf("filtered groups = %v", got)
	}

	// The rule filter lists a group's findings.
	page, err := fx.svc.List(ctx, finding.ListOptions{Rules: []string{"10038-1"}, Tools: []string{"ZAP"}, Limit: 10})
	if err != nil || len(page.Items) != 2 {
		t.Errorf("findings of the rule = %+v, %v", page.Items, err)
	}
	var ve *finding.ValidationError
	if _, err := fx.svc.RuleGroups(ctx, finding.ListOptions{ProductIDs: product, Rules: []string{""}}); !errors.As(err, &ve) || ve.Field != "rule" {
		t.Errorf("empty rule: %v", err)
	}
	// An asset or a version is one product's too.
	if got := groups(finding.ListOptions{AssetID: fx.asset.ID}); !slices.Equal(got, want) {
		t.Errorf("groups of the asset = %v", got)
	}
	if got := groups(finding.ListOptions{VersionID: fx.main}); !slices.Equal(got, want) {
		t.Errorf("groups of the version = %v", got)
	}
	// Grouping reads every matching finding: all products, a team or several products
	// are refused.
	for _, opts := range []finding.ListOptions{{}, {TeamIDs: []int64{fx.product.Team.ID}}, {ProductIDs: []int64{fx.product.ID, fx.product.ID + 1}}} {
		if _, err := fx.svc.RuleGroups(ctx, opts); !errors.As(err, &ve) || ve.Field != "product" {
			t.Errorf("groups of %+v: %v", opts, err)
		}
	}

	// Without finding.view the caller sees no groups.
	none := finding.NewService(finding.Options{DB: fx.db, Authorizer: permsOnly{}})
	if res, err := none.RuleGroups(ctx, finding.ListOptions{ProductIDs: product}); err != nil || len(res.Groups) != 0 {
		t.Errorf("groups without finding.view = %+v, %v", res, err)
	}
}
