package finding

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// listNow is the time of the list queries built by tests.
var listNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// bySeverity is the sort of the shapes that are not about the sort: the default
// before the risk score, which joins nothing.
var bySeverity = Sort{Key: SortSeverity, Desc: true}

func TestParseSort(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]Sort{
		"":            DefaultSort,
		"severity":    {Key: SortSeverity},
		"-severity":   {Key: SortSeverity, Desc: true},
		"-last_seen":  {Key: SortLastSeen, Desc: true},
		"first_seen":  {Key: SortFirstSeen},
		"id":          {Key: SortID},
		"-id":         {Key: SortID, Desc: true},
		"-first_seen": {Key: SortFirstSeen, Desc: true},
		"due":         {Key: SortDue},
		"-risk":       {Key: SortRisk, Desc: true},
	} {
		got, err := ParseSort(in)
		if err != nil || got != want {
			t.Errorf("ParseSort(%q) = %+v, %v, want %+v", in, got, err, want)
		}
		if in != "" && got.String() != in {
			t.Errorf("ParseSort(%q).String() = %q", in, got.String())
		}
	}
	var ve *ValidationError
	for _, in := range []string{"title", "--id", "f.id", "severity; DROP TABLE findings"} {
		if _, err := ParseSort(in); !errors.As(err, &ve) {
			t.Errorf("ParseSort(%q) error = %v, want a validation error", in, err)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	t.Parallel()
	// Must match the generated column findings.severity_rank (TestGeneratedColumns).
	want := map[severity.Level]int{
		severity.Critical: 5, severity.High: 4, severity.Medium: 3, severity.Low: 2, severity.Info: 1, severity.Unknown: 0,
	}
	for l, rank := range want {
		if got := severityRank(l); got != rank {
			t.Errorf("severityRank(%s) = %d, want %d", l, got, rank)
		}
	}
	if len(want) != len(severity.Levels) {
		t.Errorf("severity levels changed: %v", severity.Levels)
	}
}

func TestParseSearch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in     string
		kind   searchKind
		values []string
	}{
		{"CVE-2024-3094", searchVulnerability, []string{"CVE-2024-3094"}},
		{" cve-2024-3094 ", searchVulnerability, []string{"cve-2024-3094", "CVE-2024-3094"}},
		{"GHSA-29mw-wpgm-hmr9", searchVulnerability, []string{"GHSA-29mw-wpgm-hmr9"}},
		{"ghsa-29MW-wpgm-hmr9", searchVulnerability, []string{"ghsa-29MW-wpgm-hmr9", "GHSA-29mw-wpgm-hmr9"}},
		{"GO-2024-2687", searchVulnerability, []string{"GO-2024-2687"}},
		{"pkg:npm/lodash", searchPackage, []string{"pkg:npm/lodash"}},
		{"PKG:npm/lodash@4.17.20?arch=x#sub", searchPackage, []string{"pkg:npm/lodash"}},
		{"openssl buffer overflow", searchTitle, []string{"openssl", "buffer", "overflow"}},
		// No digit: words, not an ID. Stopwords, short words and repeats are dropped.
		{"log4j-core", searchTitle, []string{"log4j", "core"}},
		{"the SQL in a query of the SQL", searchTitle, []string{"sql", "query"}},
		{`+evil* -"x" (y) ~z @a`, searchTitle, []string{"evil"}},
		{"Größe überlauf", searchTitle, []string{"größe", "überlauf"}},
	}
	for _, tt := range tests {
		got, ok := parseSearch(tt.in)
		if !ok || got.kind != tt.kind || !slices.Equal(got.values, tt.values) {
			t.Errorf("parseSearch(%q) = %+v, %v, want %d %q", tt.in, got, ok, tt.kind, tt.values)
		}
	}
	for _, in := range []string{"", "   ", "a b", "of the", "--", "an to"} {
		if got, ok := parseSearch(in); ok {
			t.Errorf("parseSearch(%q) = %+v, want nothing searchable", in, got)
		}
	}
	many, _ := parseSearch(strings.Repeat("word ", 3) + "alpha beta gamma delta epsilon zeta eta theta iota kappa")
	if len(many.values) != maxSearchWords {
		t.Errorf("words = %q, want at most %d", many.values, maxSearchWords)
	}
	if got := (search{kind: searchTitle, values: []string{"open", "ssl"}}).booleanQuery(); got != "+open* +ssl*" {
		t.Errorf("booleanQuery() = %q", got)
	}
}

func TestBuildListShapes(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	tests := []struct {
		name     string
		opts     ListOptions
		assets   *assetFilter
		all      bool
		products []int64
		srch     search
		after    *listKey
		contains []string
		absent   []string
		args     []any
	}{
		{
			name: "global default", opts: ListOptions{Sort: bySeverity}, all: true,
			contains: []string{"FROM findings f\n", "ORDER BY f.severity_rank DESC, f.id DESC\n      LIMIT ?) l", "JOIN assets a ON a.id = l.asset_id", "ORDER BY l.severity_rank DESC, l.id DESC"},
			absent:   []string{"\n      WHERE", "product_id IN", "FROM occurrences o\n", "FORCE INDEX", "assignee_id ="},
			args:     []any{51},
		},
		{
			name: "one product, open, severities", products: []int64{7},
			opts:     ListOptions{Sort: Sort{Key: SortLastSeen}, Status: StatusOpen, Severities: []severity.Level{severity.Critical, severity.High}},
			contains: []string{"f.open_count > 0", "f.product_id = ?", "f.severity_rank IN (?,?)", "ORDER BY f.last_seen_at ASC, f.id ASC"},
			args:     []any{int64(7), 5, 4, 51},
		},
		{
			name: "version filter", products: []int64{1, 2},
			opts:     ListOptions{Sort: bySeverity, VersionID: 9, Status: StatusMitigated, Kinds: []parser.Kind{parser.KindSecret}},
			contains: []string{"FROM occurrences o\n               JOIN findings f", "o.version_id = ?", "o.status = ?", "f.product_id IN (?,?)", "f.kind = ?"},
			absent:   []string{"open_count >", "open_count ="},
			args:     []any{int64(9), "mitigated", int64(1), int64(2), "secret", 51},
		},
		{
			name: "fix state and package", products: []int64{3},
			opts:     ListOptions{Sort: bySeverity, FixStates: []parser.FixState{parser.FixAvailable, parser.FixNone}, Package: "pkg:npm/lodash"},
			contains: []string{"f.fix_state IN (?,?)", "f.package = ?", "f.triage_state, f.fix_state, f.mitigated_at AS mitigated\n      FROM findings f", "l.fix_state"},
			absent:   []string{"o.fix_state"},
			args:     []any{"available", "none", int64(3), "pkg:npm/lodash", 51},
		},
		{
			name: "fix state in a version", products: []int64{3},
			opts:     ListOptions{Sort: bySeverity, VersionID: 9, FixStates: []parser.FixState{parser.FixUnknown}},
			contains: []string{"o.status, o.triage_state, o.fix_state, o.mitigated_at AS mitigated\n", "o.fix_state = ?"},
			absent:   []string{"f.fix_state ="},
			args:     []any{int64(9), "unknown", int64(3), 51},
		},
		{
			name: "triage and assignee", products: []int64{4},
			opts: ListOptions{
				Sort: bySeverity, Active: true, Triage: []TriageState{TriageFalsePositive, TriageRiskAccepted},
				AssigneeID: 12,
			},
			contains: []string{
				"(f.active_count > 0 OR EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM occurrences ot WHERE ot.finding_id = f.id AND ot.triage_state IN (?,?)))",
				"FROM findings f FORCE INDEX (ix_findings_assignee)", "f.assignee_id = ?", "LEFT JOIN users u ON u.id = l.assignee_id",
				"EXISTS (SELECT 1 FROM occurrences om WHERE om.finding_id = l.id AND om.triage_state <> l.triage_state)",
			},
			args: []any{int64(4), "false_positive", "risk_accepted", int64(12), 51},
		},
		{
			name: "triage in a version, unassigned", all: true,
			opts:     ListOptions{Sort: bySeverity, VersionID: 3, Active: true, Triage: []TriageState{TriageConfirmed}, Unassigned: true},
			contains: []string{"((o.status = 'open' AND o.triage_state IN ('new', 'confirmed')) OR o.triage_state = ?)", "f.assignee_id IS NULL", "FALSE"},
			absent:   []string{"active_count >", "om.triage_state"},
			args:     []any{int64(3), "confirmed", 51},
		},
		{
			name: "sources and search", all: true,
			opts:     ListOptions{Sort: bySeverity, Tools: []string{"Trivy"}, Formats: []parser.Format{parser.FormatTrivy}},
			srch:     search{kind: searchTitle, values: []string{"openssl"}},
			contains: []string{"EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM finding_sources fs WHERE fs.finding_id = f.id AND fs.tool = ? AND fs.format = ?)", "MATCH (f.title) AGAINST (? IN BOOLEAN MODE)"},
			args:     []any{"Trivy", "trivy", "+openssl*", 51},
		},
		{
			name: "package search", all: true, opts: ListOptions{Sort: bySeverity},
			srch:     search{kind: searchPackage, values: []string{"pkg:npm/a_b"}},
			contains: []string{"f.package LIKE ?"},
			args:     []any{`pkg:npm/a\_b%`, 51},
		},
		{
			name: "keyset on severity", all: true, opts: ListOptions{Sort: bySeverity},
			after:    &listKey{S: "-severity", R: 3, I: 100},
			contains: []string{"(f.severity_rank < ? OR (f.severity_rank = ? AND f.id < ?))"},
			args:     []any{3, 3, int64(100), 51},
		},
		{
			name: "keyset on time ascending", all: true, opts: ListOptions{Sort: Sort{Key: SortFirstSeen}},
			after:    &listKey{S: "first_seen", T: at, I: 5},
			contains: []string{"(f.first_seen_at > ? OR (f.first_seen_at = ? AND f.id > ?))"},
			args:     []any{at, at, int64(5), 51},
		},
		{
			name: "products by id", products: []int64{3}, opts: ListOptions{Sort: Sort{Key: SortID}},
			contains: []string{"FROM findings f FORCE INDEX (ix_findings_product_id)", "ORDER BY f.id ASC\n", "ORDER BY l.id ASC"},
		},
		{
			name: "keyset on id", all: true, opts: ListOptions{Sort: Sort{Key: SortID, Desc: true}},
			after:    &listKey{S: "-id", I: 5},
			contains: []string{"WHERE f.id < ?", "ORDER BY f.id DESC"},
			absent:   []string{"f.id DESC, f.id"},
			args:     []any{int64(5), 51},
		},
		{
			name: "SLA statuses", products: []int64{2},
			opts: ListOptions{Sort: bySeverity, SLA: []sla.Status{sla.StatusOverdue, sla.StatusDueSoon, sla.StatusOnTrack, sla.StatusNone}},
			contains: []string{
				"((f.counted_active_count > 0 AND f.sla_due_at <= ?) OR " +
					"(f.counted_active_count > 0 AND f.sla_due_at > ? AND f.sla_due_at < ? + INTERVAL f.sla_warning_days DAY) OR " +
					"(f.counted_active_count > 0 AND f.sla_due_at >= ? + INTERVAL f.sla_warning_days DAY) OR " +
					"(f.counted_active_count = 0 OR f.sla_due_at IS NULL))",
			},
			args: []any{int64(2), listNow, listNow, listNow, listNow, 51},
		},
		{
			name: "asset attributes and tags", products: []int64{4},
			opts: ListOptions{Sort: bySeverity},
			assets: &assetFilter{
				environments: []string{"production"}, exposures: []string{"internet_facing", "internal"},
				tagIDs: []int64{7, 8}, taggedProducts: []int64{4},
			},
			contains: []string{
				"EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM assets fa WHERE fa.id = f.asset_id AND fa.environment = ? " +
					"AND fa.exposure IN (?,?) AND (fa.product_id = ? OR " +
					"EXISTS (SELECT 1 FROM asset_tags fat WHERE fat.asset_id = fa.id AND fat.tag_id IN (?,?))))",
			},
			args: []any{int64(4), "production", "internet_facing", "internal", int64(4), int64(7), int64(8), 51},
		},
		{
			name: "asset tags only", products: []int64{4},
			opts:     ListOptions{Sort: bySeverity},
			assets:   &assetFilter{tagIDs: []int64{7}},
			contains: []string{"FROM assets fa WHERE fa.id = f.asset_id AND EXISTS (SELECT 1 FROM asset_tags fat WHERE fat.asset_id = fa.id AND fat.tag_id = ?))"},
			absent:   []string{"fa.product_id", "fa.environment"},
			args:     []any{int64(4), int64(7), 51},
		},
		{
			name: "risk by default", all: true, opts: ListOptions{Sort: DefaultSort},
			contains: []string{
				"JOIN finding_risk fr ON fr.finding_id = f.id", "ORDER BY fr.score DESC, fr.finding_id DESC\n      LIMIT ?) l",
				"LEFT JOIN finding_risk fro ON fro.finding_id = l.id", "ORDER BY fro.score DESC, l.id DESC",
			},
			absent: []string{"fr.product_id", "      WHERE "},
			args:   []any{51},
		},
		{
			name: "risk of some products with filters and keyset", products: []int64{4, 7},
			opts:     ListOptions{Sort: Sort{Key: SortRisk, Desc: true}, RiskMin: new(50), Priorities: []risk.Priority{1, 3}},
			after:    &listKey{S: "-risk", R: 87, I: 9},
			contains: []string{"/*+ JOIN_ORDER(fr, f) */", "fr.product_id IN (?,?)", "fr.score >= ?", "(fr.score BETWEEN ? AND ? OR fr.score BETWEEN ? AND ?)", "(fr.score < ? OR (fr.score = ? AND fr.finding_id < ?))"},
			args:     []any{int64(4), int64(7), int64(4), int64(7), 50, 80, 100, 35, 59, 87, 87, int64(9), 51},
		},
		{
			name: "risk sort of an assignee's findings starts from the findings", all: true,
			opts:     ListOptions{Sort: Sort{Key: SortRisk, Desc: true}, AssigneeID: 3},
			contains: []string{"FORCE INDEX (ix_findings_assignee)", "ORDER BY fr.score DESC, fr.finding_id DESC"},
			absent:   []string{"JOIN_ORDER"},
		},
		{
			name: "risk sort with a KEV filter leaves the order to the optimizer", all: true,
			opts:     ListOptions{Sort: Sort{Key: SortRisk, Desc: true}, KEV: new(true)},
			contains: []string{"JOIN finding_intel fi", "JOIN finding_risk fr"},
			absent:   []string{"JOIN_ORDER"},
		},
		{
			name: "risk filter with another sort has no join order", all: true,
			opts:   ListOptions{Sort: Sort{Key: SortSeverity, Desc: true}, RiskMin: new(80)},
			absent: []string{"JOIN_ORDER"},
		},
		{
			name: "risk filter with another sort", all: true, opts: ListOptions{Sort: Sort{Key: SortID}, Priorities: []risk.Priority{4}},
			contains: []string{"JOIN finding_risk fr ON fr.finding_id = f.id", "(fr.score BETWEEN ? AND ?)", "ORDER BY f.id ASC"},
			args:     []any{0, 34, 51},
		},
		{
			name: "due date sort with keyset", all: true, opts: ListOptions{Sort: Sort{Key: SortDue}},
			after:    &listKey{S: "due", T: at, I: 9},
			contains: []string{"f.sla_due_at IS NOT NULL", "(f.sla_due_at > ? OR (f.sla_due_at = ? AND f.id > ?))", "ORDER BY f.sla_due_at ASC, f.id ASC"},
			args:     []any{at, at, int64(9), 51},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var after listKey
			if tt.after != nil {
				after = *tt.after
			}
			lp := listPlan{all: tt.all, products: tt.products, srch: tt.srch, assets: tt.assets, priorities: risk.DefaultPolicy().Priorities}
			q := buildList(&tt.opts, &lp, tt.after != nil, after, 51, listNow)
			for _, s := range tt.contains {
				if !strings.Contains(q.sql, s) {
					t.Errorf("query lacks %q:\n%s", s, q.sql)
				}
			}
			for _, s := range tt.absent {
				if strings.Contains(q.sql, s) {
					t.Errorf("query contains %q:\n%s", s, q.sql)
				}
			}
			if strings.Count(q.sql, "?") != len(q.args) {
				t.Errorf("%d placeholders, %d args", strings.Count(q.sql, "?"), len(q.args))
			}
			if tt.args != nil && !slices.Equal(q.args, tt.args) {
				t.Errorf("args = %#v, want %#v", q.args, tt.args)
			}
		})
	}
}

func TestListOptionsValidation(t *testing.T) {
	t.Parallel()
	many := make([]int64, maxFilterValues+1)
	var manyTags []string
	for i := range catalog.MaxTagFilterValues + 1 {
		manyTags = append(manyTags, fmt.Sprintf("t%d", i))
	}
	var ve *ValidationError
	for _, o := range []ListOptions{
		{Status: "closed"},
		{Severities: []severity.Level{"urgent"}},
		{Kinds: []parser.Kind{"bug"}},
		{Formats: []parser.Format{""}},
		{Tools: []string{strings.Repeat("x", 129)}},
		{ProductIDs: many},
		{Sort: Sort{Key: "title"}},
		{Triage: []TriageState{"fixed"}},
		{AssigneeID: 3, Unassigned: true},
		{Unassigned: true, AssignedToMe: true},
		{SLA: []sla.Status{"late"}},
		{FixStates: []parser.FixState{"soon"}},
		{Package: strings.Repeat("ü", maxPackageLength+1)},
		{Environments: []catalog.Environment{"prod"}},
		{Exposures: []catalog.Exposure{"public"}},
		{Tags: []string{"PCI DSS"}},
		{Tags: []string{"a:b:c"}},
		{Tags: manyTags},
	} {
		if err := o.validate(); !errors.As(err, &ve) {
			t.Errorf("validate(%+v) = %v, want a validation error", o, err)
		}
	}
	if err := (&ListOptions{Severities: []severity.Level{severity.High}, Kinds: []parser.Kind{parser.KindWeakness}}).validate(); err != nil {
		t.Errorf("valid options: %v", err)
	}
	// Tags are normalized: lowered, deduplicated and sorted.
	o := ListOptions{Tags: []string{"PCI", "data:PII", "pci"}, Environments: []catalog.Environment{catalog.EnvironmentProduction}}
	if err := o.validate(); err != nil || !slices.Equal(o.Tags, []string{"data:pii", "pci"}) {
		t.Errorf("validate tags = %v, %v; want [data:pii pci]", o.Tags, err)
	}
}
