package finding

import (
	"context"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// MaxRuleGroups bounds the groups of the finding list grouped by rule.
const MaxRuleGroups = 500

// RuleGroups is the finding list grouped by tool and rule: a DAST scan
// reports a site-wide issue, such as a missing security header, as one finding per
// URL.
type RuleGroups struct {
	// Groups are ordered by their worst severity (unknown first; the list has it last),
	// then by the number of findings, the tool and the rule.
	Groups []RuleGroup
	// Truncated reports that there were more than MaxRuleGroups groups.
	Truncated bool
}

// RuleGroup is the findings of one rule of one tool that match the list's filters.
type RuleGroup struct {
	Tool   string
	Kind   parser.Kind
	RuleID string
	// Title is one of the findings' titles (the smallest): a rule's findings share it
	// except for tools that put the place into the title.
	Title string
	// Findings and Assets count the group's findings and the assets they belong to;
	// Severity is their worst effective severity.
	Findings int
	Assets   int
	Severity severity.Level
}

// RuleGroups returns the findings visible to the caller (finding.view) that match
// opts, grouped by tool and rule. A finding reported by several tools is counted in
// the group of each. Sort, limit and cursor of opts are ignored.
//
// opts must name one product, one asset or one version: grouping reads
// every matching finding (about 10 µs each; 0.5 s for a product of 50,000 findings,
// 65 to 120 s for 5 million across all products).
func (s *Service) RuleGroups(ctx context.Context, opts ListOptions) (RuleGroups, error) {
	out := RuleGroups{Groups: []RuleGroup{}}
	// The groups are not sorted by the list's sort; the severity sort joins nothing.
	opts.Sort, opts.Cursor = Sort{Key: SortSeverity, Desc: true}, ""
	if err := opts.validate(); err != nil {
		return out, err
	}
	if len(opts.ProductIDs) != 1 && opts.AssetID == 0 && opts.VersionID == 0 {
		return out, &ValidationError{Field: "product", Reason: "grouping by rule needs one product, asset or version"}
	}
	lp, release, err := s.prepareList(ctx, &opts, authz.FindingView)
	if err != nil || lp.none {
		return out, err
	}
	defer release()

	query, args := buildRuleGroups(&opts, &lp, s.now())
	query = withHint(query, database.MaxExecutionTimeHint(s.queryTimeout))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return out, listErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			g    RuleGroup
			kind string
			rank int
		)
		if err := rows.Scan(&g.Tool, &kind, &g.RuleID, &g.Title, &g.Findings, &g.Assets, &rank); err != nil {
			return out, listErr(err)
		}
		g.Kind, g.Severity = parser.Kind(kind), levelOfGroupRank(rank)
		out.Groups = append(out.Groups, g)
	}
	if err := rows.Err(); err != nil {
		return out, listErr(err)
	}
	if len(out.Groups) > MaxRuleGroups {
		out.Groups, out.Truncated = out.Groups[:MaxRuleGroups], true
	}
	return out, nil
}

// buildRuleGroups groups the filtered findings by the tools of their sources and
// their rule. With a tool filter, only the groups of those tools are returned.
//
// authz: scoped by products through listFilter (see there).
func buildRuleGroups(o *ListOptions, lp *listPlan, now time.Time) (string, []any) {
	lf := listFilter(o, lp, now)
	var b strings.Builder
	// Unknown severity (rank 0) sorts as the worst, like the list's severity sort.
	b.WriteString("SELECT fs.tool, g.kind, g.rule_id, MIN(g.title), COUNT(DISTINCT g.id), COUNT(DISTINCT g.asset_id),\n" +
		"       MAX(IF(g.severity_rank = 0, 6, g.severity_rank)) AS worst\n" +
		"FROM (SELECT f.id, f.kind, f.rule_id, f.title, f.asset_id, f.severity_rank\n")
	b.WriteString(lf.from)
	args := lf.args
	if len(lf.where) > 0 {
		b.WriteString("      WHERE ")
		b.WriteString(strings.Join(lf.where, "\n        AND "))
		b.WriteByte('\n')
	}
	b.WriteString("     ) g\n         JOIN finding_sources fs ON fs.finding_id = g.id\n")
	if len(o.Tools) > 0 {
		b.WriteString("WHERE fs.tool IN (" + list(len(o.Tools)) + ")\n")
		for _, t := range o.Tools {
			args = append(args, t)
		}
	}
	b.WriteString("GROUP BY fs.tool, g.kind, g.rule_id\nORDER BY worst DESC, COUNT(DISTINCT g.id) DESC, fs.tool, g.rule_id\nLIMIT ?")
	args = append(args, MaxRuleGroups+1)
	return b.String(), args
}

// levelOfGroupRank is the severity of a group's worst rank (6: unknown).
func levelOfGroupRank(rank int) severity.Level {
	for _, l := range severity.Levels {
		if severityRank(l) == rank || (rank == 6 && l == severity.Unknown) {
			return l
		}
	}
	return severity.Unknown
}
