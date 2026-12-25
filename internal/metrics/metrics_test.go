package metrics

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// counts builds Counts from critical, high, medium, low, info and unknown.
func counts(v ...int) Counts {
	var c Counts
	copy(c[:], v)
	return c
}

func names(entries []Ranked) []string {
	out := make([]string, 0, len(entries))
	for i := range entries {
		out = append(out, entries[i].Product.Name)
	}
	return out
}

func product(name string, active, overdue Counts) Ranked {
	return Ranked{Product: &ProductRef{Name: name}, Active: active, Overdue: overdue}
}

func TestRankIsLexicographic(t *testing.T) {
	t.Parallel()
	entries := []Ranked{
		product("many-high", counts(0, 500), counts()),
		product("one-critical", counts(1), counts(0, 0, 3)),
		product("one-critical-more-high", counts(1, 1), counts(1)),
		product("unknown-breaks-tie", counts(0, 0, 0, 1, 0, 2), counts()),
		product("info-last", counts(0, 0, 0, 1, 5), counts()),
		product("b-tie", counts(0, 0, 0, 1), counts(1)),
		product("a-tie", counts(0, 0, 0, 1), counts(1)),
		product("nothing", counts(), counts()),
	}
	bySeverity, byOverdue := rank(entries, func(r *Ranked) string { return r.Product.Name })
	if got, want := names(bySeverity), []string{
		"one-critical-more-high", "one-critical", "many-high", "unknown-breaks-tie", "info-last", "a-tie", "b-tie",
	}; !slices.Equal(got, want) {
		t.Errorf("by severity = %q, want %q", got, want)
	}
	// Most overdue first; equal ones by severity, then by name.
	if got, want := names(byOverdue), []string{"one-critical", "a-tie", "b-tie", "one-critical-more-high"}; !slices.Equal(got, want) {
		t.Errorf("by overdue = %q, want %q", got, want)
	}
}

func TestRankKeepsTheTopTen(t *testing.T) {
	t.Parallel()
	var entries []Ranked
	for i := range 15 {
		entries = append(entries, product(fmt.Sprintf("p%02d", i), counts(i+1), counts(i+1)))
	}
	bySeverity, byOverdue := rank(entries, func(r *Ranked) string { return r.Product.Name })
	if len(bySeverity) != maxTop || len(byOverdue) != maxTop || bySeverity[0].Product.Name != "p14" || byOverdue[9].Product.Name != "p05" {
		t.Errorf("top lists = %q, %q", names(bySeverity), names(byOverdue))
	}
}

func TestTopTools(t *testing.T) {
	t.Parallel()
	tools := map[string]*Counts{}
	for i := range 25 {
		c := counts(0, i)
		tools[fmt.Sprintf("tool%02d", i)] = &c
	}
	tie := counts(0, 24)
	tools["a-tool"] = &tie
	got := topTools(tools)
	if len(got) != maxTools || got[0].Tool != "a-tool" || got[1].Tool != "tool24" || got[19].Tool != "tool06" {
		t.Errorf("topTools = %+v", got)
	}
	// Tools without findings are not listed.
	if got := topTools(map[string]*Counts{"empty": {}}); len(got) != 0 {
		t.Errorf("topTools of an empty tool = %+v", got)
	}
}

func TestWindowsAreCalendarDays(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 1, 23, 59, 0, 0, time.FixedZone("CET", 3600))
	day := dayOf(now)
	if want := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC); !day.Equal(want) {
		t.Fatalf("dayOf = %v, want %v", day, want)
	}
	week, month := windows(day)
	if want := time.Date(2026, 2, 23, 0, 0, 0, 0, time.UTC); !week.Equal(want) {
		t.Errorf("week from %v, want %v (today and the 6 days before)", week, want)
	}
	if want := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC); !month.Equal(want) {
		t.Errorf("month from %v, want %v (today and the 29 days before)", month, want)
	}
}

// TestSummaryRowsRoundTrip: what the refresh writes per severity reads back as the
// same numbers, and only severities with a count get a row.
func TestSummaryRowsRoundTrip(t *testing.T) {
	t.Parallel()
	var n Numbers
	n.Active = counts(1, 2)
	n.Overdue = counts(1)
	n.DueSoon = counts(0, 1)
	n.Triage.FalsePositive = counts(0, 0, 0, 0, 0, 4)
	n.Triage.Duplicate = counts(0, 0, 0, 0, 0, 1)
	n.NewWeek = counts(0, 0, 0, 0, 3)
	n.MitigatedMonth = counts(0, 0, 9)

	rows := severityRows(7, &n)
	var levels []string
	var back Numbers
	for i := range rows {
		r := &rows[i]
		levels = append(levels, r.Severity)
		m := numbersOf(&db.MetricsSeverity{
			ProductID: r.ProductID, Severity: r.Severity, Active: r.Active, Overdue: r.Overdue, DueSoon: r.DueSoon,
			TriageNew: r.TriageNew, TriageConfirmed: r.TriageConfirmed, TriageFalsePositive: r.TriageFalsePositive,
			TriageRiskAccepted: r.TriageRiskAccepted, TriageNotApplicable: r.TriageNotApplicable,
			TriageDuplicate: r.TriageDuplicate, NewWeek: r.NewWeek, NewMonth: r.NewMonth,
			MitigatedWeek: r.MitigatedWeek, MitigatedMonth: r.MitigatedMonth,
		})
		back.add(&m)
	}
	if want := []string{"critical", "high", "medium", "info", "unknown"}; !slices.Equal(levels, want) {
		t.Errorf("rows for %q, want %q", levels, want)
	}
	if back != n {
		t.Errorf("round trip = %+v, want %+v", back, n)
	}
	if c := back.Active; c.Get(severity.High) != 2 || c.Total() != 3 {
		t.Errorf("active = %v", c)
	}
}
