// Package metrics computes the dashboards of Milestone 4: the current
// numbers of the findings of the whole instance, a team or a product, as far as the
// caller may view them.
//
// Global and team dashboards read per-product summaries (metrics_severities,
// metrics_tools) that the metrics.refresh job keeps current from the change log the
// finding package writes; the product dashboard computes the same aggregates live.
// Every number follows a filter of the findings list, so that the UI can link each
// one to the findings it counts.
package metrics

import (
	"cmp"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// ErrNotFound is returned for teams and products that do not exist or of which the
// caller may view no findings: the two are indistinguishable.
var ErrNotFound = errors.New("metrics: not found")

// Counts are numbers of findings per effective severity, in the order of
// severity.Levels (critical … unknown).
type Counts [6]int

// levelIndex maps a severity to its index in Counts.
var levelIndex = func() map[severity.Level]int {
	m := make(map[severity.Level]int, len(severity.Levels))
	for i, l := range severity.Levels {
		m[l] = i
	}
	return m
}()

// levelAt returns the severity of an index of Counts.
func levelAt(i int) severity.Level { return severity.Levels[i] }

// Get returns the count of a severity.
func (c *Counts) Get(l severity.Level) int {
	i, ok := levelIndex[l]
	if !ok {
		return 0
	}
	return c[i]
}

// Total is the sum over all severities.
func (c *Counts) Total() int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

func (c *Counts) add(o *Counts) {
	for i := range c {
		c[i] += o[i]
	}
}

// set stores n for a severity; unknown severity names are ignored (the column has a
// CHECK constraint, so there are none).
func (c *Counts) set(level string, n int) {
	if i, ok := levelIndex[severity.Level(level)]; ok {
		c[i] = n
	}
}

// TriageCounts are the open findings with an occurrence in each triage state (a
// finding with occurrences in two states counts for both).
type TriageCounts struct {
	New, Confirmed, FalsePositive, RiskAccepted, NotApplicable, Duplicate Counts
}

// state returns the counts of a triage state (the values of finding.TriageState).
func (t *TriageCounts) state(s string) *Counts {
	switch s {
	case "new":
		return &t.New
	case "confirmed":
		return &t.Confirmed
	case "false_positive":
		return &t.FalsePositive
	case "risk_accepted":
		return &t.RiskAccepted
	case "not_applicable":
		return &t.NotApplicable
	case "duplicate":
		return &t.Duplicate
	}
	return nil
}

func (t *TriageCounts) add(o *TriageCounts) {
	t.New.add(&o.New)
	t.Confirmed.add(&o.Confirmed)
	t.FalsePositive.add(&o.FalsePositive)
	t.RiskAccepted.add(&o.RiskAccepted)
	t.NotApplicable.add(&o.NotApplicable)
	t.Duplicate.add(&o.Duplicate)
}

// Numbers are the counts of a dashboard ("What is counted").
type Numbers struct {
	// Active are the counted active findings: open, new or confirmed, on
	// an active or maintained version.
	Active Counts
	// Overdue and DueSoon are the active findings in these SLA statuses.
	Overdue, DueSoon Counts
	// Triage counts the open findings by the triage states of their occurrences.
	Triage TriageCounts
	// NewWeek and NewMonth are the findings first seen since Dashboard.WeekFrom and
	// Dashboard.MonthFrom; MitigatedWeek and MitigatedMonth those whose last open
	// occurrence was mitigated since then.
	NewWeek, NewMonth, MitigatedWeek, MitigatedMonth Counts
	// KEV are the active findings whose CVE is in the CISA KEV catalog.
	KEV Counts
	// Priority are the active findings per priority band, P1 to P4.
	Priority [4]Counts
}

func (n *Numbers) add(o *Numbers) {
	n.Active.add(&o.Active)
	n.Overdue.add(&o.Overdue)
	n.DueSoon.add(&o.DueSoon)
	n.Triage.add(&o.Triage)
	n.NewWeek.add(&o.NewWeek)
	n.NewMonth.add(&o.NewMonth)
	n.MitigatedWeek.add(&o.MitigatedWeek)
	n.MitigatedMonth.add(&o.MitigatedMonth)
	n.KEV.add(&o.KEV)
	for i := range n.Priority {
		n.Priority[i].add(&o.Priority[i])
	}
}

// ToolCounts are the counted active findings with a source of a tool.
type ToolCounts struct {
	Tool   string
	Active Counts
}

// TeamRef names a team.
type TeamRef struct {
	ID         int64
	Slug, Name string
}

// ProductRef names a product and its team.
type ProductRef struct {
	ID         int64
	Slug, Name string
	Team       TeamRef
}

// AssetRef names an asset.
type AssetRef struct {
	ID         int64
	Type, Name string
}

// Ranked is an entry of a top list: a product (global and team dashboards) or an
// asset (product dashboard) with its active and overdue findings.
type Ranked struct {
	Product *ProductRef
	Asset   *AssetRef
	Active  Counts
	Overdue Counts
}

// Kind is the scope of a dashboard.
type Kind string

// Dashboard scopes.
const (
	KindGlobal  Kind = "global"
	KindTeam    Kind = "team"
	KindProduct Kind = "product"
)

// Dashboard is the current state of the findings the caller may view in a scope.
type Dashboard struct {
	Kind    Kind
	Team    *TeamRef    // KindTeam
	Product *ProductRef // KindProduct
	// Live is set when the numbers were computed for this request (product
	// dashboards); otherwise they come from the summaries, computed at AsOf (the
	// oldest summary; zero when none was computed yet).
	Live bool
	AsOf time.Time
	// WeekFrom and MonthFrom are 00:00 UTC of the first day of the 7- and 30-day
	// windows (calendar days, the last one is the day of the numbers).
	WeekFrom, MonthFrom time.Time
	// Products is the number of products counted (global and team dashboards).
	Products int
	// Tags is the normalized tag filter (global and team dashboards).
	Tags []string
	Numbers
	// Tools are the tools with the most active findings (at most maxTools).
	Tools []ToolCounts
	// TopBySeverity ranks products or assets by their active findings per
	// severity, most critical first; TopByOverdue by their overdue findings. Both
	// list at most maxTop entries with a non-zero count.
	TopBySeverity, TopByOverdue []Ranked
}

const (
	// maxTop is the length of the top lists.
	maxTop = 10
	// maxTools is the number of tools listed.
	maxTools = 20
)

// Service computes dashboards on behalf of the caller identified by ctx and refreshes
// the summaries (Refresh, the metrics.refresh job).
type Service struct {
	// db is for the jobs; the dashboard and trend reads use reader, which bounds every
	// query by the query timeout.
	db     *sql.DB
	reader db.DBTX
	authz  authz.Authorizer
	now    func() time.Time
	live   liveLimiter
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// QueryTimeout bounds every query of the dashboard and trend reads
	// (database.query_timeout); 0 means unbounded. The jobs are never bounded.
	QueryTimeout time.Duration
}

// NewService returns a metrics service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	var reader db.DBTX
	if opts.DB != nil {
		reader = newReader(opts.DB, opts.QueryTimeout)
	}
	return &Service{
		db: opts.DB, reader: reader, authz: opts.Authorizer,
		now: func() time.Time { return now().UTC().Truncate(time.Microsecond) },
	}
}

// dayOf returns 00:00 UTC of t's day.
func dayOf(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// windows returns the first days of the 7- and 30-day windows ending on day.
func windows(day time.Time) (week, month time.Time) {
	return day.AddDate(0, 0, -6), day.AddDate(0, 0, -29)
}

// severityOrder is the order of the "by severity" ranking: critical
// first, then high, medium and low; unknown (needs assessment) and info break ties.
var severityOrder = []severity.Level{
	severity.Critical, severity.High, severity.Medium, severity.Low, severity.Unknown, severity.Info,
}

// compareBySeverity orders a before b when a has more findings of the first
// severity of severityOrder in which they differ.
func compareBySeverity(a, b *Counts) int {
	for _, l := range severityOrder {
		if c := cmp.Compare(b.Get(l), a.Get(l)); c != 0 {
			return c
		}
	}
	return 0
}

// rank returns the top lists of entries; name breaks ties.
func rank(entries []Ranked, name func(*Ranked) string) (bySeverity, byOverdue []Ranked) {
	pick := func(keep func(*Ranked) bool, compare func(a, b *Ranked) int) []Ranked {
		out := make([]Ranked, 0, maxTop)
		for i := range entries {
			if keep(&entries[i]) {
				out = append(out, entries[i])
			}
		}
		slices.SortFunc(out, func(a, b Ranked) int {
			if c := compare(&a, &b); c != 0 {
				return c
			}
			return cmp.Compare(name(&a), name(&b))
		})
		return out[:min(len(out), maxTop)]
	}
	bySeverity = pick(func(r *Ranked) bool { return r.Active.Total() > 0 },
		func(a, b *Ranked) int { return compareBySeverity(&a.Active, &b.Active) })
	byOverdue = pick(func(r *Ranked) bool { return r.Overdue.Total() > 0 },
		func(a, b *Ranked) int {
			if c := cmp.Compare(b.Overdue.Total(), a.Overdue.Total()); c != 0 {
				return c
			}
			return compareBySeverity(&a.Overdue, &b.Overdue)
		})
	return bySeverity, byOverdue
}

// topTools returns the tools with the most active findings, name breaking ties.
func topTools(tools map[string]*Counts) []ToolCounts {
	out := make([]ToolCounts, 0, len(tools))
	for name, c := range tools {
		if c.Total() > 0 {
			out = append(out, ToolCounts{Tool: name, Active: *c})
		}
	}
	slices.SortFunc(out, func(a, b ToolCounts) int {
		if c := cmp.Compare(b.Active.Total(), a.Active.Total()); c != 0 {
			return c
		}
		return cmp.Compare(a.Tool, b.Tool)
	})
	return out[:min(len(out), maxTools)]
}

// levelIndexOf returns the Counts index of a severity name.
func levelIndexOf(level string) (int, bool) {
	i, ok := levelIndex[severity.Level(level)]
	return i, ok
}
