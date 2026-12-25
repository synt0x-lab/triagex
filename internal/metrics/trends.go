package metrics

import (
	"context"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
)

// Interval is the bucket size of a trend.
type Interval string

// Trend intervals.
const (
	IntervalDay   Interval = "day"
	IntervalMonth Interval = "month"
)

// DefaultTrendDays is the length of a trend without a range: the last 90 days.
const DefaultTrendDays = 90

// TrendOptions select a trend's range (UTC days, inclusive) and bucket size. To
// defaults to yesterday; the range starts at From, or Days days before To ends it,
// or 90 days by default.
type TrendOptions struct {
	From, To time.Time
	Days     int
	Interval Interval
	// Tags count only the products with any of these tags (global and team
	// trends); unknown tags match nothing.
	Tags []string
}

// RangeError reports an invalid trend range or dashboard filter.
type RangeError struct {
	// Field is the invalid option: "from", "to", "interval", "days" or "tag".
	Field  string
	Reason string
}

func (e *RangeError) Error() string { return fmt.Sprintf("metrics: invalid %s: %s", e.Field, e.Reason) }

// TrendPoint is one bucket of a trend: a day or the part of a calendar month in the
// range.
type TrendPoint struct {
	// From and To are the first and last day of the bucket.
	From, To time.Time
	// Days is the number of days with data; Reconstructed is set if any of them was
	// reconstructed instead of captured live.
	Days          int
	Reconstructed bool
	// Active and Overdue are the states at the end of the last day with data.
	Active, Overdue Counts
	// The flows are summed over the bucket.
	New, Mitigated, Remediated, RemediatedLate Counts
	// TTR holds the remediation histograms per severity index.
	TTR [len(Counts{})]Histogram
}

// ComplianceMonth is the SLA compliance of the findings due in a month.
type ComplianceMonth struct {
	// Month is the first day of the month.
	Month           time.Time
	Met, Late, Open Counts
}

// Trends is the history of a scope.
type Trends struct {
	Kind    Kind
	Team    *TeamRef
	Product *ProductRef
	// Tags is the normalized tag filter (global and team trends).
	Tags     []string
	From, To time.Time
	Interval Interval
	Points   []TrendPoint
	// TTR holds the remediation histograms per severity index over the whole range.
	TTR [len(Counts{})]Histogram
	// Compliance has one entry per month of the range up to the current one;
	// ComplianceAsOf is the oldest refresh of the summaries counted (zero: none yet).
	Compliance     []ComplianceMonth
	ComplianceAsOf time.Time
}

// globalTrends is GlobalTrends without its bound.
func (s *Service) globalTrends(ctx context.Context, opts TrendOptions) (Trends, error) {
	t, err := s.newTrends(KindGlobal, opts)
	if err != nil {
		return Trends{}, err
	}
	all, products, err := s.globalScope(ctx)
	if err != nil {
		return Trends{}, err
	}
	if all, products, err = s.filterByTags(ctx, t.Tags, all, products); err != nil {
		return Trends{}, err
	}
	err = s.trends(ctx, &t, products, all)
	return t, err
}

// teamTrends is TeamTrends without its bound.
func (s *Service) teamTrends(ctx context.Context, teamID int64, opts TrendOptions) (Trends, error) {
	t, err := s.newTrends(KindTeam, opts)
	if err != nil {
		return Trends{}, err
	}
	team, products, err := s.teamScope(ctx, teamID)
	if err != nil {
		return Trends{}, err
	}
	t.Team = &team
	if _, products, err = s.filterByTags(ctx, t.Tags, false, products); err != nil {
		return Trends{}, err
	}
	err = s.trends(ctx, &t, products, false)
	return t, err
}

// productTrends is ProductTrends without its bound.
func (s *Service) productTrends(ctx context.Context, productID int64, opts TrendOptions) (Trends, error) {
	if len(opts.Tags) > 0 {
		return Trends{}, &RangeError{Field: "tag", Reason: "product trends have no tag filter"}
	}
	t, err := s.newTrends(KindProduct, opts)
	if err != nil {
		return Trends{}, err
	}
	ref, err := s.authorizeProduct(ctx, db.New(s.reader), productID)
	if err != nil {
		return Trends{}, err
	}
	t.Product = &ref
	err = s.trends(ctx, &t, []int64{productID}, false)
	return t, err
}

// newTrends validates the options and returns an empty trend of their range.
func (s *Service) newTrends(kind Kind, opts TrendOptions) (Trends, error) {
	today := dayOf(s.now())
	to := today.Add(-day)
	if !opts.To.IsZero() {
		to = dayOf(opts.To)
	}
	days := DefaultTrendDays
	switch {
	case opts.Days != 0 && !opts.From.IsZero():
		return Trends{}, &RangeError{Field: "days", Reason: "use either from or days"}
	case opts.Days < 0 || opts.Days > MaxTrendDays:
		return Trends{}, &RangeError{Field: "days", Reason: fmt.Sprintf("must be between 1 and %d", MaxTrendDays)}
	case opts.Days > 0:
		days = opts.Days
	}
	from := to.Add(-time.Duration(days-1) * day)
	if !opts.From.IsZero() {
		from = dayOf(opts.From)
	}
	interval := opts.Interval
	if interval == "" {
		interval = IntervalDay
	}
	switch {
	case interval != IntervalDay && interval != IntervalMonth:
		return Trends{}, &RangeError{Field: "interval", Reason: "must be day or month"}
	case to.After(today):
		return Trends{}, &RangeError{Field: "to", Reason: "must not be in the future"}
	case from.After(to):
		return Trends{}, &RangeError{Field: "from", Reason: "must not be after to"}
	case int(to.Sub(from)/day) >= MaxTrendDays:
		return Trends{}, &RangeError{Field: "from", Reason: fmt.Sprintf("the range must not exceed %d days", MaxTrendDays)}
	}
	tags, err := normalizeTags(opts.Tags)
	if err != nil {
		return Trends{}, err
	}
	return Trends{Kind: kind, From: from, To: to, Interval: interval, Tags: tags}, nil
}

// trends fills t from the snapshots and compliance of products (all of them when all
// is set).
func (s *Service) trends(ctx context.Context, t *Trends, products []int64, all bool) error {
	q := db.New(s.reader)
	r := dayRange{From: t.From, N: int(t.To.Sub(t.From)/day) + 1}
	days := make([]dayCounts, r.N)
	written := make([]bool, r.N)
	reconstructed := make([]bool, r.N)

	rows, err := q.ListDays(ctx, db.ListDaysParams{FromDay: t.From, ToDay: t.To})
	if err != nil {
		return fmt.Errorf("metrics: reading the days written: %w", err)
	}
	for _, row := range rows {
		if k := r.index(dayOf(row.Day)); k >= 0 {
			written[k], reconstructed[k] = true, row.Reconstructed
		}
	}

	type dailyRow struct {
		day                                                      time.Time
		severity                                                 string
		active, overdue, new, mitigated, remediated, remediatedL int64
	}
	var daily []dailyRow
	type ttrRow struct {
		day      time.Time
		severity string
		bucket   int
		findings int64
	}
	var ttr []ttrRow
	var compliance []db.SumComplianceRow
	fromMonth := time.Date(t.From.Year(), t.From.Month(), 1, 0, 0, 0, 0, time.UTC)
	toMonth := time.Date(t.To.Year(), t.To.Month(), 1, 0, 0, 0, 0, time.UTC)

	switch {
	case all:
		rows, err := q.ListInstanceDaily(ctx, db.ListInstanceDailyParams{FromDay: t.From, ToDay: t.To})
		if err != nil {
			return fmt.Errorf("metrics: reading the instance trend: %w", err)
		}
		for _, r := range rows {
			daily = append(daily, dailyRow{
				r.Day, r.Severity, int64(r.Active), int64(r.Overdue), int64(r.New),
				int64(r.Mitigated), int64(r.Remediated), int64(r.RemediatedLate),
			})
		}
		trows, err := q.ListInstanceTTR(ctx, db.ListInstanceTTRParams{FromDay: t.From, ToDay: t.To})
		if err != nil {
			return fmt.Errorf("metrics: reading the instance trend: %w", err)
		}
		for _, r := range trows {
			ttr = append(ttr, ttrRow{r.Day, r.Severity, int(r.Bucket), int64(r.Findings)})
		}
		compliance, err = q.SumCompliance(ctx, db.SumComplianceParams{FromMonth: fromMonth, ToMonth: toMonth})
		if err != nil {
			return fmt.Errorf("metrics: reading the SLA compliance: %w", err)
		}
	case len(products) > 0:
		rows, err := q.SumDailyOf(ctx, db.SumDailyOfParams{ProductIds: products, FromDay: t.From, ToDay: t.To})
		if err != nil {
			return fmt.Errorf("metrics: reading the trend: %w", err)
		}
		for _, r := range rows {
			daily = append(daily, dailyRow{
				r.Day, r.Severity, r.Active, r.Overdue, r.New, r.Mitigated, r.Remediated,
				r.RemediatedLate,
			})
		}
		trows, err := q.SumTTROf(ctx, db.SumTTROfParams{ProductIds: products, FromDay: t.From, ToDay: t.To})
		if err != nil {
			return fmt.Errorf("metrics: reading the trend: %w", err)
		}
		for _, r := range trows {
			ttr = append(ttr, ttrRow{r.Day, r.Severity, int(r.Bucket), r.Findings})
		}
		crows, err := q.SumComplianceOf(ctx, db.SumComplianceOfParams{ProductIds: products, FromMonth: fromMonth, ToMonth: toMonth})
		if err != nil {
			return fmt.Errorf("metrics: reading the SLA compliance: %w", err)
		}
		for _, c := range crows {
			compliance = append(compliance, db.SumComplianceRow(c))
		}
	}

	for _, row := range daily {
		k := r.index(dayOf(row.day))
		if k < 0 || !written[k] {
			continue // a day still being written
		}
		d := &days[k]
		d.Active.set(row.severity, int(row.active))
		d.Overdue.set(row.severity, int(row.overdue))
		d.New.set(row.severity, int(row.new))
		d.Mitigated.set(row.severity, int(row.mitigated))
		d.Remediated.set(row.severity, int(row.remediated))
		d.RemediatedLate.set(row.severity, int(row.remediatedL))
	}
	for _, row := range ttr {
		k := r.index(dayOf(row.day))
		sev, ok := levelIndexOf(row.severity)
		if k < 0 || !written[k] || !ok || row.bucket < 0 || row.bucket >= Buckets {
			continue
		}
		days[k].TTR[sev][row.bucket] += int(row.findings)
	}

	t.Points = bucketPoints(r, t.Interval, days, written, reconstructed)
	for i := range t.Points {
		for sev := range t.TTR {
			t.TTR[sev].add(&t.Points[i].TTR[sev])
		}
	}
	t.Compliance = complianceMonths(fromMonth, toMonth, compliance)
	asOf, err := s.complianceAsOf(ctx, q, products, all)
	if err != nil {
		return err
	}
	t.ComplianceAsOf = asOf
	return nil
}

// bucketPoints groups days into points: one per day, or per calendar month clipped to
// the range. States are those of the last day with data, flows are summed.
func bucketPoints(r dayRange, interval Interval, days []dayCounts, written, reconstructed []bool) []TrendPoint {
	var out []TrendPoint
	for k := 0; k < r.N; {
		first := r.From.Add(time.Duration(k) * day)
		end := k + 1
		if interval == IntervalMonth {
			next := time.Date(first.Year(), first.Month()+1, 1, 0, 0, 0, 0, time.UTC)
			end = min(k+int(next.Sub(first)/day), r.N)
		}
		p := TrendPoint{From: first, To: r.From.Add(time.Duration(end-1) * day)}
		for i := k; i < end; i++ {
			if !written[i] {
				continue
			}
			d := &days[i]
			p.Days++
			p.Reconstructed = p.Reconstructed || reconstructed[i]
			p.Active, p.Overdue = d.Active, d.Overdue
			p.New.add(&d.New)
			p.Mitigated.add(&d.Mitigated)
			p.Remediated.add(&d.Remediated)
			p.RemediatedLate.add(&d.RemediatedLate)
			for sev := range p.TTR {
				p.TTR[sev].add(&d.TTR[sev])
			}
		}
		out = append(out, p)
		k = end
	}
	return out
}

// complianceMonths returns one entry per month from fromMonth to toMonth.
func complianceMonths(fromMonth, toMonth time.Time, rows []db.SumComplianceRow) []ComplianceMonth {
	var out []ComplianceMonth
	index := map[time.Time]int{}
	for m := fromMonth; !m.After(toMonth); m = m.AddDate(0, 1, 0) {
		index[m] = len(out)
		out = append(out, ComplianceMonth{Month: m})
	}
	for _, row := range rows {
		i, ok := index[dayOf(row.Month)]
		if !ok {
			continue
		}
		c := &out[i]
		c.Met.set(row.Severity, int(row.Met))
		c.Late.set(row.Severity, int(row.Late))
		c.Open.set(row.Severity, int(row.Open))
	}
	return out
}

// complianceAsOf returns the oldest refresh of the summaries counted.
func (s *Service) complianceAsOf(ctx context.Context, q *db.Queries, products []int64, all bool) (time.Time, error) {
	var refreshed []db.MetricsProduct
	var err error
	switch {
	case all:
		refreshed, err = q.ListRefreshed(ctx)
	case len(products) > 0:
		refreshed, err = q.ListRefreshedOf(ctx, products)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("metrics: reading summary times: %w", err)
	}
	var oldest time.Time
	for _, r := range refreshed {
		if oldest.IsZero() || r.RefreshedAt.Before(oldest) {
			oldest = r.RefreshedAt
		}
	}
	return oldest, nil
}
