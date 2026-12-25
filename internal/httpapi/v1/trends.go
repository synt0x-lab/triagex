package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TrendsQuery selects the range of a trend.
type TrendsQuery struct {
	From     string `query:"from" format:"date" doc:"First day (UTC); or use days"`
	To       string `query:"to" format:"date" doc:"Last day (UTC), default yesterday; at most today, and at most 731 days after from"`
	Days     int    `query:"days" minimum:"0" maximum:"731" doc:"Number of days ending with to, instead of from (default 90)"`
	Interval string `query:"interval" enum:"day,month" default:"day" doc:"One point per day, or per calendar month (clipped to the range)"`
}

// TrendsIDInput selects the trend of a product.
type TrendsIDInput struct {
	IDPath
	TrendsQuery
}

// GlobalTrendsInput selects the global trend.
type GlobalTrendsInput struct {
	TrendsQuery
	TagFilter
}

// TeamTrendsInput selects the trend of a team.
type TeamTrendsInput struct {
	IDPath
	TrendsQuery
	TagFilter
}

// TrendTTR is the time to remediate of the findings remediated in a period, as
// histogram buckets (see ttr_buckets).
type TrendTTR struct {
	Findings int  `json:"findings" doc:"Findings remediated"`
	Median   *int `json:"median,omitempty" doc:"Bucket of the median; absent without findings"`
	P90      *int `json:"p90,omitempty" doc:"Bucket of the 90th percentile; absent without findings"`
}

// TrendTTRBySeverity is the time to remediate per effective severity.
type TrendTTRBySeverity struct {
	Critical TrendTTR `json:"critical"`
	High     TrendTTR `json:"high"`
	Medium   TrendTTR `json:"medium"`
	Low      TrendTTR `json:"low"`
	Info     TrendTTR `json:"info"`
	Unknown  TrendTTR `json:"unknown"`
}

// TrendPoint is a day or the part of a month in the range.
type TrendPoint struct {
	From          string `json:"from" format:"date" doc:"First day of the point"`
	To            string `json:"to" format:"date" doc:"Last day of the point"`
	Days          int    `json:"days" doc:"Days with data; 0 is a gap"`
	Reconstructed bool   `json:"reconstructed" doc:"Some of the days were reconstructed from the findings' history instead of captured (approximate)"`

	Active         DashboardCounts    `json:"active" doc:"Counted active at the end of the last day with data"`
	Overdue        DashboardCounts    `json:"overdue" doc:"Of those, past their due date"`
	New            DashboardCounts    `json:"new" doc:"First seen"`
	Mitigated      DashboardCounts    `json:"mitigated" doc:"Last open occurrence mitigated"`
	Remediated     DashboardCounts    `json:"remediated" doc:"Mitigated and in SLA scope (a due date; not a false positive, not applicable or a duplicate)"`
	RemediatedLate DashboardCounts    `json:"remediated_late" doc:"Remediated after the due date"`
	TTR            TrendTTRBySeverity `json:"ttr" doc:"Time to remediate of the remediated findings"`
}

// TrendBucket is a bucket of the time-to-remediate histogram: [from_days, to_days).
type TrendBucket struct {
	FromDays int  `json:"from_days"`
	ToDays   *int `json:"to_days,omitempty" doc:"Absent for the last, unbounded bucket"`
}

// TrendCompliance is the SLA compliance of the findings in SLA scope due in a month.
type TrendCompliance struct {
	Month string          `json:"month" format:"date" doc:"First day of the due month"`
	Met   DashboardCounts `json:"met" doc:"Remediated by the due date"`
	Late  DashboardCounts `json:"late" doc:"Remediated after the due date"`
	Open  DashboardCounts `json:"open" doc:"Not remediated and still active (overdue)"`
}

// Trends is the history of the findings the caller may view in a scope.
type Trends struct {
	Scope          string             `json:"scope" enum:"global,team,product"`
	Team           *DashboardTeam     `json:"team,omitempty" doc:"Team trends"`
	Tags           []string           `json:"tags" nullable:"false" doc:"The tag filter applied, normalized (global and team trends)"`
	Product        *DashboardProduct  `json:"product,omitempty" doc:"Product trends"`
	From           string             `json:"from" format:"date"`
	To             string             `json:"to" format:"date"`
	Interval       string             `json:"interval" enum:"day,month"`
	Points         []TrendPoint       `json:"points" nullable:"false"`
	TTR            TrendTTRBySeverity `json:"ttr" doc:"Time to remediate over the whole range"`
	TTRBuckets     []TrendBucket      `json:"ttr_buckets" nullable:"false" doc:"The histogram buckets that median and p90 refer to"`
	Compliance     []TrendCompliance  `json:"compliance" nullable:"false" doc:"SLA compliance per due month of the range, up to the month of to"`
	ComplianceAsOf *time.Time         `json:"compliance_as_of,omitempty" doc:"When the compliance was computed: the oldest summary counted"`
}

// TrendsOutput returns a trend.
type TrendsOutput struct {
	Body Trends
}

func trendTTROut(h *metrics.Histogram) TrendTTR {
	out := TrendTTR{Findings: h.Total()}
	if b, ok := h.Percentile(0.5); ok {
		out.Median = &b
	}
	if b, ok := h.Percentile(0.9); ok {
		out.P90 = &b
	}
	return out
}

func trendTTRBySeverityOut(h *[6]metrics.Histogram) TrendTTRBySeverity {
	at := func(l severity.Level) TrendTTR {
		for i, x := range severity.Levels {
			if x == l {
				return trendTTROut(&h[i])
			}
		}
		return TrendTTR{}
	}
	return TrendTTRBySeverity{
		Critical: at(severity.Critical), High: at(severity.High), Medium: at(severity.Medium),
		Low: at(severity.Low), Info: at(severity.Info), Unknown: at(severity.Unknown),
	}
}

func trendsOut(t *metrics.Trends) Trends {
	out := Trends{
		Scope: string(t.Kind), Product: dashboardProductOut(t.Product), Tags: nonNilStrings(t.Tags),
		From: t.From.Format(time.DateOnly), To: t.To.Format(time.DateOnly), Interval: string(t.Interval),
		Points:     make([]TrendPoint, 0, len(t.Points)),
		TTR:        trendTTRBySeverityOut(&t.TTR),
		Compliance: make([]TrendCompliance, 0, len(t.Compliance)),
	}
	if t.Team != nil {
		out.Team = &DashboardTeam{ID: t.Team.ID, Slug: t.Team.Slug, Name: t.Team.Name}
	}
	for i := range t.Points {
		p := &t.Points[i]
		out.Points = append(out.Points, TrendPoint{
			From: p.From.Format(time.DateOnly), To: p.To.Format(time.DateOnly),
			Days: p.Days, Reconstructed: p.Reconstructed,
			Active: dashboardCountsOut(&p.Active), Overdue: dashboardCountsOut(&p.Overdue),
			New: dashboardCountsOut(&p.New), Mitigated: dashboardCountsOut(&p.Mitigated),
			Remediated: dashboardCountsOut(&p.Remediated), RemediatedLate: dashboardCountsOut(&p.RemediatedLate),
			TTR: trendTTRBySeverityOut(&p.TTR),
		})
	}
	for _, b := range metrics.BucketRanges() {
		tb := TrendBucket{FromDays: b.From}
		if b.To > 0 {
			to := b.To
			tb.ToDays = &to
		}
		out.TTRBuckets = append(out.TTRBuckets, tb)
	}
	for i := range t.Compliance {
		c := &t.Compliance[i]
		out.Compliance = append(out.Compliance, TrendCompliance{
			Month: c.Month.Format(time.DateOnly),
			Met:   dashboardCountsOut(&c.Met), Late: dashboardCountsOut(&c.Late), Open: dashboardCountsOut(&c.Open),
		})
	}
	if !t.ComplianceAsOf.IsZero() {
		asOf := t.ComplianceAsOf
		out.ComplianceAsOf = &asOf
	}
	return out
}

// trendOptions parses the query of a trend.
func trendOptions(in *TrendsQuery) (metrics.TrendOptions, error) {
	opts := metrics.TrendOptions{Interval: metrics.Interval(in.Interval), Days: in.Days}
	parse := func(field, value string, dst *time.Time) error {
		if value == "" {
			return nil
		}
		t, err := time.Parse(time.DateOnly, value)
		if err != nil {
			return trendRangeError(&metrics.RangeError{Field: field, Reason: "must be a date (YYYY-MM-DD)"})
		}
		*dst = t
		return nil
	}
	if err := parse("from", in.From, &opts.From); err != nil {
		return opts, err
	}
	if err := parse("to", in.To, &opts.To); err != nil {
		return opts, err
	}
	return opts, nil
}

func trendRangeError(e *metrics.RangeError) error {
	return huma.Error422UnprocessableEntity("Invalid range.", &huma.ErrorDetail{
		Location: "query." + e.Field,
		Message:  e.Reason,
		Value:    map[string]any{"reason": "invalid", "field": e.Field},
	})
}

func registerTrends(api huma.API, svc *metrics.Service) {
	tags := []string{"Dashboards"}
	reply := func(t metrics.Trends, err error) (*TrendsOutput, error) {
		var re *metrics.RangeError
		if errors.As(err, &re) {
			return nil, trendRangeError(re)
		}
		if err != nil {
			return nil, dashboardError(err)
		}
		return &TrendsOutput{Body: trendsOut(&t)}, nil
	}
	// 503 query_timeout: a read longer than database.query_timeout.
	errs := []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable}

	huma.Register(api, huma.Operation{
		OperationID: "get-global-trends",
		Method:      http.MethodGet,
		Path:        "/dashboards/global/trends",
		Summary:     "Get the global trends",
		Description: "Daily history of the findings of every product the caller may view (finding.view), the time to remediate and the SLA compliance by due month; with tag, of the products with one of the tags as they are tagged today. Days are written just after midnight UTC; reconstructed days are marked.",
		Tags:        tags,
		Errors:      errs,
	}, func(ctx context.Context, in *GlobalTrendsInput) (*TrendsOutput, error) {
		opts, err := trendOptions(&in.TrendsQuery)
		if err != nil {
			return nil, err
		}
		opts.Tags = in.Tag
		return reply(svc.GlobalTrends(ctx, opts))
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-team-trends",
		Method:      http.MethodGet,
		Path:        "/dashboards/teams/{id}/trends",
		Summary:     "Get the trends of a team",
		Description: "The trends of the team's products that the caller may view (finding.view), as the products are assigned and tagged today. A team of which the caller may view no product answers 404.",
		Tags:        tags,
		Errors:      append(errs, http.StatusNotFound),
	}, func(ctx context.Context, in *TeamTrendsInput) (*TrendsOutput, error) {
		opts, err := trendOptions(&in.TrendsQuery)
		if err != nil {
			return nil, err
		}
		opts.Tags = in.Tag
		return reply(svc.TeamTrends(ctx, in.ID, opts))
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product-trends",
		Method:      http.MethodGet,
		Path:        "/dashboards/products/{id}/trends",
		Summary:     "Get the trends of a product",
		Description: "The trends of a product (finding.view on it).",
		Tags:        tags,
		Errors:      append(errs, http.StatusNotFound),
	}, func(ctx context.Context, in *TrendsIDInput) (*TrendsOutput, error) {
		opts, err := trendOptions(&in.TrendsQuery)
		if err != nil {
			return nil, err
		}
		return reply(svc.ProductTrends(ctx, in.ID, opts))
	})
}
