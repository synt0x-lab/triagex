package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// DashboardCounts are numbers of findings per effective severity, with their total.
type DashboardCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Unknown  int `json:"unknown" doc:"Not yet rated (needs a severity assessment)"`
	Total    int `json:"total"`
}

func dashboardCountsOut(c *metrics.Counts) DashboardCounts {
	return DashboardCounts{
		Critical: c.Get(severity.Critical), High: c.Get(severity.High), Medium: c.Get(severity.Medium),
		Low: c.Get(severity.Low), Info: c.Get(severity.Info), Unknown: c.Get(severity.Unknown), Total: c.Total(),
	}
}

// DashboardTriage counts the open findings by the triage states of their
// occurrences; a finding with occurrences in two states counts for both.
type DashboardTriage struct {
	New           DashboardCounts `json:"new"`
	Confirmed     DashboardCounts `json:"confirmed"`
	FalsePositive DashboardCounts `json:"false_positive"`
	RiskAccepted  DashboardCounts `json:"risk_accepted"`
	NotApplicable DashboardCounts `json:"not_applicable"`
	Duplicate     DashboardCounts `json:"duplicate"`
}

// DashboardTool counts the active findings reported by a tool.
type DashboardTool struct {
	Tool   string          `json:"tool" doc:"Exact tool name, as in the tool filter of the findings list"`
	Active DashboardCounts `json:"active"`
}

// DashboardTeam names a team.
type DashboardTeam struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// DashboardProduct names a product and its team.
type DashboardProduct struct {
	ID   int64         `json:"id"`
	Slug string        `json:"slug"`
	Name string        `json:"name"`
	Team DashboardTeam `json:"team"`
}

// DashboardAsset names an asset.
type DashboardAsset struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// DashboardRanked is an entry of a top list.
type DashboardRanked struct {
	Product *DashboardProduct `json:"product,omitempty" doc:"Global and team dashboards"`
	Asset   *DashboardAsset   `json:"asset,omitempty" doc:"Product dashboards"`
	Active  DashboardCounts   `json:"active"`
	Overdue DashboardCounts   `json:"overdue"`
}

// Dashboard is the current state of the findings the caller may view in a scope.
// Every number corresponds to a filter of the findings list.
type Dashboard struct {
	Scope   string            `json:"scope" enum:"global,team,product"`
	Team    *DashboardTeam    `json:"team,omitempty" doc:"Team dashboards"`
	Product *DashboardProduct `json:"product,omitempty" doc:"Product dashboards"`
	Live    bool              `json:"live" doc:"Computed for this request (product dashboards); otherwise read from summaries refreshed every few minutes"`
	AsOf    *time.Time        `json:"as_of,omitempty" doc:"When the numbers were computed: the oldest summary counted; absent while no summary exists"`
	// The windows of new and mitigated findings: calendar days in UTC.
	WeekFrom  time.Time `json:"week_from" doc:"00:00 UTC of the first of the last 7 days (findings list: first_seen_from or mitigated_from)"`
	MonthFrom time.Time `json:"month_from" doc:"00:00 UTC of the first of the last 30 days"`
	Products  int       `json:"products" doc:"Number of products counted"`
	Tags      []string  `json:"tags" nullable:"false" doc:"The tag filter applied, normalized (global and team dashboards; findings list: tag)"`

	Active         DashboardCounts     `json:"active" doc:"Open, new or confirmed on an active or maintained version, not if the asset, product or team is archived (findings list: counted=true)"`
	Overdue        DashboardCounts     `json:"overdue" doc:"Active and past the SLA due date (sla_status=overdue)"`
	DueSoon        DashboardCounts     `json:"due_soon" doc:"Active and within the SLA warning period (sla_status=due_soon)"`
	Triage         DashboardTriage     `json:"triage" doc:"Open findings by triage state (status=open&triage=STATE)"`
	NewWeek        DashboardCounts     `json:"new_week" doc:"First seen since week_from"`
	NewMonth       DashboardCounts     `json:"new_month" doc:"First seen since month_from"`
	MitigatedWeek  DashboardCounts     `json:"mitigated_week" doc:"Open in no version, the last occurrence mitigated since week_from"`
	MitigatedMonth DashboardCounts     `json:"mitigated_month" doc:"Open in no version, the last occurrence mitigated since month_from"`
	KEV            DashboardCounts     `json:"kev" doc:"Active findings whose CVE is in the CISA KEV catalog (counted=true&kev=true)"`
	Priorities     DashboardPriorities `json:"priorities" doc:"Active findings per priority band of the risk score (counted=true&priority=pN), with the thresholds in force when the summaries were refreshed"`

	Tools         []DashboardTool   `json:"tools" nullable:"false" doc:"Tools with the most active findings (at most 20); a finding of two tools counts for both"`
	TopBySeverity []DashboardRanked `json:"top_by_severity" nullable:"false" doc:"At most 10 products (assets on product dashboards) with the most active findings, ranked by critical, then high, medium and low"`
	TopByOverdue  []DashboardRanked `json:"top_by_overdue" nullable:"false" doc:"At most 10 products (assets) with the most overdue findings"`
}

// DashboardPriorities are counts per priority band, by effective severity.
type DashboardPriorities struct {
	P1 DashboardCounts `json:"p1"`
	P2 DashboardCounts `json:"p2"`
	P3 DashboardCounts `json:"p3"`
	P4 DashboardCounts `json:"p4"`
}

// DashboardOutput returns a dashboard.
type DashboardOutput struct {
	Body Dashboard
}

func dashboardProductOut(p *metrics.ProductRef) *DashboardProduct {
	if p == nil {
		return nil
	}
	return &DashboardProduct{
		ID: p.ID, Slug: p.Slug, Name: p.Name,
		Team: DashboardTeam{ID: p.Team.ID, Slug: p.Team.Slug, Name: p.Team.Name},
	}
}

func rankedOut(entries []metrics.Ranked) []DashboardRanked {
	out := make([]DashboardRanked, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		r := DashboardRanked{
			Product: dashboardProductOut(e.Product),
			Active:  dashboardCountsOut(&e.Active), Overdue: dashboardCountsOut(&e.Overdue),
		}
		if e.Asset != nil {
			r.Asset = &DashboardAsset{ID: e.Asset.ID, Type: e.Asset.Type, Name: e.Asset.Name}
		}
		out = append(out, r)
	}
	return out
}

func dashboardOut(d *metrics.Dashboard) Dashboard {
	out := Dashboard{
		Scope: string(d.Kind), Product: dashboardProductOut(d.Product), Live: d.Live,
		WeekFrom: d.WeekFrom, MonthFrom: d.MonthFrom, Products: d.Products, Tags: nonNilStrings(d.Tags),
		Active: dashboardCountsOut(&d.Active), Overdue: dashboardCountsOut(&d.Overdue),
		DueSoon: dashboardCountsOut(&d.DueSoon),
		Triage: DashboardTriage{
			New: dashboardCountsOut(&d.Triage.New), Confirmed: dashboardCountsOut(&d.Triage.Confirmed),
			FalsePositive: dashboardCountsOut(&d.Triage.FalsePositive),
			RiskAccepted:  dashboardCountsOut(&d.Triage.RiskAccepted),
			NotApplicable: dashboardCountsOut(&d.Triage.NotApplicable),
			Duplicate:     dashboardCountsOut(&d.Triage.Duplicate),
		},
		NewWeek: dashboardCountsOut(&d.NewWeek), NewMonth: dashboardCountsOut(&d.NewMonth),
		MitigatedWeek: dashboardCountsOut(&d.MitigatedWeek), MitigatedMonth: dashboardCountsOut(&d.MitigatedMonth),
		KEV: dashboardCountsOut(&d.KEV),
		Priorities: DashboardPriorities{
			P1: dashboardCountsOut(&d.Priority[0]), P2: dashboardCountsOut(&d.Priority[1]),
			P3: dashboardCountsOut(&d.Priority[2]), P4: dashboardCountsOut(&d.Priority[3]),
		},
		Tools:         make([]DashboardTool, 0, len(d.Tools)),
		TopBySeverity: rankedOut(d.TopBySeverity), TopByOverdue: rankedOut(d.TopByOverdue),
	}
	if d.Team != nil {
		out.Team = &DashboardTeam{ID: d.Team.ID, Slug: d.Team.Slug, Name: d.Team.Name}
	}
	if !d.AsOf.IsZero() {
		asOf := d.AsOf
		out.AsOf = &asOf
	}
	for i := range d.Tools {
		out.Tools = append(out.Tools, DashboardTool{Tool: d.Tools[i].Tool, Active: dashboardCountsOut(&d.Tools[i].Active)})
	}
	return out
}

// dashboardError maps an error of the metrics service.
func dashboardError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, metrics.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.Is(err, metrics.ErrQueryTimeout):
		return unavailable("The dashboard took too long to compute; try again later.", metrics.ReasonQueryTimeout, 0)
	case errors.Is(err, metrics.ErrBusy):
		return unavailable("You already have a live product dashboard loading, or the server has as many as it allows; try again in a moment.", metrics.ReasonBusy, 2*time.Second)
	default:
		return err
	}
}

// TagFilter is the product tag filter of the global and team dashboards and
// trends.
type TagFilter struct {
	Tag []string `query:"tag,explode" maxItems:"20" doc:"Only products with any of these tags (key or key:value); unknown tags match nothing"`
}

// TeamDashboardInput is the request of the get-team-dashboard operation.
type TeamDashboardInput struct {
	IDPath
	TagFilter
}

func registerDashboards(api huma.API, svc *metrics.Service) {
	tags := []string{"Dashboards"}
	reply := func(d metrics.Dashboard, err error) (*DashboardOutput, error) {
		var re *metrics.RangeError
		if errors.As(err, &re) {
			return nil, trendRangeError(re)
		}
		if err != nil {
			return nil, dashboardError(err)
		}
		return &DashboardOutput{Body: dashboardOut(&d)}, nil
	}

	huma.Register(api, huma.Operation{
		OperationID: "get-global-dashboard",
		Method:      http.MethodGet,
		Path:        "/dashboards/global",
		Summary:     "Get the global dashboard",
		Description: "The findings of every product the caller may view (finding.view): the whole instance for security roles, the own teams' products for team roles; with tag, only the products with one of the tags. Read from summaries refreshed every few minutes (as_of); empty for a caller who may view no product. A read longer than database.query_timeout answers 503 query_timeout.",
		Tags:        tags,
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *TagFilter) (*DashboardOutput, error) {
		return reply(svc.Global(ctx, metrics.DashboardOptions{Tags: in.Tag}))
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-team-dashboard",
		Method:      http.MethodGet,
		Path:        "/dashboards/teams/{id}",
		Summary:     "Get the dashboard of a team",
		Description: "The findings of the team's products that the caller may view (finding.view), from the summaries (as_of); with tag, only the products with one of the tags. A team of which the caller may view no product answers 404; a read longer than database.query_timeout 503 query_timeout.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *TeamDashboardInput) (*DashboardOutput, error) {
		return reply(svc.Team(ctx, in.ID, metrics.DashboardOptions{Tags: in.Tag}))
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-product-dashboard",
		Method:      http.MethodGet,
		Path:        "/dashboards/products/{id}",
		Summary:     "Get the dashboard of a product",
		Description: "The findings of a product (finding.view on it), computed live, with the assets ranked. One runs per user and four per server at a time: others answer 503 busy with Retry-After at once; a computation longer than database.query_timeout answers 503 query_timeout.",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusServiceUnavailable},
	}, func(ctx context.Context, in *IDPath) (*DashboardOutput, error) {
		return reply(svc.Product(ctx, in.ID))
	})
}
