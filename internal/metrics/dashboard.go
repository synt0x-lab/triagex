package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/metrics/db"
)

// DashboardOptions filter the global and team dashboards.
type DashboardOptions struct {
	// Tags count only the products with any of these tags; unknown tags
	// match nothing.
	Tags []string
}

// global is Global without its bounds.
func (s *Service) global(ctx context.Context, opts DashboardOptions) (Dashboard, error) {
	tags, err := normalizeTags(opts.Tags)
	if err != nil {
		return Dashboard{}, err
	}
	all, products, err := s.globalScope(ctx)
	if err != nil {
		return Dashboard{}, err
	}
	if all, products, err = s.filterByTags(ctx, tags, all, products); err != nil {
		return Dashboard{}, err
	}
	d := Dashboard{Kind: KindGlobal, Tags: tags}
	err = s.summarize(ctx, &d, products, all)
	return d, err
}

// team is Team without its bounds.
func (s *Service) team(ctx context.Context, teamID int64, opts DashboardOptions) (Dashboard, error) {
	tags, err := normalizeTags(opts.Tags)
	if err != nil {
		return Dashboard{}, err
	}
	team, products, err := s.teamScope(ctx, teamID)
	if err != nil {
		return Dashboard{}, err
	}
	if _, products, err = s.filterByTags(ctx, tags, false, products); err != nil {
		return Dashboard{}, err
	}
	d := Dashboard{Kind: KindTeam, Team: &team, Tags: tags}
	err = s.summarize(ctx, &d, products, false)
	return d, err
}

// normalizeTags validates the tag filter of a dashboard or trend.
func normalizeTags(tags []string) ([]string, error) {
	out, err := catalog.NormalizeTags("tag", tags, catalog.MaxTagFilterValues)
	var ve *catalog.ValidationError
	if errors.As(err, &ve) {
		return nil, &RangeError{Field: ve.Field, Reason: ve.Reason}
	}
	return out, err
}

// filterByTags narrows a resolved scope (all, or the caller's products) to the
// products with any of the tags; without tags it returns the scope unchanged. The
// result is never all: the tagged products are listed.
func (s *Service) filterByTags(ctx context.Context, tags []string, all bool, products []int64) (bool, []int64, error) {
	if len(tags) == 0 {
		return all, products, nil
	}
	tagged, err := db.New(s.reader).ListTaggedProductIDs(ctx, tags)
	if err != nil {
		return false, nil, fmt.Errorf("metrics: reading tagged products: %w", err)
	}
	if all {
		return false, tagged, nil
	}
	out := make([]int64, 0, len(tagged))
	for _, id := range tagged {
		if slices.Contains(products, id) {
			out = append(out, id)
		}
	}
	return false, out, nil
}

// globalScope resolves the caller's finding.view scope: all is set for a global
// scope, products lists the visible products otherwise.
func (s *Service) globalScope(ctx context.Context) (all bool, products []int64, err error) {
	scope, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil {
		return false, nil, err
	}
	if scope.All {
		return true, nil, nil
	}
	products, err = s.visibleProducts(ctx, scope)
	return false, products, err
}

// teamScope returns a team and its products that the caller may view findings of. A
// team without such products is ErrNotFound, like a missing one, unless the caller
// sees the whole team.
func (s *Service) teamScope(ctx context.Context, teamID int64) (TeamRef, []int64, error) {
	q := db.New(s.reader)
	team, err := q.GetTeam(ctx, teamID)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamRef{}, nil, ErrNotFound
	}
	if err != nil {
		return TeamRef{}, nil, fmt.Errorf("metrics: reading team %d: %w", teamID, err)
	}
	products, err := q.ListProductIDsOfTeams(ctx, []int64{teamID})
	if err != nil {
		return TeamRef{}, nil, fmt.Errorf("metrics: reading products of team %d: %w", teamID, err)
	}
	err = s.authz.Authorize(ctx, authz.FindingView, authz.Team(teamID))
	switch {
	case errors.Is(err, authz.ErrForbidden):
		// Products of the team visible through product-level roles only.
		scope, err := s.authz.Scope(ctx, authz.FindingView)
		if err != nil {
			return TeamRef{}, nil, err
		}
		products = slices.DeleteFunc(products, func(id int64) bool { return !slices.Contains(scope.ProductIDs, id) })
		if len(products) == 0 {
			return TeamRef{}, nil, ErrNotFound
		}
	case err != nil:
		return TeamRef{}, nil, err
	}
	return TeamRef{ID: team.ID, Slug: team.Slug, Name: team.Name}, products, nil
}

// product is Product without its bounds.
func (s *Service) product(ctx context.Context, productID int64) (Dashboard, error) {
	q := db.New(s.reader)
	ref, err := s.authorizeProduct(ctx, q, productID)
	if err != nil {
		return Dashboard{}, err
	}
	now := s.now()
	n, err := aggregate(ctx, s.reader, productID, now)
	if err != nil {
		return Dashboard{}, err
	}
	d := Dashboard{Kind: KindProduct, Product: &ref, Live: true, AsOf: now, Products: 1, Numbers: n.Numbers}
	d.WeekFrom, d.MonthFrom = windows(dayOf(now))
	d.Tools = topTools(n.tools)

	ids := make([]int64, 0, len(n.assets))
	for id := range n.assets {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		assets, err := q.ListAssetsOfProduct(ctx, db.ListAssetsOfProductParams{ProductID: productID, Ids: ids})
		if err != nil {
			return Dashboard{}, fmt.Errorf("metrics: reading assets of product %d: %w", productID, err)
		}
		for _, a := range assets {
			n.assets[a.ID].Asset = &AssetRef{ID: a.ID, Type: a.Type, Name: a.Name}
		}
	}
	entries := make([]Ranked, 0, len(n.assets))
	for _, a := range n.assets {
		entries = append(entries, *a)
	}
	d.TopBySeverity, d.TopByOverdue = rank(entries, func(r *Ranked) string { return r.Asset.Name })
	return d, nil
}

// authorizeProduct reads a product the caller may view findings of; others are
// ErrNotFound.
func (s *Service) authorizeProduct(ctx context.Context, q *db.Queries, productID int64) (ProductRef, error) {
	p, err := q.GetProduct(ctx, productID)
	if errors.Is(err, sql.ErrNoRows) {
		return ProductRef{}, ErrNotFound
	}
	if err != nil {
		return ProductRef{}, fmt.Errorf("metrics: reading product %d: %w", productID, err)
	}
	err = s.authz.Authorize(ctx, authz.FindingView, authz.Product(p.TeamID, p.ID))
	if errors.Is(err, authz.ErrForbidden) {
		return ProductRef{}, ErrNotFound
	}
	if err != nil {
		return ProductRef{}, err
	}
	refs, err := s.productRefs(ctx, q, []int64{p.ID})
	if err != nil {
		return ProductRef{}, err
	}
	return refs[p.ID], nil
}

// visibleProducts resolves a non-global scope to product IDs, like the findings
// list (finding.Service.listProducts).
func (s *Service) visibleProducts(ctx context.Context, scope authz.Filter) ([]int64, error) {
	ids := slices.Clone(scope.ProductIDs)
	if len(scope.TeamIDs) > 0 {
		of, err := db.New(s.reader).ListProductIDsOfTeams(ctx, scope.TeamIDs)
		if err != nil {
			return nil, fmt.Errorf("metrics: reading products of teams: %w", err)
		}
		ids = append(ids, of...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// summarize fills d from the summaries of products (all of them when all is set).
func (s *Service) summarize(ctx context.Context, d *Dashboard, products []int64, all bool) error {
	q := db.New(s.reader)
	d.WeekFrom, d.MonthFrom = windows(dayOf(s.now()))
	if !all && len(products) == 0 {
		return nil
	}

	var (
		severities []db.MetricsSeverity
		refreshed  []db.MetricsProduct
		err        error
	)
	if all {
		var n int64
		if n, err = q.CountProducts(ctx); err != nil {
			return fmt.Errorf("metrics: counting products: %w", err)
		}
		d.Products = int(n)
		severities, err = q.ListSeverities(ctx)
	} else {
		d.Products = len(products)
		severities, err = q.ListSeveritiesOf(ctx, products)
	}
	if err != nil {
		return fmt.Errorf("metrics: reading summaries: %w", err)
	}
	if all {
		refreshed, err = q.ListRefreshed(ctx)
	} else {
		refreshed, err = q.ListRefreshedOf(ctx, products)
	}
	if err != nil {
		return fmt.Errorf("metrics: reading summary times: %w", err)
	}
	// "As of" is the oldest summary; the windows are those of the newest (during the
	// daily rebuild, products not yet rebuilt are a day behind).
	var day time.Time
	for i, r := range refreshed {
		if i == 0 || r.RefreshedAt.Before(d.AsOf) {
			d.AsOf = r.RefreshedAt
		}
		if r.Day.After(day) {
			day = r.Day
		}
	}
	if !day.IsZero() {
		d.WeekFrom, d.MonthFrom = windows(dayOf(day))
	}

	perProduct := map[int64]*Ranked{}
	for i := range severities {
		r := &severities[i]
		n := numbersOf(r)
		d.add(&n)
		p := perProduct[r.ProductID]
		if p == nil {
			p = &Ranked{}
			perProduct[r.ProductID] = p
		}
		p.Active.add(&n.Active)
		p.Overdue.add(&n.Overdue)
	}

	tools := map[string]*Counts{}
	addTool := func(tool, severity string, active int64) {
		c := tools[tool]
		if c == nil {
			c = &Counts{}
			tools[tool] = c
		}
		c.set(severity, int(active))
	}
	if all {
		rows, err := q.SumTools(ctx)
		if err != nil {
			return fmt.Errorf("metrics: reading tool summaries: %w", err)
		}
		for _, r := range rows {
			addTool(r.Tool, r.Severity, r.Active)
		}
	} else {
		rows, err := q.SumToolsOf(ctx, products)
		if err != nil {
			return fmt.Errorf("metrics: reading tool summaries: %w", err)
		}
		for _, r := range rows {
			addTool(r.Tool, r.Severity, r.Active)
		}
	}
	d.Tools = topTools(tools)

	// Names break ties of the ranking.
	entries := make([]Ranked, 0, len(perProduct))
	ids := make([]int64, 0, len(perProduct))
	for id, p := range perProduct {
		p.Product = &ProductRef{ID: id}
		entries = append(entries, *p)
		ids = append(ids, id)
	}
	refs, err := s.productRefs(ctx, q, ids)
	if err != nil {
		return err
	}
	for i := range entries {
		if ref, ok := refs[entries[i].Product.ID]; ok {
			entries[i].Product = &ref
		}
	}
	d.TopBySeverity, d.TopByOverdue = rank(entries, func(r *Ranked) string { return r.Product.Name })
	return nil
}

// productRefs names products with their teams.
func (s *Service) productRefs(ctx context.Context, q *db.Queries, ids []int64) (map[int64]ProductRef, error) {
	out := make(map[int64]ProductRef, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.ListProductsByID(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("metrics: reading products: %w", err)
	}
	for _, r := range rows {
		out[r.ID] = ProductRef{
			ID: r.ID, Slug: r.Slug, Name: r.Name,
			Team: TeamRef{ID: r.TeamID, Slug: r.TeamSlug, Name: r.TeamName},
		}
	}
	return out, nil
}
