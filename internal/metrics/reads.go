package metrics

import (
	"context"

	"github.com/synt0x-lab/triagex/internal/auth"
)

// The dashboard and trend reads. Their queries go through s.reader and are bounded by
// the query timeout (ErrQueryTimeout); live product dashboards are limited per user
// and per instance (ErrBusy).

// Global returns the dashboard of every product the caller may view findings of: the
// whole instance for a global scope, the own teams' and products' otherwise. A caller
// who may view nothing gets an empty dashboard. With tags, only the products with
// one of them count.
func (s *Service) Global(ctx context.Context, opts DashboardOptions) (Dashboard, error) {
	d, err := s.global(ctx, opts)
	return d, timeoutErr(err)
}

// Team returns the dashboard of a team's products that the caller may view findings
// of. A team without such products is ErrNotFound, like a missing one, unless the
// caller sees the whole team (which may have no products yet).
func (s *Service) Team(ctx context.Context, teamID int64, opts DashboardOptions) (Dashboard, error) {
	d, err := s.team(ctx, teamID, opts)
	return d, timeoutErr(err)
}

// Product returns the live dashboard of a product, ranking its assets; ErrNotFound
// for products the caller may not view findings of. At most one runs per user and
// four per instance; others fail at once with ErrBusy.
func (s *Service) Product(ctx context.Context, productID int64) (Dashboard, error) {
	var user int64 // 0 without a principal (CLI, jobs)
	if p, ok := auth.PrincipalFrom(ctx); ok {
		user = p.UserID
	}
	release, err := s.live.acquire(user)
	if err != nil {
		return Dashboard{}, err
	}
	defer release()
	d, err := s.product(ctx, productID)
	return d, timeoutErr(err)
}

// GlobalTrends returns the trends of every product the caller may view findings of.
func (s *Service) GlobalTrends(ctx context.Context, opts TrendOptions) (Trends, error) {
	t, err := s.globalTrends(ctx, opts)
	return t, timeoutErr(err)
}

// TeamTrends returns the trends of a team's products that the caller may view
// findings of; scope and ErrNotFound as for Team.
func (s *Service) TeamTrends(ctx context.Context, teamID int64, opts TrendOptions) (Trends, error) {
	t, err := s.teamTrends(ctx, teamID, opts)
	return t, timeoutErr(err)
}

// ProductTrends returns the trends of a product; ErrNotFound as for Product.
func (s *Service) ProductTrends(ctx context.Context, productID int64, opts TrendOptions) (Trends, error) {
	t, err := s.productTrends(ctx, productID, opts)
	return t, timeoutErr(err)
}
