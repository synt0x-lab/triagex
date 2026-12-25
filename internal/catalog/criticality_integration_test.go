//go:build integration

package catalog_test

import (
	"errors"
	"testing"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

// Lowering a criticality lengthens the deadlines of the open findings, so it needs
// catalog.manage in the global scope; raising it stays with the team.
func TestLoweringCriticalityNeedsTheGlobalScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.product(t, e.team(t, "team", "Team").ID, "app", "App") // medium
	inherits := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/inherits")
	own := e.asset(t, p.ID, catalog.AssetRepository, "https://github.com/acme/own")

	// A Team Owner: catalog.manage on the team, not globally.
	team := catalog.NewService(catalog.Options{
		DB: e.db, Authorizer: globalDenied{policy: e.policy, perm: authz.CatalogManage},
	})
	crit := func(c catalog.Criticality) *catalog.Criticality { return &c }
	lowered := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, catalog.ErrCriticalityLowered) || !errors.Is(err, authz.ErrForbidden) {
			t.Errorf("%s = %v, want ErrCriticalityLowered", name, err)
		}
	}
	allowed := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s = %v, want allowed", name, err)
		}
	}

	// Raising and keeping are the team's.
	_, err := team.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Criticality: crit(catalog.CriticalityHigh)})
	allowed("product medium → high", err)
	_, err = team.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Criticality: crit(catalog.CriticalityHigh)})
	allowed("product high → high", err)
	_, err = team.UpdateAsset(e.ctx, own.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityCritical)})
	allowed("asset inherit (high) → critical", err)
	// An asset created with a low criticality: setting it at creation is the team's.
	_, err = team.CreateAsset(e.ctx, catalog.AssetInput{
		ProductID: p.ID, Type: catalog.AssetRepository, Identifier: "https://github.com/acme/new", Criticality: catalog.CriticalityLow,
	})
	allowed("asset created low", err)

	// Lowering is not, also through inherit or the product of inheriting assets.
	_, err = team.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Criticality: crit(catalog.CriticalityLow)})
	lowered("product high → low", err)
	_, err = team.UpdateAsset(e.ctx, inherits.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityMedium)})
	lowered("asset inherit (high) → medium", err)
	_, err = team.UpdateAsset(e.ctx, own.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityInherit)})
	lowered("asset critical → inherit (high)", err)
	// Other changes in the same request do not happen either.
	_, err = team.UpdateAsset(e.ctx, own.ID, catalog.AssetPatch{Name: ptr("renamed"), Criticality: crit(catalog.CriticalityLow)})
	lowered("asset rename + critical → low", err)
	if a, _ := e.svc.GetAsset(e.ctx, own.ID); a.Name == "renamed" || a.Criticality != catalog.CriticalityCritical {
		t.Errorf("after the refused change: %q %s", a.Name, a.Criticality)
	}
	// Switching to inherit without lowering is the team's.
	_, err = team.UpdateAsset(e.ctx, inherits.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityHigh)})
	allowed("asset inherit (high) → high", err)
	_, err = team.UpdateAsset(e.ctx, inherits.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityInherit)})
	allowed("asset high → inherit (high)", err)

	// The security team lowers.
	_, err = e.svc.UpdateProduct(e.ctx, p.ID, catalog.ProductPatch{Criticality: crit(catalog.CriticalityLow)})
	allowed("global: product high → low", err)
	_, err = e.svc.UpdateAsset(e.ctx, own.ID, catalog.AssetPatch{Criticality: crit(catalog.CriticalityInherit)})
	allowed("global: asset critical → inherit (low)", err)
}
