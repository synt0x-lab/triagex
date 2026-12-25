package catalog

import (
	"context"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/authz"
)

// ErrCriticalityLowered means that someone without catalog.manage in the global scope lowers the
// effective criticality of an existing product or asset, which lengthens or stops the
// deadlines of its open findings. It wraps authz.ErrForbidden.
var ErrCriticalityLowered = fmt.Errorf("catalog: lowering a criticality needs the global scope: %w", authz.ErrForbidden)

// ReasonCriticalityLowered is the reason of ErrCriticalityLowered in the API.
const ReasonCriticalityLowered = "criticality_lowered"

// criticalityRank orders the effective criticalities: critical > high > medium > low.
func criticalityRank(c Criticality) int {
	switch c {
	case CriticalityCritical:
		return 4
	case CriticalityHigh:
		return 3
	case CriticalityMedium:
		return 2
	case CriticalityLow:
		return 1
	}
	return 0
}

// authorizeCriticality allows a change of an effective criticality from cur to next:
// raising it, or keeping it, needs nothing beyond the caller's right to change the
// object; lowering it needs catalog.manage in the global scope (the security team),
// like a product's report quota. The caller can already see the object and
// its criticality, so the answer reveals nothing.
func (s *Service) authorizeCriticality(ctx context.Context, cur, next Criticality) error {
	if criticalityRank(next) >= criticalityRank(cur) {
		return nil
	}
	err := s.authz.Authorize(ctx, authz.CatalogManage, authz.Global)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrCriticalityLowered
	}
	return err
}
