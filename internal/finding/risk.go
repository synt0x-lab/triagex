package finding

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Risk is the stored risk score of a finding and its priority band under the
// policy in force.
type Risk struct {
	Score    int
	Priority risk.Priority
}

// riskOf returns the risk of a stored score; nil without one (a finding written by
// a transaction that has not committed its score yet).
func riskOf(score sql.NullInt16, pr *risk.Priorities) *Risk {
	if !score.Valid {
		return nil
	}
	return &Risk{Score: int(score.Int16), Priority: pr.PriorityOf(int(score.Int16))}
}

// RiskBreakdown explains a finding's score: its inputs and how the policy in force
// weighs them.
type RiskBreakdown struct {
	risk.Breakdown
	Inputs risk.Inputs
	// FormulaVersion is risk.FormulaVersion.
	FormulaVersion int
	// Pending reports that the stored score differs from the breakdown: a change of
	// the policy or of the asset's context is still being applied.
	Pending bool
}

// riskBreakdown computes the breakdown of a finding read by Get.
func (s *Service) riskBreakdown(ctx context.Context, q *db.Queries, row *db.GetFindingRow, p *risk.Policy, level severity.Level) (*RiskBreakdown, error) {
	tags, err := q.ListEffectiveTagsOfAsset(ctx, db.ListEffectiveTagsOfAssetParams{AssetID: row.AssetID})
	if err != nil {
		return nil, fmt.Errorf("finding: reading the tags of asset %d: %w", row.AssetID, err)
	}
	criticality := row.AssetCriticality
	if criticality == "inherit" {
		criticality = row.ProductCriticality
	}
	in := risk.Inputs{
		Severity: level, KEV: row.Kev, EPSSBand: intOf(row.EpssBand),
		Criticality: criticality, Exposure: row.AssetExposure, Environment: row.AssetEnvironment, Tags: tags,
	}
	b := &RiskBreakdown{Breakdown: p.Compute(&in), Inputs: in, FormulaVersion: risk.FormulaVersion}
	b.Pending = !row.RiskScore.Valid || int(row.RiskScore.Int16) != b.Score
	return b, nil
}

// intOf reads an integer column that sqlc types as any: -1 when it is NULL.
func intOf(v any) int {
	switch n := v.(type) {
	case int64:
		return int(n)
	case []byte:
		if i, err := strconv.Atoi(string(n)); err == nil {
			return i
		}
	}
	return -1
}
