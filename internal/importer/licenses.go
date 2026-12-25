package importer

import (
	"context"
	"database/sql"
	"strings"

	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/license"
	licensedb "github.com/synt0x-lab/triagex/internal/license/db"
)

// addLicenseFindings evaluates the components of each applied slot with the license
// policy in force and adds the license findings to the slot's import, in the tool's
// scope: a full scan mitigates the license findings of components it no
// longer lists, like any other finding. They count in the scan's stats.
func addLicenseFindings(ctx context.Context, tx *sql.Tx, tool string, imports []*finding.Import, inventories []*component.Import, stats *Stats) error {
	policy, err := license.Load(ctx, licensedb.New(tx))
	if err != nil {
		return err
	}
	ev := license.NewEvaluator(&policy.Policy)
	for i, inv := range inventories {
		if inv == nil || imports[i] == nil {
			continue
		}
		if err := addEvaluated(ctx, ev, tool, inv.Components(), imports[i], stats.add); err != nil {
			return err
		}
	}
	return nil
}

// addEvaluated adds the license findings of components to imp, each once (two
// versions of a package with the same license are one finding); added, if not nil,
// sees each.
func addEvaluated(ctx context.Context, ev *license.Evaluator, tool string, comps []*parser.Component, imp *finding.Import, added func(*parser.Finding)) error {
	seen := map[string]bool{}
	for _, c := range comps {
		fs, err := ev.Findings(tool, c)
		if err != nil {
			return err
		}
		for i := range fs {
			key := strings.Join(fs[i].Identity.Components, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			if err := imp.Add(ctx, &fs[i]); err != nil {
				return err
			}
			if added != nil {
				added(&fs[i])
			}
		}
	}
	return nil
}
