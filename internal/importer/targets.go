package importer

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// Several scan targets per report: a Nessus report covers many hosts, a
// ZAP or Burp report several web applications. Each target is resolved to an asset and
// version like the single target of other reports, and the report's findings are
// applied per target, in one transaction.

// TargetStatus is what processing did with one target of a scan.
type TargetStatus string

// Target statuses.
const (
	// TargetApplied: the findings of the target were applied.
	TargetApplied TargetStatus = "applied"
	// TargetSuperseded: a later scan of one of the target's scopes was applied first;
	// the target was left unchanged.
	TargetSuperseded TargetStatus = "superseded"
)

// slot is one asset and version a scan is applied to: one or more report targets
// whose identities normalize to the same asset and version.
type slot struct {
	target catalog.ImportTarget
	// reportTargets are the indexes in parser.Report.Targets that map to the slot.
	reportTargets []int
	resolved      catalog.ResolvedTarget
	findings      int
	// partial: findings missing from the report are not mitigated for the slot,
	// because the credentialed checks of one of its report targets failed.
	partial bool
	// unknown: the slot's asset does not exist and target.ExistingOnly kept the
	// import from creating it; the slot is dropped before applying.
	unknown bool
}

// plan is the result of planning a scan's targets.
type plan struct {
	slots []*slot
	// route maps a report target index to its slot; -1: not imported (another
	// target than the asset named on upload).
	route []int
	// otherFindings counts the findings of the targets that are not imported.
	otherFindings int
	// unknown are the dropped targets that had findings, sorted by identity: the
	// unknown_target warnings.
	unknown []catalog.ImportTarget
}

// maxUnknownTargetWarnings bounds the unknown_target warnings of a scan; the stats
// count all of them.
const maxUnknownTargetWarnings = 20

// planTargets determines the assets and versions of a scan from the upload and the
// report's targets; perTarget counts the report's findings per target.
//
//   - An asset named on upload is the scan's single target. A report with several
//     targets must contain it: only its findings are imported, the others are
//     skipped as other_target (a ZAP report lists third-party sites the spider
//     reached). A report with one target or none is imported into the named asset
//     whatever its target says, as before.
//   - Otherwise every target of the report is one, and each must be identified.
//     Targets that normalize to the same asset and version are merged.
//   - A version named on upload applies to every target; else each target's version
//     from the report (when the target's asset type has versions), else the asset's
//     default version.
//
// When the report has several targets and no asset was named on upload, a target
// creates its asset only if it has findings and the report is not a DAST report:
// a clean target has nothing to close where nothing was imported, and the
// origins of a DAST report include third-party sites. Such targets are applied to
// existing assets only. A target whose credentialed checks failed is partial.
func planTargets(row *db.GetScanForProcessingRow, rep *parser.Report, perTarget []int, maxTargets int) (*plan, error) {
	p, err := routeTargets(row, rep, perTarget, maxTargets)
	if err != nil {
		return nil, err
	}
	if row.RequestedAssetType == "" && len(p.slots) > 1 {
		dast := parser.Format(row.Format).DAST()
		for _, sl := range p.slots {
			sl.target.ExistingOnly = dast || sl.findings == 0
		}
	}
	for _, w := range rep.Warnings {
		if w.Code == parser.WarnCredentialedChecksFailed && w.Target >= 0 && w.Target < len(p.route) && p.route[w.Target] >= 0 {
			p.slots[p.route[w.Target]].partial = true
		}
	}
	return p, nil
}

// routeTargets maps the report's targets to slots (see planTargets).
func routeTargets(row *db.GetScanForProcessingRow, rep *parser.Report, perTarget []int, maxTargets int) (*plan, error) {
	p := &plan{route: make([]int, len(rep.Targets))}
	for i := range p.route {
		p.route[i] = -1
	}
	add := func(t catalog.ImportTarget, index int) {
		at := slices.IndexFunc(p.slots, func(s *slot) bool {
			return s.target.AssetType == t.AssetType && s.target.IdentityKey == t.IdentityKey &&
				s.target.Version == t.Version && s.target.VersionKind == t.VersionKind
		})
		if at < 0 {
			p.slots = append(p.slots, &slot{target: t})
			at = len(p.slots) - 1
		}
		if index >= 0 {
			p.slots[at].reportTargets = append(p.slots[at].reportTargets, index)
			p.slots[at].findings += perTarget[index]
			p.route[index] = at
		}
	}
	base := catalog.ImportTarget{ProductID: row.ProductID, ScanID: row.ID, ScannedAt: row.UploadedAt}

	if row.RequestedAssetType != "" {
		// Normalized when the upload was accepted.
		named := base
		named.AssetType, named.IdentityKey = catalog.AssetType(row.RequestedAssetType), row.RequestedAsset
		if len(rep.Targets) <= 1 {
			var found parser.Target
			if len(rep.Targets) == 1 {
				found = rep.Targets[0]
			}
			if err := setVersion(&named, row, found); err != nil {
				return nil, err
			}
			index := -1 // a report without targets has no findings
			if len(rep.Targets) == 1 {
				index = 0
			}
			add(named, index)
			return p, nil
		}
		for i, found := range rep.Targets {
			if found.AssetType != named.AssetType || found.Identifier == "" {
				continue
			}
			if key, err := catalog.NormalizeIdentity(found.AssetType, found.Identifier); err != nil || key != named.IdentityKey {
				continue
			}
			t := named
			if err := setVersion(&t, row, found); err != nil {
				return nil, err
			}
			add(t, i)
		}
		switch {
		case len(p.slots) > maxTargets:
			return nil, fail(CodeTooManyTargets, "the report has more than %d scan targets (import.max_targets_per_scan)", maxTargets)
		case len(p.slots) == 0:
			return nil, fail(CodeTargetNotInReport, "the report has %d scan targets and none of them is the asset named on upload; upload without an asset to import all of them", len(rep.Targets))
		}
		for i, at := range p.route {
			if at < 0 {
				p.otherFindings += perTarget[i]
			}
		}
		return p, nil
	}

	if len(rep.Targets) == 0 {
		return nil, fail(CodeNoAsset, "the report does not name the scanned asset; name it on upload (asset_type, asset)")
	}
	for i, found := range rep.Targets {
		if found.AssetType == "" || found.Identifier == "" {
			if len(rep.Targets) == 1 {
				return nil, fail(CodeNoAsset, "the report does not name the scanned asset; name it on upload (asset_type, asset)")
			}
			return nil, fail(CodeNoAsset, "scan target %d of %d in the report is not identified; name the asset on upload to import one target", i+1, len(rep.Targets))
		}
		key, err := catalog.NormalizeIdentity(found.AssetType, found.Identifier)
		if err != nil {
			return nil, fail(CodeNoAsset, "a scan target found in the report is not a valid %s identifier; name the asset on upload (asset_type, asset)", found.AssetType)
		}
		t := base
		t.AssetType, t.IdentityKey = found.AssetType, key
		if err := setVersion(&t, row, found); err != nil {
			return nil, err
		}
		add(t, i)
		if len(p.slots) > maxTargets {
			return nil, fail(CodeTooManyTargets, "the report has more than %d scan targets (import.max_targets_per_scan)", maxTargets)
		}
	}
	return p, nil
}

// setVersion sets the version of a target: the one named on upload, else the
// report's (when the report's target has the asset type of t and that type has
// versions), else none (the asset's default version).
func setVersion(t *catalog.ImportTarget, row *db.GetScanForProcessingRow, found parser.Target) error {
	switch {
	case row.RequestedVersion != "":
		t.Version, t.VersionKind = row.RequestedVersion, catalog.VersionKind(row.RequestedVersionKind)
	case found.Version != "" && found.AssetType == t.AssetType && t.AssetType.Versioned():
		name, err := catalog.NormalizeVersionName(found.Version)
		if err != nil {
			return fail(CodeInvalidTarget, "the version found in the report is not a valid version name; name the version on upload")
		}
		t.Version, t.VersionKind = name, found.VersionKind
	}
	return nil
}

// assetIDs returns the distinct assets of the resolved slots, sorted: the order in
// which their import locks are taken.
func (p *plan) assetIDs() []int64 {
	ids := make([]int64, 0, len(p.slots))
	for _, s := range p.slots {
		ids = append(ids, s.resolved.AssetID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// dropUnknown removes the slots whose asset does not exist and was not created: their
// findings are counted as another target's, and those with findings are listed for
// the unknown_target warnings.
func (p *plan) dropUnknown() {
	kept := make([]*slot, 0, len(p.slots))
	remap := make([]int, len(p.slots))
	for i, s := range p.slots {
		if !s.unknown {
			remap[i] = len(kept)
			kept = append(kept, s)
			continue
		}
		remap[i] = -1
		p.otherFindings += s.findings
		if s.findings > 0 {
			p.unknown = append(p.unknown, s.target)
		}
	}
	for i, at := range p.route {
		if at >= 0 {
			p.route[i] = remap[at]
		}
	}
	p.slots = kept
	slices.SortFunc(p.unknown, func(a, b catalog.ImportTarget) int {
		return cmp.Or(cmp.Compare(a.AssetType, b.AssetType), cmp.Compare(a.IdentityKey, b.IdentityKey))
	})
}

// merge combines slots that resolved to the same version (two identities that the
// catalog maps to one asset, such as a version given only by its default), keeping
// the routes, and sorts the slots by version: the order of their scope locks.
func (p *plan) merge() {
	byVersion := map[int64]int{}
	var slots []*slot
	remap := make([]int, len(p.slots))
	for i, s := range p.slots {
		if at, ok := byVersion[s.resolved.VersionID]; ok {
			slots[at].reportTargets = append(slots[at].reportTargets, s.reportTargets...)
			slots[at].findings += s.findings
			slots[at].partial = slots[at].partial || s.partial
			remap[i] = at
			continue
		}
		byVersion[s.resolved.VersionID] = len(slots)
		remap[i] = len(slots)
		slots = append(slots, s)
	}
	order := make([]int, len(slots))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Compare(slots[a].resolved.VersionID, slots[b].resolved.VersionID) })
	position := make([]int, len(slots))
	sorted := make([]*slot, len(slots))
	for to, from := range order {
		position[from] = to
		sorted[to] = slots[from]
	}
	for i, at := range p.route {
		if at >= 0 {
			p.route[i] = position[remap[at]]
		}
	}
	p.slots = sorted
}

// describe returns a short description of the plan for logs.
func (p *plan) describe() string {
	if len(p.slots) == 0 {
		return "no target"
	}
	if len(p.slots) == 1 {
		return fmt.Sprintf("asset %d version %d", p.slots[0].resolved.AssetID, p.slots[0].resolved.VersionID)
	}
	return fmt.Sprintf("%d targets", len(p.slots))
}
