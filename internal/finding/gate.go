package finding

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// GateKind is what a quality gate rule looks at.
type GateKind string

// Gate rule kinds.
const (
	// GateNew: findings that the scan detected first or reopened in its version.
	GateNew GateKind = "new"
	// GateActive: any finding in the scan's version.
	GateActive GateKind = "active"
	// GateOverdue: findings of the scan's version whose SLA due date has passed.
	GateOverdue GateKind = "overdue"
	// GateIntroduced: findings of the scan's version that are not open in the
	// baseline version.
	GateIntroduced GateKind = "introduced"
	// GateWarnings: the problems of the scan that its report reveals, such as failed
	// credentialed checks or unknown targets. The rule has no severity.
	GateWarnings GateKind = "warnings"
)

// GateKinds lists the rule kinds.
var GateKinds = []GateKind{GateNew, GateActive, GateOverdue, GateIntroduced, GateWarnings}

const (
	// MaxGateRules bounds the rules of one gate evaluation.
	MaxGateRules = 10
	// gateSample is how many matching findings a rule result lists.
	gateSample = 20
)

// Scan statuses the gate distinguishes (the importer owns the full list).
const (
	scanSucceeded  = "succeeded"
	scanSuperseded = "superseded"
	scanFailed     = "failed"
)

// Reasons of gate conflicts (part of the API contract).
const (
	// ReasonScanNotProcessed: the scan is still queued or processing.
	ReasonScanNotProcessed = "scan_not_processed"
	// ReasonScanFailed: the scan failed and changed nothing.
	ReasonScanFailed = "scan_failed"
	// ReasonNoBaseline: the scan's asset has no default version to compare with
	// (the catalog keeps one for every asset, so this is a broken invariant).
	ReasonNoBaseline = "no_baseline"
)

// GateRule fails when a finding of its kind is active at or above Severity, or,
// with KEV, whose CVE is in the CISA KEV catalog, or, with EPSSMin, whose EPSS band
// is at least EPSSMin, or, with RiskMin or Priority, whose risk score is at
// least RiskMin or in Priority or a higher band; a warnings rule when the
// scan has a warning.
type GateRule struct {
	Kind     GateKind
	Severity severity.Level
	KEV      bool
	// EPSSMin is a band in hundredths (intel.Bands); nil without an EPSS selector.
	EPSSMin *int32
	// RiskMin is a score from 0 to 100; nil without a risk selector.
	RiskMin *int
	// Priority is a band, 0 without a priority selector; its lowest score is that of
	// the risk policy in force when the rule is evaluated.
	Priority risk.Priority
}

// String returns the rule in its parsed form, e.g. "new:high", "active:kev",
// "introduced:epss>=0.50", "active:risk>=80", "new:p1" or "warnings".
func (r GateRule) String() string {
	switch {
	case r.Kind == GateWarnings:
		return string(r.Kind)
	case r.KEV:
		return string(r.Kind) + ":kev"
	case r.EPSSMin != nil:
		return string(r.Kind) + ":epss>=" + intel.FormatBand(*r.EPSSMin)
	case r.RiskMin != nil:
		return string(r.Kind) + ":risk>=" + strconv.Itoa(*r.RiskMin)
	case r.Priority != 0:
		return string(r.Kind) + ":" + r.Priority.String()
	}
	return string(r.Kind) + ":" + string(r.Severity)
}

// gateRuleHelp is the grammar of rules, for errors.
const gateRuleHelp = "must be <kind>:<selector> with kind new, active, overdue or introduced and selector a severity " +
	"(critical, high, medium, low or info), kev, epss>=<band> (0 to 0.10 in steps of 0.01, 0.15 to 1 in steps of 0.05), " +
	"risk>=<score> (0 to 100) or a priority (p1, p2, p3: that band or a higher one), or warnings"

// gateLevels are the severities a rule can name; unknown always counts as critical.
var gateLevels = []severity.Level{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Info}

// ParseGateRule parses a rule such as "new:high", "active:critical", "overdue:high",
// "introduced:high", "active:kev", "new:epss>=0.5", "active:risk>=80", "introduced:p1"
// or "warnings".
func ParseGateRule(s string) (GateRule, error) {
	s = strings.TrimSpace(s)
	if s == string(GateWarnings) {
		return GateRule{Kind: GateWarnings}, nil
	}
	kind, selector, ok := strings.Cut(s, ":")
	r := GateRule{Kind: GateKind(kind)}
	invalid := &ValidationError{Field: "rule", Reason: fmt.Sprintf("%q: %s", s, gateRuleHelp)}
	if !ok || r.Kind == GateWarnings || !slices.Contains(GateKinds, r.Kind) {
		return GateRule{}, invalid
	}
	switch {
	case selector == "kev":
		r.KEV = true
	case strings.HasPrefix(selector, "epss>="):
		band, ok := intel.ParseBand(strings.TrimPrefix(selector, "epss>="))
		if !ok {
			return GateRule{}, invalid
		}
		r.EPSSMin = &band
	case strings.HasPrefix(selector, "risk>="):
		v := strings.TrimPrefix(selector, "risk>=")
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100 || strconv.Itoa(n) != v {
			return GateRule{}, invalid
		}
		r.RiskMin = &n
	case selector == "p1" || selector == "p2" || selector == "p3":
		// p4 would match every finding: a severity rule says that more plainly.
		r.Priority, _ = risk.ParsePriority(selector)
	default:
		r.Severity = severity.Level(selector)
		if !slices.Contains(gateLevels, r.Severity) {
			return GateRule{}, invalid
		}
	}
	return r, nil
}

// GateOptions are the optional parameters of a gate evaluation.
type GateOptions struct {
	// Baseline names the version introduced rules compare with; empty means the
	// asset's default version.
	Baseline string
}

// GateFinding is a finding that makes a rule fail.
type GateFinding struct {
	ID              int64
	Title           string
	Severity        severity.Level
	TriageState     TriageState
	VulnerabilityID string
	Package         string
}

// GateRuleResult is the evaluation of one rule.
type GateRuleResult struct {
	Rule   GateRule
	Passed bool
	// Count is the number of matching findings (of warnings for a warnings rule);
	// Findings lists up to 20 of the findings, most severe first.
	Count    int
	Findings []GateFinding
	// NoIntel: the rule reads KEV or EPSS values and no load of that kind was applied
	// to the findings yet; it fails, because zero matches would mean nothing.
	NoIntel bool
	// IntelStale: the KEV or EPSS data the rule read is older than intel.StaleAfter;
	// IntelDate is the date of its file. A warning, not a failure.
	IntelStale bool
	IntelDate  time.Time
	// RiskPending: the rule compares risk scores of findings that the scan did not
	// score itself, and the product's findings wait for the recompute job, so some may
	// still carry an earlier policy's or context's scores. A warning, not a failure.
	RiskPending bool
}

// IntelKind reports whether the rule reads KEV or EPSS values, and which.
func (r GateRule) IntelKind() (intel.Kind, bool) {
	switch {
	case r.KEV:
		return intel.KindKEV, true
	case r.EPSSMin != nil:
		return intel.KindEPSS, true
	}
	return "", false
}

// readsOlderScores reports whether the rule compares risk scores of findings the
// scan did not score in its own import: every kind but new.
func (r GateRule) readsOlderScores() bool {
	return (r.RiskMin != nil || r.Priority != 0) && r.Kind != GateNew && r.Kind != GateWarnings
}

// GateResult is the evaluation of quality gate rules against the versions of a scan.
type GateResult struct {
	ScanID     int64
	ScanStatus string
	// Version is the scan's version when it has a single target; zero otherwise.
	Version VersionRef
	Passed  bool
	// Rules are evaluated over all targets of the scan: a rule's count sums the
	// matching findings of every target.
	Rules []GateRuleResult
	// Held is set when the scan's mitigations were held; held and discarded ones fail
	// the gate.
	Held *GateHeld
	// Baseline is set when an introduced rule was evaluated and the scan has a single
	// target; Targets carry the baselines of every target.
	Baseline *GateBaseline
	// Targets are the versions the scan was applied to.
	Targets []GateTarget
}

// GateTarget is a version a gated scan was applied to, or superseded in.
type GateTarget struct {
	Asset   AssetRef
	Version VersionRef
	// Superseded: a later scan was applied to the version first; nothing is new with
	// this scan there.
	Superseded bool
	// Baseline is set when an introduced rule was evaluated.
	Baseline *GateBaseline
}

// GateBaseline is the version introduced rules compared with, and how well it was
// scanned.
type GateBaseline struct {
	Version VersionRef
	// Default: the baseline is the asset's default version.
	Default bool
	// SameVersion: the scan is of the baseline itself; introduced rules behave like
	// new rules.
	SameVersion bool
	// Scanned: any tool scanned the baseline.
	Scanned bool
	// UnscannedTools are the tools of the scan that never scanned the baseline: all
	// their findings count as introduced.
	UnscannedTools []GateTool
}

// GateTool is a tool of a report: its format and name (a scan scope without the
// version).
type GateTool struct {
	Format string
	Tool   string
}

// GateHeld is the hold of a gated scan.
type GateHeld struct {
	Status HeldStatus
	// Count is the number of occurrences the scan would have mitigated.
	Count int
}

// GateConflictError means the scan cannot be gated (yet).
type GateConflictError struct {
	Reason string
}

func (e *GateConflictError) Error() string { return "finding: gate: " + e.Reason }

// Gate evaluates quality gate rules against the version of a scan, with the triage
// state as it is now; held mitigations fail it; introduced rules
// compare with a baseline version. The caller needs scan.view on the scan's
// product (else ErrNotFound) and finding.view (else authz.ErrForbidden).
func (s *Service) Gate(ctx context.Context, scanID int64, rules []GateRule, opts GateOptions) (GateResult, error) {
	if len(rules) == 0 || len(rules) > MaxGateRules {
		return GateResult{}, &ValidationError{Field: "rule", Reason: fmt.Sprintf("give 1 to %d rules", MaxGateRules)}
	}
	introduced := slices.ContainsFunc(rules, func(r GateRule) bool { return r.Kind == GateIntroduced })
	if opts.Baseline != "" && !introduced {
		return GateResult{}, &ValidationError{Field: "baseline", Reason: "a baseline is only used by introduced:<severity> rules; add one or leave the baseline out"}
	}
	q := db.New(s.db)
	scan, err := s.scanForFindings(ctx, q, scanID)
	if err != nil {
		return GateResult{}, err
	}
	if scan.Status == scanFailed {
		return GateResult{}, &GateConflictError{Reason: ReasonScanFailed}
	}
	if scan.Status != scanSucceeded && scan.Status != scanSuperseded {
		return GateResult{}, &GateConflictError{Reason: ReasonScanNotProcessed}
	}
	// A scan whose targets were all unknown has none and passes every finding
	// rule.
	rows, err := q.ListGateTargets(ctx, scanID)
	if err != nil {
		return GateResult{}, fmt.Errorf("finding: reading the targets of scan %d: %w", scanID, err)
	}

	out := GateResult{
		ScanID: scan.ID, ScanStatus: scan.Status, Passed: true,
		Rules:   make([]GateRuleResult, 0, len(rules)),
		Targets: make([]GateTarget, len(rows)),
	}
	targets := make([]gateTarget, len(rows))
	for i, row := range rows {
		targets[i] = gateTarget{row: row}
		out.Targets[i] = GateTarget{
			Asset:      AssetRef{ID: row.AssetID, Type: catalog.AssetType(row.AssetType), Name: row.AssetName},
			Version:    VersionRef{ID: row.VersionID, Name: row.VersionName},
			Superseded: row.Status == targetSuperseded || scan.Status == scanSuperseded,
		}
	}
	// A scan whose mitigations are held, or were discarded, is a report nobody trusts
	// yet: its gate fails whatever the rules say, so that a broken or forged
	// report cannot pass by reporting nothing.
	if scan.HeldStatus.Valid {
		out.Held = &GateHeld{Status: HeldStatus(scan.HeldStatus.String), Count: int(scan.MitigationsHeld)}
		if out.Held.Status == HeldPending || out.Held.Status == HeldDiscarded {
			out.Passed = false
		}
	}
	if introduced {
		for i := range targets {
			bl, err := s.gateBaseline(ctx, q, &scan, &targets[i].row, opts.Baseline)
			if err != nil {
				return GateResult{}, err
			}
			targets[i].baselineID, out.Targets[i].Baseline = bl.Version.ID, bl
		}
	}
	if len(out.Targets) == 1 {
		out.Version, out.Baseline = out.Targets[0].Version, out.Targets[0].Baseline
	}
	// What the rules' data rests on: read once, only when a rule needs it.
	var applied map[intel.Kind]intel.Applied
	if slices.ContainsFunc(rules, func(r GateRule) bool { _, ok := r.IntelKind(); return ok }) {
		if applied, err = intel.AppliedData(ctx, s.db, s.now()); err != nil {
			return GateResult{}, err
		}
	}
	riskPending := false
	if slices.ContainsFunc(rules, GateRule.readsOlderScores) {
		if riskPending, err = risk.ProductPending(ctx, s.db, scan.ProductID); err != nil {
			return GateResult{}, err
		}
	}
	for _, r := range rules {
		rr := GateRuleResult{Rule: r, Passed: true, Findings: []GateFinding{}}
		if r.Kind == GateWarnings {
			rr.Count = scanWarnings(scan.Stats)
			rr.Passed = rr.Count == 0
			out.Passed = out.Passed && rr.Passed
			out.Rules = append(out.Rules, rr)
			continue
		}
		for i := range targets {
			t, err := s.evaluateGateRule(ctx, q, &scan, &targets[i], out.Targets[i].Superseded, r)
			if err != nil {
				return GateResult{}, err
			}
			rr.Count += t.Count
			rr.Findings = append(rr.Findings, t.Findings...)
		}
		rr.Passed = rr.Count == 0
		rr.Findings = mergeGateFindings(rr.Findings)
		if kind, ok := r.IntelKind(); ok {
			a := applied[kind]
			rr.NoIntel, rr.IntelStale, rr.IntelDate = !a.Loaded, a.Stale, a.FileDate
			if rr.NoIntel {
				rr.Passed = false
			}
		}
		rr.RiskPending = riskPending && r.readsOlderScores()
		out.Passed = out.Passed && rr.Passed
		out.Rules = append(out.Rules, rr)
	}
	return out, nil
}

// scanWarnings counts the warnings in a scan's stats (importer.Stats): the listed
// ones, and the unknown targets beyond the listed unknown_target warnings.
func scanWarnings(stats []byte) int {
	var s struct {
		Warnings []struct {
			Code string `json:"code"`
		} `json:"warnings"`
		UnknownTargets int `json:"unknown_targets"`
	}
	if len(stats) == 0 || json.Unmarshal(stats, &s) != nil {
		return 0 // written by the importer; a succeeded scan always has stats
	}
	listed := 0
	for _, w := range s.Warnings {
		if w.Code == unknownTargetWarning {
			listed++
		}
	}
	return len(s.Warnings) + max(s.UnknownTargets-listed, 0)
}

// unknownTargetWarning is parser.WarnUnknownTarget (the importer owns the codes).
const unknownTargetWarning = "unknown_target"

// gateTarget is a target of a gated scan while its rules are evaluated.
type gateTarget struct {
	row db.ListGateTargetsRow
	// baselineID is the baseline of introduced rules.
	baselineID int64
}

// targetSuperseded is scan_targets.status of a target the scan left unchanged.
const targetSuperseded = "superseded"

// mergeGateFindings orders the samples of several targets like a single target's
// (unknown severity first, then most severe, then by ID), without duplicates (two
// versions of one asset share findings), and keeps the first gateSample.
func mergeGateFindings(list []GateFinding) []GateFinding {
	key := func(f GateFinding) int {
		if r := severityRank(f.Severity); r != 0 {
			return r
		}
		return len(severity.Levels) // unknown counts as critical
	}
	slices.SortStableFunc(list, func(a, b GateFinding) int {
		return cmp.Or(cmp.Compare(key(b), key(a)), cmp.Compare(a.ID, b.ID))
	})
	list = slices.CompactFunc(list, func(a, b GateFinding) bool { return a.ID == b.ID })
	if len(list) > gateSample {
		list = list[:gateSample]
	}
	return list
}

// evaluateGateRule counts and samples the findings of one target matching one rule.
func (s *Service) evaluateGateRule(ctx context.Context, q *db.Queries, scan *db.GetScanForGateRow, t *gateTarget, superseded bool, r GateRule) (GateRuleResult, error) {
	out := GateRuleResult{Rule: r, Passed: true, Findings: []GateFinding{}}
	version, rank := t.row.VersionID, int8(0)
	if r.Severity != "" {
		rank = int8(severityRank(r.Severity)) //nolint:gosec // 1 to 5
	}
	// The intelligence selectors: any severity, KEV or an EPSS band.
	kevOnly, minEPSS := int64(0), int64(-1)
	if r.KEV {
		kevOnly = 1
	}
	if r.EPSSMin != nil {
		minEPSS = int64(*r.EPSSMin)
	}
	// The risk selectors: a score, or the lowest score of a band.
	minRisk := int64(-1)
	switch {
	case r.RiskMin != nil:
		minRisk = int64(*r.RiskMin)
	case r.Priority != 0:
		p, err := risk.Current(ctx, s.db)
		if err != nil {
			return out, err
		}
		minRisk = int64(p.Priorities.MinScore(r.Priority))
	}
	baselineID := t.baselineID
	kind := r.Kind
	// On the baseline itself, introduced means new: one rule set fits every branch.
	if kind == GateIntroduced && baselineID == version {
		kind = GateNew
	}
	// A superseded scan or target changed nothing: nothing is new with it.
	if kind == GateNew && superseded {
		return out, nil
	}
	var (
		count int64
		rows  []db.ListActiveInVersionRow
		err   error
	)
	switch kind {
	case GateActive:
		count, err = q.CountActiveInVersion(ctx, db.CountActiveInVersionParams{VersionID: version, MinRank: rank, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk})
		if err == nil && count > 0 {
			rows, err = q.ListActiveInVersion(ctx, db.ListActiveInVersionParams{VersionID: version, MinRank: rank, Limit: gateSample, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk})
		}
	case GateOverdue:
		now := s.now()
		count, err = q.CountOverdueInVersion(ctx, db.CountOverdueInVersionParams{VersionID: version, Now: sql.NullTime{Time: now, Valid: true}, MinRank: rank, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk})
		if err == nil && count > 0 {
			var overdue []db.ListOverdueInVersionRow
			overdue, err = q.ListOverdueInVersion(ctx, db.ListOverdueInVersionParams{
				VersionID: version, Now: sql.NullTime{Time: now, Valid: true}, MinRank: rank, Limit: gateSample, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk,
			})
			for _, o := range overdue {
				rows = append(rows, db.ListActiveInVersionRow(o))
			}
		}
	case GateIntroduced:
		count, err = q.CountIntroducedInVersion(ctx, db.CountIntroducedInVersionParams{VersionID: version, MinRank: rank, BaselineID: baselineID, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk})
		if err == nil && count > 0 {
			var introduced []db.ListIntroducedInVersionRow
			introduced, err = q.ListIntroducedInVersion(ctx, db.ListIntroducedInVersionParams{
				VersionID: version, MinRank: rank, BaselineID: baselineID, Limit: gateSample, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk,
			})
			for _, n := range introduced {
				rows = append(rows, db.ListActiveInVersionRow(n))
			}
		}
	default: // GateNew
		reopened := sql.NullInt64{Int64: scan.ID, Valid: true}
		count, err = q.CountNewInVersion(ctx, db.CountNewInVersionParams{
			VersionID: version, FirstScanID: scan.ID, ReopenedScanID: reopened, MinRank: rank, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk,
		})
		if err == nil && count > 0 {
			var news []db.ListNewInVersionRow
			news, err = q.ListNewInVersion(ctx, db.ListNewInVersionParams{
				VersionID: version, FirstScanID: scan.ID, ReopenedScanID: reopened, MinRank: rank, Limit: gateSample, KevOnly: kevOnly, MinEpss: minEPSS, MinRisk: minRisk,
			})
			for _, n := range news {
				rows = append(rows, db.ListActiveInVersionRow(n))
			}
		}
	}
	if err != nil {
		return GateRuleResult{}, fmt.Errorf("finding: evaluating gate rule %s of scan %d: %w", r, scan.ID, err)
	}
	out.Count, out.Passed = int(count), count == 0
	for _, row := range rows {
		out.Findings = append(out.Findings, GateFinding{
			ID: row.ID, Title: row.Title, Severity: severity.Level(row.EffectiveSeverity),
			TriageState: TriageState(row.TriageState), VulnerabilityID: row.VulnerabilityID, Package: row.Package,
		})
	}
	return out, nil
}

// gateBaseline resolves the baseline of introduced rules for one target: the named
// version of the target's asset, or its default version, and which of the scan's
// tools scanned it. A named baseline must exist on every asset of the scan.
func (s *Service) gateBaseline(ctx context.Context, q *db.Queries, scan *db.GetScanForGateRow, t *db.ListGateTargetsRow, name string) (*GateBaseline, error) {
	params := db.GetGateBaselineParams{AssetID: t.AssetID}
	if name != "" {
		params.Name = sql.NullString{String: name, Valid: true}
	} else {
		if !t.DefaultVersionID.Valid {
			return nil, &GateConflictError{Reason: ReasonNoBaseline}
		}
		params.ID = t.DefaultVersionID
	}
	v, err := q.GetGateBaseline(ctx, params)
	switch {
	case errors.Is(err, sql.ErrNoRows) && name != "":
		return nil, &ValidationError{Field: "baseline", Reason: fmt.Sprintf("%q is not a version of the scanned asset %q", name, t.AssetName)}
	case errors.Is(err, sql.ErrNoRows):
		return nil, &GateConflictError{Reason: ReasonNoBaseline}
	case err != nil:
		return nil, fmt.Errorf("finding: reading the gate baseline of scan %d: %w", scan.ID, err)
	}
	out := &GateBaseline{
		Version:     VersionRef{ID: v.ID, Name: v.Name},
		Default:     v.ID == t.DefaultVersionID.Int64,
		SameVersion: v.ID == t.VersionID,
		// Coverage is only reported against another version.
		Scanned:        true,
		UnscannedTools: []GateTool{},
	}
	if out.SameVersion {
		return out, nil
	}
	scopes, err := q.ListScopeTools(ctx, v.ID)
	if err != nil {
		return nil, fmt.Errorf("finding: reading the scopes of version %d: %w", v.ID, err)
	}
	out.Scanned = len(scopes) > 0
	scanned := make(map[GateTool]bool, len(scopes))
	for _, sc := range scopes {
		scanned[GateTool{Format: sc.Format, Tool: sc.Tool}] = true
	}
	for _, tool := range scanTools(scan) {
		if !scanned[tool] {
			out.UnscannedTools = append(out.UnscannedTools, tool)
		}
	}
	return out, nil
}

// scanTools returns the tools of a scan's report as its statistics record them
// (importer.Stats.Tools), sorted and without duplicates.
func scanTools(scan *db.GetScanForGateRow) []GateTool {
	var stats struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	// The statistics are written by the importer; unreadable ones list no tools.
	_ = json.Unmarshal(scan.Stats, &stats)
	tools := make([]GateTool, 0, len(stats.Tools))
	for _, t := range stats.Tools {
		tool := GateTool{Format: scan.Format, Tool: t.Name}
		if t.Name != "" && !slices.Contains(tools, tool) {
			tools = append(tools, tool)
		}
	}
	slices.SortFunc(tools, func(a, b GateTool) int { return strings.Compare(a.Tool, b.Tool) })
	return tools
}
