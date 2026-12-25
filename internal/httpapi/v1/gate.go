package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
)

// GateInput is the request of the gate-scan operation.
type GateInput struct {
	IDPath
	Rules    []string `query:"rule,explode" required:"true" minItems:"1" maxItems:"10" doc:"Rules such as new:high, active:critical, overdue:high or introduced:high: new matches findings this scan detected first or reopened in its version, active any finding of the version, overdue those of the version whose SLA due date has passed, introduced those of the version that are not open in the baseline version (on the baseline itself like new); all count findings that are open and new or confirmed at or above the severity (critical, high, medium, low or info; unknown severity counts as critical). Instead of a severity, kev counts the findings whose CVE is in the CISA KEV catalog (active:kev) and epss>=X those whose EPSS band is at least X, X being 0 to 0.10 in steps of 0.01 or 0.15 to 1 in steps of 0.05 (new:epss>=0.5); risk>=N those whose risk score is at least N, 0 to 100 (active:risk>=80), and p1, p2 or p3 those in that priority band or a higher one under the risk policy in force (introduced:p1). warnings (without severity) fails when the scan has any warning, such as failed credentialed checks of a host or unknown targets"`
	Baseline string   `query:"baseline" maxLength:"255" doc:"Name of the version of the scanned asset that introduced rules compare with (exact, case-sensitive); default: the asset's default version. Only with an introduced rule."`
}

// GateFinding is a finding that makes a rule fail.
type GateFinding struct {
	ID              int64  `json:"id"`
	Title           string `json:"title"`
	Severity        string `json:"severity" enum:"critical,high,medium,low,info,unknown" doc:"Effective severity"`
	TriageState     string `json:"triage_state" enum:"new,confirmed" doc:"Triage state in the scanned version"`
	VulnerabilityID string `json:"vulnerability_id,omitempty"`
	Package         string `json:"package,omitempty"`
}

// GateRuleResult is the evaluation of one rule.
type GateRuleResult struct {
	Rule     string        `json:"rule" example:"new:high"`
	Passed   bool          `json:"passed"`
	Count    int           `json:"count" doc:"Number of matching findings; of warnings for the warnings rule"`
	Findings []GateFinding `json:"findings" nullable:"false" doc:"Up to 20 matching findings, most severe first"`
	Intel    *GateIntel    `json:"intel,omitempty" doc:"The KEV or EPSS data a kev or epss>= rule read"`
	// RiskPending is a warning.
	RiskPending bool `json:"risk_pending" doc:"A risk>= or priority rule counted findings that this scan did not score, and the product's findings wait to be scored again after a change of the risk policy or of the product's context: some may still carry earlier scores. A warning; the rule's result stands"`
}

// GateIntel is the KEV or EPSS data a gate rule read.
type GateIntel struct {
	Kind     string     `json:"kind" enum:"kev,epss"`
	Loaded   bool       `json:"loaded" doc:"A load was applied to the findings; without one the rule cannot be evaluated and fails"`
	FileDate *time.Time `json:"file_date,omitempty" doc:"Date of the applied data"`
	Stale    bool       `json:"stale" doc:"The data is older than 14 days (KEV) or 7 days (EPSS). A warning; the rule's result stands"`
}

// GateResult is the evaluation of quality gate rules against the versions of a scan.
type GateResult struct {
	ScanID     int64            `json:"scan_id"`
	ScanStatus string           `json:"scan_status" enum:"succeeded,superseded" doc:"A superseded scan changed nothing: new rules match nothing"`
	Version    *VersionRef      `json:"version,omitempty" doc:"The scanned version the rules were evaluated against; absent for scans with several targets (see targets)"`
	Passed     bool             `json:"passed" doc:"Every rule passed, and the scan's mitigations are not held or discarded"`
	Rules      []GateRuleResult `json:"rules" nullable:"false" doc:"Rules evaluated over all targets of the scan: a count sums the matching findings of every target"`
	Held       *GateHeld        `json:"held,omitempty" doc:"The scan's mitigations were held as unusual; held (waiting for confirmation) and discarded fail the gate whatever the rules say"`
	Baseline   *GateBaseline    `json:"baseline,omitempty" doc:"The version introduced rules compared with; present when an introduced rule was evaluated and the scan has a single target"`
	Targets    []GateTarget     `json:"targets" nullable:"false" doc:"The versions the scan was applied to (one per host or web application of a multi-target report)"`
}

// GateTarget is a version a gated scan was applied to.
type GateTarget struct {
	Asset      AssetRef      `json:"asset"`
	Version    VersionRef    `json:"version"`
	Superseded bool          `json:"superseded" doc:"A later scan was applied to this version first; new rules match nothing here"`
	Baseline   *GateBaseline `json:"baseline,omitempty" doc:"The version of this asset introduced rules compared with"`
}

// GateBaseline is the version introduced rules compared with, and how well it was
// scanned.
type GateBaseline struct {
	Version        VersionRef `json:"version"`
	Default        bool       `json:"default" doc:"The baseline is the asset's default version"`
	SameVersion    bool       `json:"same_version" doc:"The scan is of the baseline itself: introduced rules behaved like new rules"`
	Scanned        bool       `json:"scanned" doc:"Any tool scanned the baseline; when false, every finding counts as introduced"`
	UnscannedTools []GateTool `json:"unscanned_tools" nullable:"false" doc:"Tools of the scan that never scanned the baseline: all their findings count as introduced. Scan the baseline with them to compare."`
}

// GateTool is a tool of a report.
type GateTool struct {
	Format string `json:"format" example:"trivy"`
	Tool   string `json:"tool" example:"Trivy"`
}

// GateHeld is the hold of a gated scan.
type GateHeld struct {
	Status string `json:"status" enum:"held,confirmed,discarded,void"`
	Count  int    `json:"count" doc:"Open findings the scan would have mitigated"`
}

// GateOutput returns a gate result.
type GateOutput struct {
	Body GateResult
}

var gateConflictMessages = map[string]string{
	finding.ReasonScanNotProcessed: "The scan is not processed yet; wait for it to finish.",
	finding.ReasonScanFailed:       "The scan failed and changed nothing; there is nothing to gate.",
	finding.ReasonNoBaseline:       "A scanned asset has no default version to compare with; name a baseline.",
}

func gateError(err error) error {
	var ce *finding.GateConflictError
	switch {
	case errors.As(err, &ce):
		return conflict(gateConflictMessages, ce.Reason, "")
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("Gating needs read access to findings (finding.view); grant the service account the service_account_reader role.")
	default:
		return findingError(err)
	}
}

func gateBaselineOut(b *finding.GateBaseline) *GateBaseline {
	if b == nil {
		return nil
	}
	out := &GateBaseline{
		Version: VersionRef{ID: b.Version.ID, Name: b.Version.Name}, Default: b.Default,
		SameVersion: b.SameVersion, Scanned: b.Scanned, UnscannedTools: make([]GateTool, 0, len(b.UnscannedTools)),
	}
	for _, t := range b.UnscannedTools {
		out.UnscannedTools = append(out.UnscannedTools, GateTool{Format: t.Format, Tool: t.Tool})
	}
	return out
}

func registerGate(api huma.API, svc *finding.Service) {
	huma.Register(api, huma.Operation{
		OperationID: "gate-scan",
		Method:      http.MethodGet,
		Path:        "/scans/{id}/gate",
		Summary:     "Evaluate a quality gate",
		Description: "Evaluates quality gate rules against the scan's versions (one per target of a multi-target report) with the triage state as it is now, so a rerun passes once the failing findings are triaged (scan.view and finding.view on the product). A scan whose mitigations are held for confirmation, or were discarded, fails regardless (held). Introduced rules compare with the baseline version and the result says which of the scan's tools never scanned it. A kev or epss>= rule fails while no KEV or EPSS data was applied to the findings (intel.loaded false); stale data and risk scores waiting for a recompute are reported per rule (intel.stale, risk_pending) without changing the result. 409 scan_not_processed while the scan is queued or processing, scan_failed for failed scans; 422 for a baseline that is not a version of every scanned asset or that is given without an introduced rule.",
		Tags:        []string{"Scans"},
		Errors:      []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *GateInput) (*GateOutput, error) {
		rules := make([]finding.GateRule, 0, len(in.Rules))
		for _, s := range in.Rules {
			r, err := finding.ParseGateRule(s)
			if err != nil {
				return nil, findingError(err)
			}
			rules = append(rules, r)
		}
		res, err := svc.Gate(ctx, in.ID, rules, finding.GateOptions{Baseline: in.Baseline})
		if err != nil {
			return nil, gateError(err)
		}
		out := &GateOutput{Body: GateResult{
			ScanID: res.ScanID, ScanStatus: res.ScanStatus, Passed: res.Passed,
			Rules:    make([]GateRuleResult, 0, len(res.Rules)),
			Baseline: gateBaselineOut(res.Baseline),
			Targets:  make([]GateTarget, 0, len(res.Targets)),
		}}
		if res.Version.ID != 0 {
			out.Body.Version = &VersionRef{ID: res.Version.ID, Name: res.Version.Name}
		}
		if h := res.Held; h != nil {
			out.Body.Held = &GateHeld{Status: string(h.Status), Count: h.Count}
		}
		for _, t := range res.Targets {
			out.Body.Targets = append(out.Body.Targets, GateTarget{
				Asset:      AssetRef{ID: t.Asset.ID, Type: string(t.Asset.Type), Name: t.Asset.Name},
				Version:    VersionRef{ID: t.Version.ID, Name: t.Version.Name},
				Superseded: t.Superseded, Baseline: gateBaselineOut(t.Baseline),
			})
		}
		for i := range res.Rules {
			r := &res.Rules[i]
			rr := GateRuleResult{Rule: r.Rule.String(), Passed: r.Passed, Count: r.Count, Findings: make([]GateFinding, 0, len(r.Findings))}
			for _, f := range r.Findings {
				rr.Findings = append(rr.Findings, GateFinding{
					ID: f.ID, Title: f.Title, Severity: string(f.Severity), TriageState: string(f.TriageState),
					VulnerabilityID: f.VulnerabilityID, Package: f.Package,
				})
			}
			if kind, ok := r.Rule.IntelKind(); ok {
				rr.Intel = &GateIntel{Kind: string(kind), Loaded: !r.NoIntel, Stale: r.IntelStale}
				if !r.NoIntel {
					d := r.IntelDate
					rr.Intel.FileDate = &d
				}
			}
			rr.RiskPending = r.RiskPending
			out.Body.Rules = append(out.Body.Rules, rr)
		}
		return out, nil
	})
}
