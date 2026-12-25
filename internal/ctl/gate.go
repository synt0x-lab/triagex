package ctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// maxGateRules is the server's limit of rules per gate evaluation.
const maxGateRules = 10

// gateLevels are the severities a rule can name.
var gateLevels = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}

// failOnUsage documents --fail-on.
const failOnUsage = `quality gate rule, repeatable: new:SEVERITY fails on findings this scan detected
first or reopened, active:SEVERITY on any finding of the scanned version,
overdue:SEVERITY on findings of the version past their SLA due date,
introduced:SEVERITY on findings of the version that are not open in the baseline (the
asset's default version or --baseline); all count open findings that are new or
confirmed at or above SEVERITY (critical, high, medium, low or info; unknown severity
counts as critical). Instead of SEVERITY, kev counts the findings whose CVE is in the
CISA KEV catalog (active:kev) and epss>=X those with an EPSS score of at least X, X
being 0 to 0.10 in steps of 0.01 or 0.15 to 1 in steps of 0.05 (new:epss>=0.5);
risk>=N those with a risk score of at least N, 0 to 100 (active:risk>=80), and p1, p2
or p3 those in that priority band or a higher one (introduced:p1). warnings fails on any warning of the scan (failed credentialed checks of a host,
unknown targets). Exit code 5 when a rule fails`

// baselineUsage documents --baseline.
const baselineUsage = "version of the same asset that introduced:SEVERITY rules compare with (default: the asset's default version)"

// gateKinds are the kinds of rules.
var gateKinds = map[string]bool{"new": true, "active": true, "overdue": true, "introduced": true}

// ruleWarnings is the rule that fails on any warning of the scan.
const ruleWarnings = "warnings"

// ruleUnit names what a rule result counts.
func ruleUnit(rule string) string {
	if rule == ruleWarnings {
		return "warning"
	}
	return "finding"
}

// gateRequest is what a gate evaluation asks for.
type gateRequest struct {
	rules    []string
	baseline string
	// strict fails rules that pass with warnings: stale KEV or EPSS data, risk scores
	// being recomputed.
	strict bool
}

// enabled reports whether any rule was given.
func (g gateRequest) enabled() bool { return len(g.rules) > 0 }

// gateFlags registers --fail-on and --baseline.
func (g *gateRequest) flags(cmd *cobra.Command, failOnSuffix string) {
	cmd.Flags().StringArrayVar(&g.rules, "fail-on", nil, failOnUsage+failOnSuffix)
	cmd.Flags().StringVar(&g.baseline, "baseline", "", baselineUsage)
	cmd.Flags().BoolVar(&g.strict, "strict", false, strictUsage)
}

// strictUsage documents --strict.
const strictUsage = "fail rules that pass with a warning: stale KEV or EPSS data, or risk scores being recomputed after a change"

// validate checks the quality gate rules and the baseline before anything is
// uploaded, so that a typo fails the job at once (exit code 2) instead of after the
// upload.
func (g *gateRequest) validate() error {
	if len(g.rules) > maxGateRules {
		return usageError(fmt.Sprintf("at most %d --fail-on rules", maxGateRules))
	}
	introduced := false
	for i, r := range g.rules {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == ruleWarnings {
			g.rules[i] = r
			continue
		}
		kind, selector, ok := strings.Cut(r, ":")
		if !ok || !gateKinds[kind] || (!gateLevels[selector] && selector != "kev" && !validEPSSSelector(selector) && !validRiskSelector(selector)) {
			return usageError(fmt.Sprintf("--fail-on %q: use new:SEVERITY, active:SEVERITY, overdue:SEVERITY or "+
				"introduced:SEVERITY with SEVERITY critical, high, medium, low or info, kev, epss>=X, risk>=N or p1 to p3, or warnings", r))
		}
		introduced = introduced || kind == "introduced"
		g.rules[i] = r
	}
	if g.baseline != "" && !introduced {
		return usageError("--baseline is only used by introduced:SEVERITY rules; add one with --fail-on")
	}
	return nil
}

func newGateCommand(g *globals, env Env) *cobra.Command {
	var (
		gate     gateRequest
		waitOpts waitOptions
		sumOpts  summaryOptions
	)
	cmd := &cobra.Command{
		Use:   "gate SCAN_ID",
		Short: "Evaluate quality gate rules against a scan",
		Long: `Evaluate quality gate rules against the version of a processed scan, with the
triage state as it is now: once the security team decided the failing findings (for
example as false positives or accepted risks), the gate passes.

introduced:SEVERITY rules compare the scanned version with a baseline: the asset's
default version, or the version named by --baseline. A feature branch then fails only
on the findings it introduces; on the baseline itself they behave like new:SEVERITY.

kev and epss>=X rules fail while no KEV or EPSS data was applied to the findings:
counting nothing would pass them on no data. Stale KEV or EPSS data, and risk scores
being recomputed after a change of the risk policy or the product's context, are
printed as warnings; --strict makes them fail the rule.

A Markdown summary is appended to the GitHub Actions job summary, or to
--summary-file.

The service account needs the service_account_reader role, which can read findings.`,
		Example: `  triagexctl scan gate 4711 --fail-on new:high --fail-on active:critical
  triagexctl scan gate 4711 --fail-on introduced:high --fail-on active:critical --baseline release/2.x
  triagexctl scan gate 4711 --fail-on new:high --fail-on warnings`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || id < 1 {
				return usageError("SCAN_ID must be a positive number")
			}
			if !gate.enabled() {
				return usageError("give at least one --fail-on rule")
			}
			if err := gate.validate(); err != nil {
				return err
			}
			c, err := g.client(env)
			if err != nil {
				return err
			}
			sum := sumOpts.summarizer(env, cmd.ErrOrStderr())
			var scan *Scan
			if waitOpts.enabled || sum.enabled() {
				if scan, err = c.GetScan(cmd.Context(), id); err != nil {
					return err
				}
			}
			if waitOpts.enabled {
				if scan, err = wait(cmd.Context(), c, scan, waitOpts.timeout, cmd.ErrOrStderr()); err != nil {
					return err
				}
				if err := scanFailure(scan); err != nil {
					sum.write(cmd.Context(), c, scan, nil)
					return err
				}
			}
			res, err := c.Gate(cmd.Context(), id, gate)
			if err != nil {
				return err
			}
			if gate.strict {
				res.applyStrict()
			}
			if g.output == "json" {
				if err := printJSON(cmd.OutOrStdout(), res.Raw); err != nil {
					return err
				}
			} else {
				printGate(cmd.OutOrStdout(), c, res)
			}
			sum.write(cmd.Context(), c, scan, res)
			return gateFailure(res)
		},
	}
	gate.flags(cmd, "")
	waitOpts.flags(cmd, false)
	sumOpts.flags(cmd)
	return cmd
}

// gateAfterUpload gates a scan that upload --wait processed and prints the scan and
// the gate result.
func gateAfterUpload(ctx context.Context, w io.Writer, c *Client, scan *Scan, gate gateRequest, output string, sum *summarizer) error {
	if scan.Status == statusFailed {
		sum.write(ctx, c, scan, nil)
		return report(w, c, scan, output)
	}
	res, err := c.Gate(ctx, scan.ID, gate)
	if err == nil && gate.strict {
		res.applyStrict()
	}
	sum.write(ctx, c, scan, res)
	if err != nil {
		// The scan itself was processed: show it before the gate's error.
		if rerr := report(w, c, scan, output); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	if output == "json" {
		if err := printJSON(w, map[string]any{"scan": scan.Raw, "gate": res.Raw}); err != nil {
			return err
		}
	} else {
		if err := report(w, c, scan, output); err != nil {
			return err
		}
		printGate(w, c, res)
	}
	return gateFailure(res)
}

// gateFailure returns the error for a failed gate.
func gateFailure(res *GateResult) error {
	if res.Passed {
		return nil
	}
	var failed []string
	for _, r := range res.Rules {
		if !r.Passed {
			failed = append(failed, r.Rule)
		}
	}
	if res.held() {
		failed = append(failed, "mitigations "+res.Held.Status)
	}
	return &exitError{code: ExitGateFailed, err: errors.New("quality gate failed: " + strings.Join(failed, ", "))}
}

// held reports whether the scan's held mitigations fail the gate: waiting for
// confirmation, or discarded.
func (res *GateResult) held() bool {
	return res.Held != nil && (res.Held.Status == heldPending || res.Held.Status == heldDiscarded)
}

// printGate prints the gate result: one line per rule and the failing findings.
func printGate(w io.Writer, c *Client, res *GateResult) {
	verdict := "passed"
	if !res.Passed {
		verdict = "FAILED"
	}
	if len(res.Targets) > 1 {
		fmt.Fprintf(w, "Quality gate %s (scan %d, %s)\n", verdict, res.ScanID, plural(len(res.Targets), "target"))
		for _, t := range res.Targets {
			if t.Baseline != nil {
				fmt.Fprintf(w, "  %s %s:\n", t.Asset.Type, t.Asset.Name)
				printBaseline(w, t.Baseline)
			}
		}
	} else {
		fmt.Fprintf(w, "Quality gate %s (scan %d, version %s)\n", verdict, res.ScanID, orDash(res.Version.Name))
	}
	if b := res.Baseline; b != nil {
		printBaseline(w, b)
	}
	if res.held() {
		fmt.Fprintf(w, "  FAIL  %s %s as unusual: a second person confirms them on the scan's page\n", plural(res.Held.Count, "mitigation"), res.Held.Status)
	}
	for i := range res.Rules {
		r := &res.Rules[i]
		switch {
		case r.Passed:
			fmt.Fprintf(w, "  pass  %s\n", r.Rule)
		case r.noIntel():
			fmt.Fprintf(w, "  FAIL  %s: no %s data applied to the findings yet; load it (triagex intel load or the Vulnerability intelligence page) or enable the download\n", r.Rule, intelName(r.Intel.Kind))
		case r.Strict:
			fmt.Fprintf(w, "  FAIL  %s: %s, but warnings fail the gate (--strict)\n", r.Rule, plural(r.Count, ruleUnit(r.Rule)))
		default:
			fmt.Fprintf(w, "  FAIL  %s: %s\n", r.Rule, plural(r.Count, ruleUnit(r.Rule)))
		}
		for _, m := range r.warnings() {
			fmt.Fprintf(w, "  WARN  %s: %s\n", r.Rule, m)
		}
		if r.Passed {
			continue
		}
		for _, f := range r.Findings {
			name := f.Title
			if id := strings.TrimSpace(f.VulnerabilityID + " " + f.Package); id != "" {
				name = id + " – " + f.Title
			}
			fmt.Fprintf(w, "        %-8s %s\n                 %s\n", f.Severity, name, c.FindingURL(f.ID))
		}
		if more := r.Count - len(r.Findings); more > 0 {
			fmt.Fprintf(w, "        … and %d more\n", more)
		}
	}
}

// printBaseline prints what introduced rules compared with.
func printBaseline(w io.Writer, b *GateBaseline) {
	switch {
	case b.SameVersion:
		fmt.Fprintf(w, "  baseline: this is %s itself; introduced rules count new findings\n", b.Version.Name)
		return
	case b.Default:
		fmt.Fprintf(w, "  baseline: %s (default version)\n", b.Version.Name)
	default:
		fmt.Fprintf(w, "  baseline: %s\n", b.Version.Name)
	}
	if !b.Scanned {
		fmt.Fprintf(w, "  WARN  %s was never scanned: every finding counts as introduced\n", b.Version.Name)
		return
	}
	for _, t := range b.UnscannedTools {
		fmt.Fprintf(w, "  WARN  %s (%s) never scanned %s: all its findings count as introduced\n", t.Tool, t.Format, b.Version.Name)
	}
}

// epssSelector is "epss>=X" with X 0 or 1 with up to two decimals.
var epssSelector = regexp.MustCompile(`^epss>=([01](?:\.\d{1,2})?)$`)

// validEPSSSelector reports whether s is "epss>=X" with X an EPSS band: 0 to 0.10 in
// steps of 0.01, 0.15 to 1 in steps of 0.05 (the server checks it too).
func validEPSSSelector(s string) bool {
	m := epssSelector.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil || f > 1 {
		return false
	}
	h := math.Round(f * 100)
	return h <= 10 || int(h)%5 == 0
}

// riskSelector is "risk>=N" with N 0 to 100 without leading zeros.
var riskSelector = regexp.MustCompile(`^risk>=(100|[1-9]?\d)$`)

// validRiskSelector reports whether s is "risk>=N" or a priority band p1 to p3 (the
// server checks it too).
func validRiskSelector(s string) bool {
	return riskSelector.MatchString(s) || s == "p1" || s == "p2" || s == "p3"
}
