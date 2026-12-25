package license

import (
	"fmt"
	"strings"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Evaluator derives license findings from components with one policy. It caches the
// evaluation of each distinct license text: an SBOM repeats a few licenses many
// times. Not safe for concurrent use.
type Evaluator struct {
	policy *Policy
	cache  map[string]evaluation
}

type evaluation struct {
	expr      Expression
	category  Category
	decisions []Decision
}

// NewEvaluator returns an evaluator of p.
func NewEvaluator(p *Policy) *Evaluator {
	return &Evaluator{policy: p, cache: map[string]evaluation{}}
}

func (ev *Evaluator) evaluate(text string) evaluation {
	if e, ok := ev.cache[text]; ok {
		return e
	}
	e := evaluation{expr: Normalize(text)}
	e.category, e.decisions = ev.policy.Evaluate(&e.expr)
	ev.cache[text] = e
	return e
}

// Decisions returns the licenses of a license text that give findings under the
// policy (ordered by key), for comparing two policies.
func (ev *Evaluator) Decisions(text string) []Decision {
	return ev.evaluate(text).decisions
}

// Findings returns the license findings of a component reported by tool: one per
// deciding license, with the severity of its category. Findings of one
// package and license are the same finding in every version of the package.
func (ev *Evaluator) Findings(tool string, c *parser.Component) ([]parser.Finding, error) {
	if !ev.policy.Evaluates(c.Ecosystem) {
		return nil, nil
	}
	e := ev.evaluate(c.Licenses)
	if len(e.decisions) == 0 {
		return nil, nil
	}
	pkg := c.Key()
	display := pkg
	if strings.HasPrefix(display, "name:") {
		display = c.Name
	}
	out := make([]parser.Finding, 0, len(e.decisions))
	for _, d := range e.decisions {
		f := parser.Finding{
			Target: c.Target, Tool: tool, Kind: parser.KindLicense, RuleID: d.RuleID,
			Title:       title(&d, display),
			Description: description(&d, &e, c),
			Remediation: "Replace the package, obtain it under another license, or record an exception as a " +
				"triage decision (risk accepted, with the approval policy and an expiry). Security Leads " +
				"change the license policy in the settings.",
			ToolSeverity:   string(d.Category),
			Severity:       severityOf(d.Category),
			SeveritySource: severity.SourceParser,
			Location: parser.Location{
				PackageName: c.Name, PackageURL: c.PackageURL, InstalledVersion: c.Version,
			},
			Identity: parser.Identity{Components: []string{"license", d.Key, pkg}},
		}
		if d.RuleID != RuleUnrecognized && d.RuleID != RuleNotReported && !strings.Contains(d.RuleID, "Ref-") {
			f.References = []string{"https://spdx.org/licenses/" + d.RuleID + ".html"}
		}
		if err := f.Clean(); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func severityOf(c Category) severity.Level {
	if c == Denied {
		return severity.High
	}
	return severity.Medium
}

func title(d *Decision, pkg string) string {
	switch {
	case d.RuleID == RuleNotReported:
		return "No license reported for " + pkg
	case d.RuleID == RuleUnrecognized:
		return fmt.Sprintf("Unrecognized license %q in %s", d.Label, pkg)
	case d.Category == Denied:
		return fmt.Sprintf("Denied license %s in %s", d.Label, pkg)
	default:
		return fmt.Sprintf("License %s in %s needs review", d.Label, pkg)
	}
}

func description(d *Decision, e *evaluation, c *parser.Component) string {
	var b strings.Builder
	switch d.RuleID {
	case RuleNotReported:
		fmt.Fprintf(&b, "The SBOM or scan reports no license for this package. The license policy rates packages without license data as %s.", d.Category)
	case RuleUnrecognized:
		fmt.Fprintf(&b, "%q is not an SPDX license. The license policy rates unrecognized licenses as %s.", d.Label, d.Category)
	default:
		fmt.Fprintf(&b, "The license policy rates %s as %s.", d.Label, d.Category)
	}
	if e.expr.Reported {
		fmt.Fprintf(&b, "\n\nLicense as reported: %s", e.expr.Text)
		if n := e.expr.String(); n != e.expr.Text {
			fmt.Fprintf(&b, "\nNormalized: %s", n)
		}
		if strings.Contains(e.expr.String(), " OR ") {
			b.WriteString("\nOf a choice of licenses (OR) the least strict one counts; of licenses that all apply (AND) the strictest.")
		}
	}
	if c.Version != "" {
		fmt.Fprintf(&b, "\n\nPackage version: %s", c.Version)
	}
	if c.Dependency != "" {
		fmt.Fprintf(&b, " (%s dependency)", c.Dependency)
	}
	return b.String()
}
