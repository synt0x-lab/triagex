package ctl

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

// The Markdown summary of an upload and its quality gate, for CI job
// summaries and merge request comments.
//
// Every value that comes from a report or from the CI environment (titles,
// vulnerability IDs, packages, versions, tool, asset and version names, error codes)
// is untrusted: the code host renders the summary for everyone who opens the job or
// the merge request. Such values are only ever written through code(), which makes
// them inline code spans: GitHub and GitLab render those literally and resolve no
// links, images, HTML, @mentions or #references in them. They are never placed in
// table cells, where a "|" would end the cell even inside a code span. Links are
// built only from the configured server URL and numeric IDs.

const (
	// summaryFindings is how many failing findings the summary lists.
	summaryFindings = 20
	// summaryTargets is how many targets of a scan the summary lists.
	summaryTargets = 20
	// summaryUpgrades is how many remediation groups the summary lists.
	summaryUpgrades = 5
	// maxSummaryValue bounds an untrusted value, in characters.
	maxSummaryValue = 200
)

// summaryOptions are the flags that say where the summary goes.
type summaryOptions struct {
	file   string
	noStep bool
}

func (o *summaryOptions) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.file, "summary-file", "", "append a Markdown summary of the result to this file (e.g. for a merge request comment)")
	cmd.Flags().BoolVar(&o.noStep, "no-step-summary", false, "do not append the Markdown summary to the GitHub Actions job summary")
}

// summarizer writes the summary to its targets: --summary-file, and the job summary
// of GitHub Actions unless turned off.
type summarizer struct {
	targets []string
	// warn receives the problems; they never change the exit code.
	warn io.Writer
}

func (o *summaryOptions) summarizer(env Env, warn io.Writer) *summarizer {
	s := &summarizer{warn: warn}
	if o.file != "" {
		s.targets = append(s.targets, o.file)
	}
	if step := env.Getenv("GITHUB_STEP_SUMMARY"); !o.noStep && env.Getenv("GITHUB_ACTIONS") == "true" && step != "" && step != o.file {
		s.targets = append(s.targets, step)
	}
	return s
}

func (s *summarizer) enabled() bool { return s != nil && len(s.targets) > 0 }

// write renders the summary of a processed scan (nil when it could not be read) and
// its gate result (nil when no gate was evaluated) and appends it to every target.
// Problems are warnings: the summary reports the result, the exit code is the result.
func (s *summarizer) write(ctx context.Context, c *Client, scan *Scan, gate *GateResult) {
	if !s.enabled() {
		return
	}
	var upgrades *Remediation
	var upgradesErr error
	if gate != nil && gate.Version.ID > 0 {
		upgrades, upgradesErr = c.Remediation(ctx, gate.Version.ID)
		if upgradesErr != nil {
			fmt.Fprintf(s.warn, "warning: summary: reading the remediation view: %v\n", upgradesErr)
		}
	}
	doc := renderSummary(c, scan, gate, upgrades, upgradesErr != nil)
	for _, path := range s.targets {
		if err := appendFile(path, doc); err != nil {
			fmt.Fprintf(s.warn, "warning: summary: %v\n", err)
		}
	}
}

func appendFile(path, doc string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // the path is the user's or the CI runner's
	if err != nil {
		return err
	}
	if _, err := f.WriteString(doc); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// renderSummary renders the Markdown summary.
func renderSummary(c *Client, scan *Scan, gate *GateResult, upgrades *Remediation, upgradesFailed bool) string {
	var b strings.Builder
	switch {
	case gate == nil && scan == nil:
		return ""
	case gate == nil:
		fmt.Fprintf(&b, "### TriageX scan %s\n\n", scan.Status)
	case gate.Passed:
		b.WriteString("### ✅ TriageX quality gate passed\n\n")
	default:
		b.WriteString("### ❌ TriageX quality gate failed\n\n")
	}
	if scan != nil {
		writeScan(&b, c, scan)
	}
	if gate != nil {
		writeGate(&b, c, gate)
	} else if scan != nil && scan.Status != statusFailed {
		b.WriteString("No quality gate was evaluated.\n\n")
	}
	if gate != nil && (upgrades != nil || upgradesFailed) {
		writeUpgrades(&b, upgrades, upgradesFailed)
	}
	return b.String()
}

func writeScan(b *strings.Builder, c *Client, s *Scan) {
	fmt.Fprintf(b, "[Scan %d](%s) of product %s", s.ID, c.ScanURL(s.ID), code(s.Product.Slug))
	switch {
	case s.Asset != nil:
		fmt.Fprintf(b, ", %s %s", code(s.Asset.Type), code(s.Asset.Name))
		if s.Version != nil {
			fmt.Fprintf(b, " at %s", code(s.Version.Name))
		}
	case s.TargetCount > 1:
		fmt.Fprintf(b, ", %s", plural(s.TargetCount, "target"))
	case s.TargetCount == 0 && s.Status == statusSucceeded:
		b.WriteString(", no target imported")
	}
	fmt.Fprintf(b, " (%s): %s.\n\n", code(s.Format), code(s.Status))
	if s.Status == statusFailed {
		if s.Error != nil {
			fmt.Fprintf(b, "The scan failed: %s. Nothing was imported.\n\n", code(s.Error.Code))
		}
		return
	}
	if s.Stats == nil {
		return
	}
	b.WriteString("| Findings | Critical | High | Medium | Low | Info | Unknown |\n|---:|---:|---:|---:|---:|---:|---:|\n")
	fmt.Fprintf(b, "| %d |", s.Stats.Findings)
	for _, level := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		fmt.Fprintf(b, " %d |", s.Stats.BySeverity[level])
	}
	b.WriteString("\n\n")
	if ch := s.Stats.Changes; ch != nil {
		fmt.Fprintf(b, "%d new, %d unchanged, %d reopened, %d mitigated", ch.New, ch.Unchanged, ch.Reopened, ch.Mitigated)
		if ch.Held > 0 {
			fmt.Fprintf(b, ", %d held", ch.Held)
		}
		if ch.Assigned > 0 {
			fmt.Fprintf(b, "; %d assigned by rules", ch.Assigned)
		}
		b.WriteString(".\n\n")
	}
	if s.Status == statusSuperseded {
		b.WriteString("A newer upload of the same tool and version was applied first; this scan changed nothing.\n\n")
	}
	if s.TargetCount > 1 {
		for i, t := range s.Targets {
			if i == summaryTargets {
				fmt.Fprintf(b, "- … and %d more: see the [scan](%s) in TriageX\n", len(s.Targets)-i, c.ScanURL(s.ID))
				break
			}
			fmt.Fprintf(b, "- %s %s at %s: %s", code(t.Asset.Type), code(t.Asset.Name), code(t.Version.Name), plural(t.Findings, "finding"))
			if t.Status == targetSuperseded {
				b.WriteString(" (superseded: a newer upload was applied first)")
			} else if t.Partial && s.CloseMissing {
				b.WriteString(" (partial: nothing mitigated)")
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	for _, w := range s.Stats.Warnings {
		switch w.Code {
		case "credentialed_checks_failed":
			fmt.Fprintf(b, "> [!WARNING]\n> Credentialed checks failed on %s %s: local checks did not run, so nothing was mitigated there.\n\n",
				code(w.AssetType), code(w.Asset))
		case "unknown_target":
			fmt.Fprintf(b, "> [!WARNING]\n> Unknown target %s %s: not an asset of the product, its findings were skipped. Name the asset on upload or add it to the product.\n\n",
				code(w.AssetType), code(w.Asset))
		default:
			fmt.Fprintf(b, "> [!WARNING]\n> Warning %s on %s %s.\n\n", code(w.Code), code(w.AssetType), code(w.Asset))
		}
	}
	if more := moreUnknownTargets(s.Stats); more > 0 {
		fmt.Fprintf(b, "> [!WARNING]\n> … and %s.\n\n", plural(more, "more unknown target"))
	}
}

func writeGate(b *strings.Builder, c *Client, g *GateResult) {
	if g.held() {
		fmt.Fprintf(b, "> [!WARNING]\n> %s %s as unusual: they stay open until a second person confirms them on the [scan's page](%s). The gate fails until then.\n\n",
			plural(g.Held.Count, "mitigation"), g.Held.Status, c.ScanURL(g.ScanID))
	}
	if bl := g.Baseline; bl != nil {
		writeBaseline(b, "", bl)
	} else if len(g.Targets) > 1 {
		for _, t := range g.Targets {
			if t.Baseline != nil {
				writeBaseline(b, code(t.Asset.Type)+" "+code(t.Asset.Name)+": ", t.Baseline)
			}
		}
	}
	for i := range g.Rules {
		r := &g.Rules[i]
		switch {
		case r.Passed:
			fmt.Fprintf(b, "- ✅ %s\n", code(r.Rule))
		case r.noIntel():
			fmt.Fprintf(b, "- ❌ %s: no %s data applied to the findings yet\n", code(r.Rule), intelName(r.Intel.Kind))
		case r.Strict:
			fmt.Fprintf(b, "- ❌ %s: %s, but warnings fail the gate (`--strict`)\n", code(r.Rule), plural(r.Count, ruleUnit(r.Rule)))
		default:
			fmt.Fprintf(b, "- ❌ %s: %s\n", code(r.Rule), plural(r.Count, ruleUnit(r.Rule)))
		}
		for _, m := range r.warnings() {
			fmt.Fprintf(b, "  - ⚠️ %s\n", m)
		}
	}
	b.WriteString("\n")

	failing, more := failingFindings(g)
	if len(failing) == 0 {
		return
	}
	b.WriteString("**Failing findings**\n\n")
	for _, f := range failing {
		fmt.Fprintf(b, "- %s [#%d](%s)", severityLabel(f.Severity), f.ID, c.FindingURL(f.ID))
		if f.VulnerabilityID != "" {
			b.WriteString(" " + code(f.VulnerabilityID))
		}
		if f.Package != "" {
			b.WriteString(" " + code(f.Package))
		}
		b.WriteString(": " + code(f.Title) + "\n")
	}
	if more {
		fmt.Fprintf(b, "- … and more: see the [scan](%s) in TriageX\n", c.ScanURL(g.ScanID))
	}
	b.WriteString("\n")
}

// writeBaseline describes the version that introduced rules compared with, as a
// paragraph that starts with prefix (the target of a scan with several).
func writeBaseline(b *strings.Builder, prefix string, bl *GateBaseline) {
	b.WriteString(prefix)
	if bl.SameVersion {
		fmt.Fprintf(b, "This is the baseline %s itself: introduced rules count the findings new with this scan.\n\n", code(bl.Version.Name))
		return
	}
	fmt.Fprintf(b, "Introduced rules compare with %s", code(bl.Version.Name))
	if bl.Default {
		b.WriteString(" (the default version)")
	}
	b.WriteString(".")
	if !bl.Scanned {
		b.WriteString(" **It was never scanned**: every finding counts as introduced.")
	} else if len(bl.UnscannedTools) > 0 {
		tools := make([]string, len(bl.UnscannedTools))
		for i, t := range bl.UnscannedTools {
			tools[i] = code(t.Tool) + " (" + code(t.Format) + ")"
		}
		fmt.Fprintf(b, " Never scanned there by %s: all findings of these tools count as introduced.", strings.Join(tools, ", "))
	}
	b.WriteString("\n\n")
}

// gateRank orders severities as the gate does: unknown counts as critical.
var gateRank = map[string]int{"unknown": 0, "critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}

// failingFindings merges the samples of the failing rules: each finding once, most
// severe first, at most summaryFindings. more is set when the rules match more
// findings than are listed.
func failingFindings(g *GateResult) (list []GateFinding, more bool) {
	seen := map[int64]bool{}
	for _, r := range g.Rules {
		if r.Passed {
			continue
		}
		more = more || r.Count > len(r.Findings)
		for _, f := range r.Findings {
			if !seen[f.ID] {
				seen[f.ID] = true
				list = append(list, f)
			}
		}
	}
	slices.SortStableFunc(list, func(a, b GateFinding) int {
		return cmp.Or(cmp.Compare(rank(a.Severity), rank(b.Severity)), cmp.Compare(a.ID, b.ID))
	})
	if len(list) > summaryFindings {
		list, more = list[:summaryFindings], true
	}
	return list, more
}

func rank(severity string) int {
	if r, ok := gateRank[severity]; ok {
		return r
	}
	return len(gateRank)
}

// severityLabel returns a known severity as bold text and anything else as code.
func severityLabel(s string) string {
	if _, ok := gateRank[s]; ok {
		return "**" + s + "**"
	}
	return code(s)
}

func writeUpgrades(b *strings.Builder, r *Remediation, failed bool) {
	if failed {
		b.WriteString("_The remediation view could not be read; see the job log._\n")
		return
	}
	if len(r.Groups) == 0 {
		return
	}
	b.WriteString("**Upgrades that fix the most**\n\n")
	for i, g := range r.Groups {
		if i == summaryUpgrades {
			break
		}
		fixed := make([]string, len(g.FixedVersions))
		for j, v := range g.FixedVersions {
			fixed[j] = code(v)
		}
		fmt.Fprintf(b, "- %s %s → %s: %s", code(g.Package), code(g.InstalledVersion), strings.Join(fixed, " or "), plural(g.Findings, "finding"))
		known := make(map[string]int, len(gateRank))
		for level := range gateRank {
			known[level] = g.BySeverity[level]
		}
		if sev := severities(known); sev != "" {
			b.WriteString(" (" + sev + ")")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// code writes an untrusted value as an inline code span that renders it literally.
// Control and invisible formatting characters (including the bidirectional overrides
// of "Trojan source") are removed, line breaks become spaces and the value is cut to
// maxSummaryValue characters. The fence is one backtick longer than the longest run
// of backticks in the value, and the value is padded with one space on each side,
// which CommonMark strips again, so that values starting or ending with a backtick
// stay intact.
func code(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case n == maxSummaryValue:
			b.WriteString("…")
			n++
		case n > maxSummaryValue:
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
			n++
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
			n++
		}
	}
	v := strings.TrimSpace(b.String())
	if v == "" {
		return "–"
	}
	longest, run := 0, 0
	for _, r := range v {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	return fence + " " + v + " " + fence
}
