// Package guides holds a check of the guides: the default numbers that
// how-triagex-decides.md names are the defaults in the code.
package guides

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/license"
	"github.com/synt0x-lab/triagex/internal/notify"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// guide is the text of how-triagex-decides.md with the lines of a paragraph joined.
type guide struct {
	t        *testing.T
	sections map[string]string
}

func readGuide(t *testing.T) guide {
	t.Helper()
	raw, err := os.ReadFile("how-triagex-decides.md")
	if err != nil {
		t.Fatal(err)
	}
	g := guide{t: t, sections: map[string]string{}}
	for _, s := range strings.Split(string(raw), "\n## ")[1:] {
		title, text, _ := strings.Cut(s, "\n")
		g.sections[title] = strings.Join(strings.Fields(text), " ")
	}
	return g
}

// has checks that a section contains a text exactly once.
func (g guide) has(section, text string) {
	g.t.Helper()
	if n := strings.Count(g.sections[section], text); n != 1 {
		g.t.Errorf("section %q has %q %d times, want once: is the default in the code another one?", section, text, n)
	}
}

func name(l severity.Level) string { return strings.ToUpper(string(l[:1])) + string(l[1:]) }

func row(cells ...string) string { return "| " + strings.Join(cells, " | ") + " |" }

func TestSeverityBands(t *testing.T) {
	g := readGuide(t)
	from := 100 // tenths
	for _, l := range severity.Levels {
		if l == severity.Unknown {
			continue
		}
		to := from
		for to > 0 {
			if below, _ := severity.FromCVSS(float64(to-1) / 10); below != l {
				break
			}
			to--
		}
		if got, _ := severity.FromCVSS(float64(from) / 10); got != l {
			t.Fatalf("a score of %.1f is %s, want %s", float64(from)/10, got, l)
		}
		band := fmt.Sprintf("%.1f to %.1f", float64(to)/10, float64(from)/10)
		if from == to {
			band = fmt.Sprintf("%.1f", float64(to)/10)
		}
		g.has("Severity", row(band, name(l)))
		from = to - 1
	}
}

func TestApprovalPolicy(t *testing.T) {
	g := readGuide(t)
	p := finding.DefaultPolicy()
	for change, label := range map[finding.PolicyChange]string{
		finding.ChangeFalsePositive: "False positive", finding.ChangeNotApplicable: "Not applicable",
		finding.ChangeRiskAccepted: "Risk accepted", finding.ChangeDuplicate: "Duplicate",
		finding.ChangeSeverity: "Severity change",
	} {
		r := p.Rules[change]
		team := string(r.Mode) + " " + string(r.SelfServiceMax)
		switch {
		case r.Mode == finding.ModeApprovalRequired:
			team = "proposes"
		case r.Mode == finding.ModeSelfService && r.SelfServiceMax == finding.Threshold(severity.Critical):
			team = "decides, any severity"
		}
		g.has("Triage", row(label, team, "decides and approves up to "+string(r.ChampionMax)))
	}
	for l, days := range p.MaxRiskAcceptanceDays {
		g.has("Triage", row(name(l), strconv.Itoa(days)))
	}
	h := p.MitigationHold
	if !h.Enabled {
		t.Error("the guide says that unusual mitigations are held by default")
	}
	g.has("Mitigated and reopened", fmt.Sprintf("at least %d %% and at least %d of", h.MinPercent, h.MinCount))
}

func TestDeadlines(t *testing.T) {
	g := readGuide(t)
	p := sla.Default()
	for _, l := range sla.Levels {
		cells := []string{name(l)}
		for _, c := range sla.Criticalities {
			days, ok := p.DaysFor(l, c)
			if cells = append(cells, strconv.Itoa(days)); !ok {
				cells[len(cells)-1] = "none"
			}
		}
		g.has("Deadlines", row(cells...))
	}
	g.has("Deadlines", fmt.Sprintf("**Unknown severity** has %d days", p.AssessmentDays))
	g.has("Severity", fmt.Sprintf("the time to rate it (%d days)", p.AssessmentDays))
	g.has("Deadlines", fmt.Sprintf("starts %d days before the due date", p.WarningDays))
	g.has("Deadlines", fmt.Sprintf("is due after %d more days", p.GraceDays))

	// The example.
	seen := time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC)
	due := func(l severity.Level) string {
		days, _ := p.DaysFor(l, sla.CriticalityCritical)
		return sla.Due(seen, days, nil).Format("2 January")
	}
	g.has("Deadlines", "It is due on "+due(severity.High)+".")
	g.has("Deadlines", "it is now due on "+due(severity.Medium)+".")
}

func TestRiskScore(t *testing.T) {
	g := readGuide(t)
	p := risk.DefaultPolicy()
	for _, l := range severity.Levels {
		g.has("Risk score", row(name(l), strconv.Itoa(p.Severity[l])))
	}
	if p.Severity[severity.Unknown] != p.Severity[severity.High] {
		t.Error("the guide says that unknown has the points of high")
	}
	json := func(v interface{ MarshalJSON() ([]byte, error) }) string {
		b, err := v.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	g.has("Risk score", fmt.Sprintf("**Threat** is %d points", p.KEV))
	g.has("Risk score", fmt.Sprintf("gives up to %d points: all of them from a score of %s,", p.EPSS.Points, json(p.EPSS.FullAt)))
	for _, m := range []struct {
		label  string
		keys   []string
		values map[string]risk.Multiplier
	}{
		{"Criticality", risk.Criticalities, p.Criticality},
		{"Exposure", risk.Exposures, p.Exposure},
		{"Environment", risk.Environments, p.Environment},
	} {
		var parts []string
		for _, k := range m.keys {
			parts = append(parts, strings.ReplaceAll(k, "_", "-")+" "+json(m.values[k]))
		}
		g.has("Risk score", row(m.label, strings.Join(parts, " · ")))
	}
	if len(p.Tags) > 0 {
		t.Error("the guide says that no tag counts by default")
	}
	g.has("Risk score", fmt.Sprintf("up to %d points, and all tags of an asset together at most %d.", risk.MaxTagModifier, risk.MaxTagModifier))
	for n := risk.Priority(1); n <= 4; n++ {
		lowest, highest := p.Priorities.Range(n)
		g.has("Risk score", row(fmt.Sprintf("P%d", n), fmt.Sprintf("%d to %d", lowest, highest)))
	}

	// The example.
	in := risk.Inputs{Severity: severity.High, EPSSBand: 20, Criticality: "high", Exposure: "internal", Environment: "staging"}
	// calculation is the formula of the example with the default points and multipliers, and
	// its result before rounding.
	calculation := func(threat int) string {
		factors := []risk.Multiplier{p.Criticality[in.Criticality], p.Exposure[in.Exposure], p.Environment[in.Environment]}
		result, text := float64(p.Severity[in.Severity]+threat), fmt.Sprintf("(%d + %d)", p.Severity[in.Severity], threat)
		for _, f := range factors {
			v, err := strconv.ParseFloat(json(f), 64)
			if err != nil {
				t.Fatal(err)
			}
			result *= v
			text += " × " + json(f)
		}
		if got, want := p.Compute(&in).Score, int(math.Round(result)); got != want {
			t.Errorf("the score is %d, the formula of the guide gives %d", got, want)
		}
		return fmt.Sprintf("%s = %s", text, strconv.FormatFloat(math.Round(result*100)/100, 'f', -1, 64))
	}
	b := p.Compute(&in)
	g.has("Risk score", fmt.Sprintf("%s, so the score is %d and the priority P%d.",
		calculation(p.EPSS.Points*2/5), b.Score, p.Priorities.PriorityOf(b.Score))) // an EPSS score of 0.2 of 0.5
	in.KEV = true
	b = p.Compute(&in)
	g.has("Risk score", fmt.Sprintf("%s: %d, P%d.", calculation(p.KEV), b.Score, p.Priorities.PriorityOf(b.Score)))
}

func TestVersions(t *testing.T) {
	g := readGuide(t)
	for _, s := range catalog.VersionStates {
		counts := "no"
		if s.Counted() {
			counts = "yes"
		}
		label := strings.ReplaceAll(string(s), "_", " ")
		g.has("Assets and versions", "| "+strings.ToUpper(label[:1])+label[1:]+" | "+counts+" |")
	}
	d := catalog.DefaultVersionArchiving
	if d.Mode != catalog.ArchivingDryRun || d.ReleaseDays != 0 {
		t.Errorf("version archiving is %+v by default: not what the guide says", d)
	}
	g.has("Assets and versions", fmt.Sprintf("without a scan for %d days", d.BranchDays))
}

func TestLicenses(t *testing.T) {
	g := readGuide(t)
	p := license.DefaultPolicy()
	for text, want := range map[string]license.Category{
		"MIT": license.Allowed, "Apache-2.0": license.Allowed, "BSD-3-Clause": license.Allowed, "": license.Allowed,
		"MPL-2.0": license.Review, "LGPL-3.0-only": license.Review, "Zimbra-1.3": license.Review, "Our own license": license.Review,
		"GPL-2.0-only": license.Denied, "GPL-3.0-or-later": license.Denied, "AGPL-3.0-only": license.Denied,
		"SSPL-1.0": license.Denied, "OSL-3.0": license.Denied, "CC-BY-NC-4.0": license.Denied,
		"MIT OR GPL-3.0-only": license.Allowed, "MIT AND GPL-3.0-only": license.Denied,
		"GPL-2.0-only WITH Classpath-exception-2.0": license.Denied,
	} {
		e := license.Normalize(text)
		if got, _ := p.Evaluate(&e); got != want {
			t.Errorf("license %q is %s by default, the guide says %s", text, got, want)
		}
	}
	for _, s := range []string{"`MIT OR GPL-3.0-only`", "`MIT AND GPL-3.0-only`", "`GPL-2.0-only WITH Classpath-exception-2.0`"} {
		g.has("Licenses", s)
	}
	if p.Evaluates("deb") {
		t.Error("the guide says that packages of an operating system are not checked")
	}
}

func TestNotifications(t *testing.T) {
	g := readGuide(t)
	events := map[notify.Kind]string{
		notify.KindMention: "Mentioned in a comment", notify.KindAssigned: "Finding assigned",
		notify.KindProposalDecided: "Proposal decided or replaced", notify.KindProposalWaiting: "Proposal waiting",
		notify.KindHeldWaiting: "Mitigations held", notify.KindSLADueSoon: "Finding due soon",
		notify.KindSLAOverdue: "Finding overdue", notify.KindRiskExpiring: "Risk acceptance ends within 7 days",
		notify.KindVersionEOL: "Version set to end of life", notify.KindAccountsDisabled: "Accounts disabled after inactivity",
		notify.KindArchived:        "Asset, product or team archived with findings that counted",
		notify.KindVersionArchived: "Versions with open findings archived automatically",
		notify.KindIntelProblem:    "KEV or EPSS data old, or its download failing",
		notify.KindAccountSecurity: "Second factor, recovery codes or password changed",
	}
	defaults := map[notify.Delivery]string{
		notify.DeliveryImmediate: "at once", notify.DeliveryDigest: "digest", notify.DeliveryAuto: "at once or digest¹",
	}
	if len(events) != len(notify.Kinds) {
		t.Errorf("the guide lists %d events, the code has %d", len(events), len(notify.Kinds))
	}
	for _, k := range notify.Kinds {
		want := defaults[notify.DefaultPreference(k).Delivery]
		if !k.Configurable() {
			want += ", cannot be changed"
		}
		_, rest, ok := strings.Cut(g.sections["Notifications"], "| "+events[k]+" | ")
		cells := strings.SplitN(rest, " | ", 3)
		if !ok || events[k] == "" || len(cells) < 2 || strings.TrimSuffix(cells[1], " |") != want {
			t.Errorf("the guide does not list %s with the default %q", k, want)
		}
	}
}

func TestAttachments(t *testing.T) {
	g := readGuide(t)
	g.has("Attachments", fmt.Sprintf("takes up to %d files, a finding up to %d.", attachment.MaxPerParent, attachment.MaxPerFinding))
	g.has("Attachments", fmt.Sprintf("a file is %d MiB", config.Default().Attachments.MaxSize>>20))
}
