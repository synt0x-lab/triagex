// Package zap parses OWASP ZAP reports: the traditional JSON report (format
// "zap-json", zap-baseline.py -J, "Traditional JSON" and "Traditional JSON Plus")
// and the traditional XML report (format "zap-xml", -x, "Traditional XML" and
// "Traditional XML Plus").
//
// # Mapping
//
// Every alert instance is a finding of kind "weakness" on the web application of its
// site (target: the site's origin, asset type web_application):
//
//   - rule ID: alertRef (plugin ID with variant, e.g. "10020-1"), else pluginid
//   - severity (parser): riskcode 0 → info · 1 → low · 2 → medium · 3 → high
//   - confidence: 1 → low · 2 → medium · 3 → high · 4 → confirmed ("user
//     confirmed"); 0 ("false positive") is skipped as suppressed
//   - CWE: cweid; references: the URLs in reference
//   - description and remediation: desc and solution converted from HTML to text,
//     plus the instance's other information
//   - location: method, URL (path and sorted query parameter names) and parameter;
//     evidence as the snippet, with credential header values redacted
//
// Identity: method, URL and parameter: one finding per rule and place.
//
// HTTP messages of the "Plus" variants (requestHeader, requestBody, responseHeader,
// responseBody) are dropped before decoding and make the report sensitive
// (Report.HTTPMessages). Attack payloads are not stored.
package zap

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// toolName is the tool of every finding. ZAP was called "OWASP ZAP" in older
// reports; the name is fixed so that the scan scope does not change with it.
const toolName = "ZAP"

// alert is a ZAP alert in either format.
type alert struct {
	PluginID   string
	AlertRef   string
	Name       string
	RiskCode   string
	Confidence string
	RiskDesc   string
	Desc       string
	Solution   string
	OtherInfo  string
	Reference  string
	CWEID      string
	Instances  []instance
}

// instance is one place where ZAP raised an alert.
type instance struct {
	URI       string
	Method    string
	Param     string
	Evidence  string
	OtherInfo string
}

// builder turns alerts into findings and collects the report.
type builder struct {
	ctx     context.Context
	emit    func(parser.Finding) error
	report  parser.Report
	targets map[string]int
}

func newBuilder(ctx context.Context, emit func(parser.Finding) error) *builder {
	return &builder{ctx: ctx, emit: emit, report: parser.Report{Targets: []parser.Target{}}, targets: map[string]int{}}
}

// target returns the index of the target of a site, adding it when new; -1 when the
// site name is not a URL. Every site of the report is a target, also one without
// alerts: its findings are no longer reported, so they are fixed.
func (b *builder) target(site string) int {
	origin, _, ok := parser.WebURL(site)
	if !ok {
		return -1
	}
	if i, ok := b.targets[origin]; ok {
		return i
	}
	b.report.Targets = append(b.report.Targets, parser.Target{AssetType: catalog.AssetWebApplication, Identifier: origin})
	b.targets[origin] = len(b.report.Targets) - 1
	return b.targets[origin]
}

var risks = map[string]severity.Level{"0": severity.Info, "1": severity.Low, "2": severity.Medium, "3": severity.High}

var riskNames = map[string]string{"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}

var confidences = map[string]severity.Confidence{
	"1": severity.ConfidenceLow, "2": severity.ConfidenceMedium, "3": severity.ConfidenceHigh, "4": severity.ConfidenceConfirmed,
}

// add emits the findings of an alert of a site.
func (b *builder) add(site string, a *alert) error {
	a.RiskCode, a.Confidence = strings.TrimSpace(a.RiskCode), strings.TrimSpace(a.Confidence)
	if a.Confidence == "0" {
		for range max(len(a.Instances), 1) {
			b.report.Skip(parser.SkipSuppressed)
		}
		return nil
	}
	level, ok := risks[a.RiskCode]
	if !ok {
		level = severity.Unknown
	}
	rule := strings.TrimSpace(a.AlertRef)
	if rule == "" {
		rule = strings.TrimSpace(a.PluginID)
	}
	title := strings.TrimSpace(a.Name)
	if title == "" {
		title = "ZAP alert " + rule
	}
	desc := parser.HTMLText(a.Desc)
	var cwes []int
	if n, err := strconv.Atoi(strings.TrimSpace(a.CWEID)); err == nil && n > 0 {
		cwes = []int{n}
	}
	siteTarget := b.target(site)
	for i := range a.Instances {
		in := &a.Instances[i]
		if err := b.ctx.Err(); err != nil {
			return err
		}
		target, loc := siteTarget, parser.WebPath(in.URI)
		if origin, l, ok := parser.WebURL(in.URI); ok {
			loc = l
			if target < 0 {
				target = b.target(origin)
			}
		}
		if target < 0 {
			target = b.unnamed()
		}
		description := desc
		if other := strings.TrimSpace(parser.HTMLText(firstNonEmpty(in.OtherInfo, a.OtherInfo))); other != "" {
			description = strings.TrimSpace(description + "\n\n" + parser.RedactCredentials(other))
		}
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		f := parser.Finding{
			Target: target, Tool: toolName, Kind: parser.KindWeakness, RuleID: rule, Title: title,
			Description: description, Remediation: parser.HTMLText(a.Solution), References: references(a.Reference),
			CWEs: cwes, ToolSeverity: riskNames[a.RiskCode], Severity: level, SeveritySource: severity.SourceParser,
			Confidence: confidences[a.Confidence],
			Location: parser.Location{
				Method: method, URL: loc, Parameter: strings.TrimSpace(in.Param),
				Snippet: parser.RedactCredentials(in.Evidence),
			},
			Identity: parser.Identity{Components: parser.WebComponents(method, loc, strings.TrimSpace(in.Param))},
		}
		if err := b.emit(f); err != nil {
			return err
		}
	}
	return nil
}

// unnamed returns the target without identifier, for instances without a usable URL
// on a site without one.
func (b *builder) unnamed() int {
	if i, ok := b.targets[""]; ok {
		return i
	}
	b.report.Targets = append(b.report.Targets, parser.Target{})
	b.targets[""] = len(b.report.Targets) - 1
	return b.targets[""]
}

// references returns the URLs of ZAP's reference field (HTML paragraphs).
func references(html string) []string {
	var out []string
	for line := range strings.Lines(parser.HTMLText(html)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://") {
			out = append(out, line)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// text is a JSON value that ZAP writes as a string or, in some versions, as a number.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*t = text(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*t = text(n.String())
	return nil
}

// tool returns the report's tool.
func tool(version string) []parser.Tool {
	return []parser.Tool{{Name: toolName, Version: strings.TrimSpace(version)}}
}
