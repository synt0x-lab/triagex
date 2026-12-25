// Package burp parses Burp Suite XML issue exports (format "burp-xml": Target →
// "Report selected issues" → XML, or the Dashboard's issue export).
//
// # Mapping
//
// Every issue is a finding of kind "weakness" on the web application of its host
// (target: the origin of host, asset type web_application):
//
//   - rule ID: type (Burp's numeric issue type); title: name
//   - severity (parser): High → high · Medium → medium · Low → low · Information →
//     info; "False positive" is skipped as suppressed
//   - confidence: Certain → high · Firm → medium · Tentative → low
//   - CWEs: the CWE IDs in vulnerabilityClassifications; references: the links in
//     references
//   - description: issueBackground, issueDetail and the issueDetailItems; remediation:
//     remediationDetail and remediationBackground; both converted from HTML to text
//   - location: the method of the first request (GET without one), the URL (path with
//     sorted query parameter names) and the parameter, which Burp appends to the
//     location as " [name parameter]" (also cookie, header and others)
//
// Identity: method, URL and parameter.
//
// Requests and responses are dropped before decoding and make the report sensitive
// (Report.HTTPMessages); export issues without them where possible.
package burp

import (
	"context"
	"encoding/xml"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/xmlstream"
	"github.com/synt0x-lab/triagex/internal/severity"
)

const toolName = "Burp Suite"

// messages are the elements of HTTP messages.
var messages = []string{"request", "response", "responseRedirected"}

// Parser reads Burp Suite XML issue exports.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatBurpXML }

// issue is a Burp issue; the messages are already empty.
type issue struct {
	Type                  string   `xml:"type"`
	Name                  string   `xml:"name"`
	Host                  string   `xml:"host"`
	Path                  string   `xml:"path"`
	Location              string   `xml:"location"`
	Severity              string   `xml:"severity"`
	Confidence            string   `xml:"confidence"`
	IssueBackground       string   `xml:"issueBackground"`
	RemediationBackground string   `xml:"remediationBackground"`
	References            string   `xml:"references"`
	Classifications       string   `xml:"vulnerabilityClassifications"`
	IssueDetail           string   `xml:"issueDetail"`
	IssueDetailItems      []string `xml:"issueDetailItems>issueDetailItem"`
	RemediationDetail     string   `xml:"remediationDetail"`
	Requests              []struct {
		Request struct {
			Method string `xml:"method,attr"`
		} `xml:"request"`
	} `xml:"requestresponse"`
}

// Parse implements parser.Parser.
func (Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	dec := xmlstream.New(r, messages...)
	root, err := dec.Root()
	if err != nil {
		return parser.Report{}, err
	}
	if root.Name.Local != "issues" {
		return parser.Report{}, dec.Invalid("not a Burp Suite XML export (root element is not issues)")
	}
	rep := parser.Report{Targets: []parser.Target{}}
	targets := map[string]int{}
	target := func(origin string) int {
		if i, ok := targets[origin]; ok {
			return i
		}
		t := parser.Target{AssetType: catalog.AssetWebApplication, Identifier: origin}
		if origin == "" {
			t = parser.Target{}
		}
		rep.Targets = append(rep.Targets, t)
		targets[origin] = len(rep.Targets) - 1
		return targets[origin]
	}
	err = dec.Children(func(start xml.StartElement) error {
		if start.Name.Local != "issue" {
			return dec.Skip()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var is issue
		if err := dec.Decode(&is, start); err != nil {
			return err
		}
		f, skip := finding(&is)
		if skip != "" {
			rep.Skip(skip)
			return nil
		}
		origin, _, _ := parser.WebURL(strings.TrimSpace(is.Host))
		f.Target = target(origin)
		return emit(f)
	})
	if err != nil {
		return parser.Report{}, err
	}
	if err := dec.End(); err != nil {
		return parser.Report{}, err
	}
	version := ""
	for _, a := range root.Attr {
		if a.Name.Local == "burpVersion" {
			version = strings.TrimSpace(a.Value)
		}
	}
	rep.Tools = []parser.Tool{{Name: toolName, Version: version}}
	rep.HTTPMessages = dec.Dropped()
	return rep, nil
}

var severities = map[string]severity.Level{
	"high": severity.High, "medium": severity.Medium, "low": severity.Low, "information": severity.Info,
}

var confidences = map[string]severity.Confidence{
	"certain": severity.ConfidenceHigh, "firm": severity.ConfidenceMedium, "tentative": severity.ConfidenceLow,
}

var (
	cwePattern  = regexp.MustCompile(`\bCWE-(\d{1,6})\b`)
	hrefPattern = regexp.MustCompile(`(?i)href\s*=\s*["'](https?://[^"'\s<>]+)["']`)
)

// finding maps an issue; skip is set when it is not imported.
func finding(is *issue) (parser.Finding, parser.SkipReason) {
	toolSeverity := strings.TrimSpace(is.Severity)
	if strings.EqualFold(toolSeverity, "false positive") {
		return parser.Finding{}, parser.SkipSuppressed
	}
	level, ok := severities[strings.ToLower(toolSeverity)]
	if !ok {
		level = severity.Unknown
	}
	rule := strings.TrimSpace(is.Type)
	title := strings.TrimSpace(is.Name)
	if title == "" {
		title = "Burp Suite issue " + rule
	}
	var cwes []int
	for _, m := range cwePattern.FindAllStringSubmatch(is.Classifications, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			cwes = append(cwes, n)
		}
	}
	var refs []string
	for _, m := range hrefPattern.FindAllStringSubmatch(is.References, -1) {
		refs = append(refs, m[1])
	}
	method := "GET"
	for _, rr := range is.Requests {
		if m := strings.ToUpper(strings.TrimSpace(rr.Request.Method)); m != "" {
			method = m
			break
		}
	}
	path := strings.TrimSpace(is.Path)
	url := parser.WebPath(path)
	param := parameter(path, strings.TrimSpace(is.Location))
	detail := []string{is.IssueBackground, is.IssueDetail}
	detail = append(detail, is.IssueDetailItems...)
	return parser.Finding{
		Tool: toolName, Kind: parser.KindWeakness, RuleID: rule, Title: title,
		Description: paragraphs(detail...), Remediation: paragraphs(is.RemediationDetail, is.RemediationBackground),
		References: refs, CWEs: cwes,
		ToolSeverity: toolSeverity, Severity: level, SeveritySource: severity.SourceParser,
		Confidence: confidences[strings.ToLower(strings.TrimSpace(is.Confidence))],
		Location:   parser.Location{Method: method, URL: url, Parameter: param},
		Identity:   parser.Identity{Components: parser.WebComponents(method, url, param)},
	}, ""
}

// parameter returns what Burp appends to the path in the location: "/p [q parameter]"
// → "q", "/p [b_id cookie]" → "b_id", "/p [URL path filename]" → "URL path filename".
// The path itself may contain brackets (attack payloads), so only the suffix after
// the path counts.
func parameter(path, location string) string {
	rest, ok := strings.CutPrefix(location, path)
	if !ok {
		return ""
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, "[") || !strings.HasSuffix(rest, "]") {
		return ""
	}
	name := strings.TrimSpace(rest[1 : len(rest)-1])
	for _, kind := range []string{" parameter", " cookie"} {
		if n, ok := strings.CutSuffix(name, kind); ok && n != "" {
			return strings.TrimSpace(n)
		}
	}
	return name
}

// paragraphs converts HTML fragments to text and joins the non-empty ones.
func paragraphs(parts ...string) string {
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(parser.HTMLText(p)); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n\n")
}
