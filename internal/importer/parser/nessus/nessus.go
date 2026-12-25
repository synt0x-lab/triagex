// Package nessus parses Nessus reports (format "nessus": the .nessus export,
// NessusClientData_v2).
//
// # Mapping
//
// Every ReportItem with a severity above 0 is a finding on the host of its
// ReportHost (target: the host's name, asset type host):
//
//   - kind: "vulnerability" when the plugin names a CVE, else "misconfiguration"
//   - rule ID: pluginID; title: pluginName
//   - severity (parser): 1 → low · 2 → medium · 3 → high · 4 → critical (Nessus's own
//     rating); CVSS v3 vector and score, else v2, stored for display
//   - severity 0 (informational plugins: inventory and scan information) is skipped
//     as "informational"
//   - vulnerability IDs: the CVEs; CWEs: cwe; references: see_also
//   - description: synopsis and description; remediation: solution ("n/a" dropped)
//   - location: port and protocol; plugin_output as the snippet, with credential
//     header values redacted
//   - fix state: unknown (plugins state solutions in prose)
//
// Identity: port and protocol; with tool, kind and rule ID, one finding
// per plugin and port. A plugin that gains its first CVE changes kind and thereby
// identity: the old finding is mitigated and a new one opened, once.
//
// Nessus findings are not correlated with other tools: the correlation key is CVE
// plus package, and Nessus names no package.
//
// Plugin 19506 "Nessus Scan Information" is read, not imported: "Credentialed
// checks : no" records the warning credentialed_checks_failed for the host, and the
// Nessus version is the tool version.
package nessus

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

const toolName = "Nessus"

// scanInformation is the plugin that reports how the scan ran.
const scanInformation = "19506"

// Parser reads .nessus reports.
type Parser struct{}

// Format implements parser.Parser.
func (Parser) Format() parser.Format { return parser.FormatNessus }

// item is a ReportItem.
type item struct {
	Port         string   `xml:"port,attr"`
	Protocol     string   `xml:"protocol,attr"`
	Severity     string   `xml:"severity,attr"`
	PluginID     string   `xml:"pluginID,attr"`
	PluginName   string   `xml:"pluginName,attr"`
	PluginName2  string   `xml:"plugin_name"`
	Synopsis     string   `xml:"synopsis"`
	Description  string   `xml:"description"`
	Solution     string   `xml:"solution"`
	SeeAlso      string   `xml:"see_also"`
	RiskFactor   string   `xml:"risk_factor"`
	PluginOutput string   `xml:"plugin_output"`
	CVEs         []string `xml:"cve"`
	CWEs         []string `xml:"cwe"`
	CVSS3Vector  string   `xml:"cvss3_vector"`
	CVSS3Score   string   `xml:"cvss3_base_score"`
	CVSSVector   string   `xml:"cvss_vector"`
	CVSSScore    string   `xml:"cvss_base_score"`
}

// Parse implements parser.Parser.
func (Parser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	dec := xmlstream.New(r)
	root, err := dec.Root()
	if err != nil {
		return parser.Report{}, err
	}
	if root.Name.Local != "NessusClientData_v2" {
		return parser.Report{}, dec.Invalid("not a Nessus report (root element is not NessusClientData_v2)")
	}
	p := &parse{ctx: ctx, dec: dec, emit: emit, rep: parser.Report{Targets: []parser.Target{}}, targets: map[string]int{}}
	err = dec.Children(func(start xml.StartElement) error {
		if start.Name.Local != "Report" {
			return dec.Skip() // Policy: scan settings, never imported.
		}
		return dec.Children(func(start xml.StartElement) error {
			if start.Name.Local != "ReportHost" {
				return dec.Skip()
			}
			return p.host(attr(start, "name"))
		})
	})
	if err != nil {
		return parser.Report{}, err
	}
	if err := dec.End(); err != nil {
		return parser.Report{}, err
	}
	p.rep.Tools = []parser.Tool{{Name: toolName, Version: p.version}}
	return p.rep, nil
}

type parse struct {
	ctx     context.Context
	dec     *xmlstream.Decoder
	emit    func(parser.Finding) error
	rep     parser.Report
	targets map[string]int
	version string
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// target returns the index of a host's target, adding it when new. Hosts are
// identified by the name Nessus scanned them by: scan by host name, not IP address,
// where addresses change.
func (p *parse) target(name string) int {
	name = strings.ToLower(strings.TrimSpace(name))
	if i, ok := p.targets[name]; ok {
		return i
	}
	t := parser.Target{AssetType: catalog.AssetHost, Identifier: name}
	if name == "" {
		t = parser.Target{}
	}
	p.rep.Targets = append(p.rep.Targets, t)
	p.targets[name] = len(p.rep.Targets) - 1
	return p.targets[name]
}

func (p *parse) host(name string) error {
	target := p.target(name)
	return p.dec.Children(func(start xml.StartElement) error {
		if start.Name.Local != "ReportItem" {
			return p.dec.Skip() // HostProperties: inventory.
		}
		if err := p.ctx.Err(); err != nil {
			return err
		}
		var it item
		if err := p.dec.Decode(&it, start); err != nil {
			return err
		}
		if strings.TrimSpace(it.PluginID) == scanInformation {
			p.scanInformation(target, it.PluginOutput)
		}
		f, skip := finding(&it)
		if skip != "" {
			p.rep.Skip(skip)
			return nil
		}
		f.Target = target
		return p.emit(f)
	})
}

var (
	credentialedNo = regexp.MustCompile(`(?mi)^\s*Credentialed checks\s*:\s*no\b`)
	nessusVersion  = regexp.MustCompile(`(?mi)^\s*Nessus version\s*:\s*([0-9][0-9A-Za-z.\-]{0,31})\s*$`)
)

// scanInformation reads plugin 19506.
func (p *parse) scanInformation(target int, output string) {
	if credentialedNo.MatchString(output) {
		p.rep.Warn(parser.WarnCredentialedChecksFailed, target)
	}
	if m := nessusVersion.FindStringSubmatch(output); m != nil && p.version == "" {
		p.version = m[1]
	}
}

var severities = map[string]severity.Level{"1": severity.Low, "2": severity.Medium, "3": severity.High, "4": severity.Critical}

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// finding maps a ReportItem; skip is set when it is not imported.
func finding(it *item) (parser.Finding, parser.SkipReason) {
	sev := strings.TrimSpace(it.Severity)
	if sev == "0" {
		return parser.Finding{}, parser.SkipInformational
	}
	level, ok := severities[sev]
	if !ok {
		level = severity.Unknown
	}
	toolSeverity := strings.TrimSpace(it.RiskFactor)
	if toolSeverity == "" || strings.EqualFold(toolSeverity, "none") {
		toolSeverity = sev
	}
	rule := strings.TrimSpace(it.PluginID)
	title := strings.TrimSpace(it.PluginName)
	if title == "" {
		title = strings.TrimSpace(it.PluginName2)
	}
	if title == "" {
		title = "Nessus plugin " + rule
	}
	var cves []string
	for _, c := range it.CVEs {
		c = strings.ToUpper(strings.TrimSpace(c))
		if cvePattern.MatchString(c) {
			cves = append(cves, c)
		}
	}
	kind := parser.KindMisconfiguration
	if len(cves) > 0 {
		kind = parser.KindVulnerability
	}
	var cwes []int
	for _, c := range it.CWEs {
		if n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(c), "CWE-")); err == nil && n > 0 {
			cwes = append(cwes, n)
		}
	}
	var refs []string
	for _, ref := range strings.Fields(it.SeeAlso) {
		if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
			refs = append(refs, ref)
		}
	}
	port, err := strconv.Atoi(strings.TrimSpace(it.Port))
	if err != nil || port < 0 || port > parser.MaxPort {
		port = 0
	}
	protocol := strings.ToLower(strings.TrimSpace(it.Protocol))
	remediation := text(it.Solution)
	if strings.EqualFold(remediation, "n/a") {
		remediation = ""
	}
	return parser.Finding{
		Tool: toolName, Kind: kind, RuleID: rule, Title: title,
		Description: join(text(it.Synopsis), text(it.Description)), Remediation: remediation,
		References: refs, VulnerabilityIDs: cves, CWEs: cwes,
		ToolSeverity: toolSeverity, CVSS: cvss(it), Severity: level, SeveritySource: severity.SourceParser,
		Location: parser.Location{
			Port: port, Protocol: protocol, Snippet: parser.RedactCredentials(text(it.PluginOutput)),
			FixState: parser.FixUnknown,
		},
		Identity: parser.Identity{Components: parser.NetworkComponents(port, protocol)},
	}, ""
}

// cvss returns the CVSS v3 rating, else v2 ("CVSS2#AV:N/..."), else nil.
func cvss(it *item) *severity.CVSS {
	for _, c := range []struct{ vector, score string }{
		{it.CVSS3Vector, it.CVSS3Score}, {strings.TrimPrefix(strings.TrimSpace(it.CVSSVector), "CVSS2#"), it.CVSSScore},
	} {
		score, err := strconv.ParseFloat(strings.TrimSpace(c.score), 64)
		if err != nil {
			continue
		}
		if rating, err := severity.NewCVSS(c.vector, score); err == nil {
			return &rating
		}
	}
	return nil
}

// text removes the indentation of pretty-printed reports from each line.
func text(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func join(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "\n\n")
}
