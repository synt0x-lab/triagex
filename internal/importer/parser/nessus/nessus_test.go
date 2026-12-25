package nessus_test

import (
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/nessus"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGolden(t *testing.T) { parsertest.Golden(t, nessus.Parser{}) }

func FuzzParse(f *testing.F) { parsertest.Fuzz(f, nessus.Parser{}) }

const report = `<?xml version="1.0" ?>
<NessusClientData_v2>
<Policy><policyName>secret policy</policyName></Policy>
<Report name="weekly">
<ReportHost name="DB1.example.internal">
<HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information">
<plugin_output>Information about this scan :
  Nessus version : 10.8.3
  Credentialed checks : no
</plugin_output></ReportItem>
<ReportItem port="443" svc_name="www" protocol="TCP" severity="3" pluginID="200000" pluginName="OpenSSL 3.0 &lt; 3.0.14">
<synopsis>The remote service is affected.</synopsis><description>  Indented
  text.</description><solution>Upgrade to OpenSSL 3.0.14.</solution>
<see_also>https://www.openssl.org/news/secadv/20240528.txt
  ftp://not.a.reference</see_also>
<cve>CVE-2024-4741</cve><cve>cve-2024-5535</cve><cve>bogus</cve><cwe>416</cwe>
<cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P</cvss_vector><cvss_base_score>7.5</cvss_base_score>
<risk_factor>High</risk_factor>
<plugin_output>Set-Cookie: sid=abc
Installed version : 3.0.2</plugin_output></ReportItem>
<ReportItem port="22" protocol="tcp" severity="4" pluginID="1" pluginName="SSH weak config">
<cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector><cvss3_base_score>9.8</cvss3_base_score>
<cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss_vector><cvss_base_score>10.0</cvss_base_score>
<solution>n/a</solution><risk_factor>Critical</risk_factor></ReportItem>
</ReportHost>
<ReportHost name="db1.example.internal"><ReportItem port="22" protocol="tcp" severity="2" pluginID="2" pluginName="Again"/></ReportHost>
</Report>
</NessusClientData_v2>`

func TestReport(t *testing.T) {
	out := parsertest.MustParse(t, nessus.Parser{}, []byte(report))
	rep := out.Report
	want := []parser.Target{{AssetType: catalog.AssetHost, Identifier: "db1.example.internal"}}
	switch {
	case !slices.Equal(rep.Targets, want):
		t.Errorf("targets: %+v (host names are case-insensitive)", rep.Targets)
	case !slices.Equal(rep.Warnings, []parser.Warning{{Code: parser.WarnCredentialedChecksFailed, Target: 0}}):
		t.Errorf("warnings: %+v", rep.Warnings)
	case rep.Skipped[parser.SkipInformational] != 1 || rep.Tools[0].Version != "10.8.3":
		t.Errorf("skipped %v, tools %+v", rep.Skipped, rep.Tools)
	case len(out.Findings) != 3:
		t.Fatalf("got %d findings", len(out.Findings))
	}
	v, m := out.Findings[0], out.Findings[1]
	switch {
	case v.Kind != parser.KindVulnerability || !slices.Equal(v.VulnerabilityIDs, []string{"CVE-2024-4741", "CVE-2024-5535"}):
		t.Errorf("vulnerability: %s %v", v.Kind, v.VulnerabilityIDs)
	case v.Severity != severity.High || v.ToolSeverity != "High" || v.CVSS == nil || v.CVSS.Version != "2.0" || v.CVSS.Score != 7.5:
		t.Errorf("severity: %s %s %+v", v.Severity, v.ToolSeverity, v.CVSS)
	case v.Location.Port != 443 || v.Location.Protocol != "tcp" || v.Location.FixState != parser.FixUnknown:
		t.Errorf("location: %+v", v.Location)
	case v.Location.Snippet != "Set-Cookie: [redacted]\nInstalled version : 3.0.2":
		t.Errorf("snippet: %q", v.Location.Snippet)
	case v.Description != "The remote service is affected.\n\nIndented\ntext.":
		t.Errorf("description: %q", v.Description)
	case !slices.Equal(v.References, []string{"https://www.openssl.org/news/secadv/20240528.txt"}) || !slices.Equal(v.CWEs, []int{416}):
		t.Errorf("references/CWEs: %v %v", v.References, v.CWEs)
	case !slices.Equal(v.Identity.Components, []string{"port:443", "protocol:tcp"}):
		t.Errorf("identity: %v", v.Identity.Components)
	}
	switch {
	case m.Kind != parser.KindMisconfiguration || m.Severity != severity.Critical || m.Location.FixState != "":
		t.Errorf("misconfiguration: %+v", m)
	case m.CVSS == nil || m.CVSS.Version != "3.1" || m.CVSS.Score != 9.8:
		t.Errorf("CVSS v3 must win over v2: %+v", m.CVSS)
	case m.Remediation != "":
		t.Errorf("remediation n/a must be dropped: %q", m.Remediation)
	}
}

func TestNotNessus(t *testing.T) {
	_, err := parsertest.Parse(t, nessus.Parser{}, []byte(`<NessusClientData><Report/></NessusClientData>`))
	if err == nil {
		t.Fatal("a v1 report must be rejected")
	}
}
