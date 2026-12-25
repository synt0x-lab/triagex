package trivy_test

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/importer/parser/trivy"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGolden(t *testing.T) {
	parsertest.Golden(t, trivy.Parser{})
}

func FuzzParse(f *testing.F) {
	parsertest.Fuzz(f, trivy.Parser{})
}

// report builds a Trivy report with the given artifact and results.
func report(artifactName, artifactType, metadata string, results ...string) []byte {
	if metadata == "" {
		metadata = "{}"
	}
	return fmt.Appendf(nil, `{"SchemaVersion":2,"Trivy":{"Version":"0.76.2"},"ArtifactName":%q,"ArtifactType":%q,"Metadata":%s,"Results":[%s]}`,
		artifactName, artifactType, metadata, strings.Join(results, ","))
}

func parse(t *testing.T, data []byte) parsertest.Output {
	t.Helper()
	return parsertest.MustParse(t, trivy.Parser{}, data)
}

func TestVulnerability(t *testing.T) {
	t.Parallel()
	out := parse(t, report("alpine:3.10", "container_image", "", `{
		"Target": "alpine:3.10 (alpine 3.10.9)", "Class": "os-pkgs", "Type": "alpine",
		"Packages": [{"Name": "musl"}],
		"Vulnerabilities": [{
			"VulnerabilityID": "CVE-2020-28928", "VendorIDs": ["GHSA-ppp9-7jff-5vj2", "DSA-1234-1"],
			"PkgName": "musl", "PkgIdentifier": {"PURL": "pkg:apk/alpine/musl@1.1.22-r3?arch=x86_64&distro=3.10.9"},
			"InstalledVersion": "1.1.22-r3", "FixedVersion": "1.1.22-r4, 1.2.2", "SeveritySource": "redhat",
			"Severity": "MEDIUM", "Title": "musl: wcsnrtombs overflow", "Description": "In musl libc ...",
			"CweIDs": ["CWE-787"], "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2020-28928",
			"References": ["https://a", "https://avd.aquasec.com/nvd/cve-2020-28928"],
			"CVSS": {
				"nvd": {"V2Vector": "AV:L/AC:L/Au:N/C:N/I:N/A:P", "V2Score": 2.1, "V3Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", "V3Score": 5.5},
				"redhat": {"V3Vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H", "V3Score": 4.7}
			}
		}]
	}`))
	if len(out.Findings) != 1 {
		t.Fatalf("got %d findings", len(out.Findings))
	}
	f := out.Findings[0]
	switch {
	case f.Tool != "Trivy" || f.Kind != parser.KindVulnerability || f.RuleID != "CVE-2020-28928":
		t.Errorf("tool/kind/rule: %+v", f)
	case f.Severity != severity.Medium || f.SeveritySource != severity.SourceParser || f.ToolSeverity != "MEDIUM":
		t.Errorf("severity: %s/%s/%s", f.Severity, f.SeveritySource, f.ToolSeverity)
	case f.CVSS == nil || f.CVSS.Score != 4.7 || f.CVSS.Version != "3.1":
		t.Errorf("CVSS must be the severity source vendor's: %+v", f.CVSS)
	case !slices.Equal(f.VulnerabilityIDs, []string{"CVE-2020-28928", "GHSA-ppp9-7jff-5vj2", "DSA-1234-1"}):
		t.Errorf("vulnerability IDs: %v", f.VulnerabilityIDs)
	case !slices.Equal(f.CWEs, []int{787}):
		t.Errorf("CWEs: %v", f.CWEs)
	case !slices.Equal(f.Location.FixedVersions, []string{"1.1.22-r4", "1.2.2"}) || f.Location.Path != "":
		t.Errorf("location: %+v", f.Location)
	case !slices.Equal(f.References, []string{"https://avd.aquasec.com/nvd/cve-2020-28928", "https://a"}):
		t.Errorf("references: %v", f.References)
	case !slices.Equal(f.Identity.Components, []string{"pkg:apk/alpine/musl", ""}):
		t.Errorf("identity must not contain the version or distro: %v", f.Identity.Components)
	}
	want := parser.Target{AssetType: catalog.AssetContainerImage, Identifier: "alpine:3.10", Version: "3.10", VersionKind: catalog.VersionRelease}
	if !slices.Equal(out.Report.Targets, []parser.Target{want}) || !slices.Equal(out.Report.Tools, []parser.Tool{{Name: "Trivy", Version: "0.76.2"}}) {
		t.Errorf("report: %+v", out.Report)
	}
}

// TestFixState: Trivy's fix status mapped to the fix state. A fixed
// version always wins; an old report without the status field and without a fixed
// version has no fix, as Trivy's table output shows it.
func TestFixState(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		status, fixed string
		want          parser.FixState
	}{
		{"fixed", "1.2.3", parser.FixAvailable},
		{"", "1.2.3", parser.FixAvailable},
		{"affected", "", parser.FixNone},
		{"will_not_fix", "", parser.FixNone},
		{"fix_deferred", "", parser.FixNone},
		{"end_of_life", "", parser.FixNone},
		{"", "", parser.FixNone},
		{"under_investigation", "", parser.FixUnknown},
		{"unknown", "", parser.FixUnknown},
		{"fixed", "", parser.FixUnknown}, // contradicting: no version
		{"affected", "2.0.0", parser.FixAvailable},
		{"something_new", "", parser.FixUnknown},
	} {
		out := parse(t, report("demo", "filesystem", "", fmt.Sprintf(`{
			"Target": "go.mod", "Class": "lang-pkgs", "Type": "gomod",
			"Vulnerabilities": [{"VulnerabilityID": "CVE-2026-1", "PkgName": "golang.org/x/text",
				"InstalledVersion": "0.3.5", "FixedVersion": %q, "Status": %q, "Severity": "HIGH"}]
		}`, tt.fixed, tt.status)))
		if got := out.Findings[0].Location.FixState; got != tt.want {
			t.Errorf("status %q, fixed %q: fix state %q, want %q", tt.status, tt.fixed, got, tt.want)
		}
	}
}

func TestVulnerabilityIdentity(t *testing.T) {
	t.Parallel()
	vuln := func(version, path string) string {
		return fmt.Sprintf(`{"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "PkgPath": %q, "InstalledVersion": %q, "Severity": "HIGH",
			"PkgIdentifier": {"PURL": "pkg:npm/lodash@%s"}}`, path, version, version)
	}
	out := parse(t, report("/src", "filesystem", "",
		`{"Target": "web/package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [`+vuln("4.17.15", "")+`,`+vuln("4.17.20", "")+`]}`,
		`{"Target": "Node.js", "Class": "lang-pkgs", "Type": "node-pkg", "Vulnerabilities": [`+vuln("4.17.15", "app/node_modules/lodash/package.json")+`]}`,
	))
	ids := make([][]string, len(out.Findings))
	for i, f := range out.Findings {
		ids[i] = f.Identity.Components
	}
	if !slices.Equal(ids[0], ids[1]) {
		t.Errorf("an upgrade that is still vulnerable must keep the identity: %v vs %v", ids[0], ids[1])
	}
	if !slices.Equal(ids[0], []string{"pkg:npm/lodash", "web/package-lock.json"}) {
		t.Errorf("lock file identity: %v", ids[0])
	}
	if !slices.Equal(ids[2], []string{"pkg:npm/lodash", "app/node_modules/lodash/package.json"}) {
		t.Errorf("package path identity: %v", ids[2])
	}
}

func TestCVSSSelection(t *testing.T) {
	t.Parallel()
	vuln := func(source, cvss string) string {
		return fmt.Sprintf(`{"Target": "go.mod", "Class": "lang-pkgs", "Type": "gomod", "Vulnerabilities": [
			{"VulnerabilityID": "CVE-2024-1234", "PkgName": "x", "Severity": "LOW", "SeveritySource": %q, "CVSS": %s}]}`, source, cvss)
	}
	tests := []struct {
		name, source, cvss string
		want               *severity.CVSS
	}{
		{
			"nvd fallback, 4.0 preferred", "ghsa", `{"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8,
			"V40Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "V40Score": 9.3}}`,
			&severity.CVSS{Version: "4.0", Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Score: 9.3},
		},
		{
			"first vendor alphabetically", "", `{"redhat": {"V3Score": 5.0, "V3Vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}, "amazon": {"V2Score": 4.3, "V2Vector": "AV:N/AC:M/Au:N/C:N/I:P/A:N"}}`,
			&severity.CVSS{Version: "2.0", Vector: "AV:N/AC:M/Au:N/C:N/I:P/A:N", Score: 4.3},
		},
		{
			"invalid ratings skipped", "nvd", `{"nvd": {"V3Score": 42, "V3Vector": "CVSS:3.1/AV:N"}, "zz": {"V3Score": 1.0}}`,
			&severity.CVSS{Score: 1.0},
		},
		{"none", "", `{}`, nil},
	}
	for _, tt := range tests {
		got := parse(t, report("/src", "filesystem", "", vuln(tt.source, tt.cvss))).Findings[0]
		if (got.CVSS == nil) != (tt.want == nil) || got.CVSS != nil && *got.CVSS != *tt.want {
			t.Errorf("%s: CVSS = %+v, want %+v", tt.name, got.CVSS, tt.want)
		}
		if got.Severity != severity.Low {
			t.Errorf("%s: CVSS must never change the severity, got %s", tt.name, got.Severity)
		}
	}
}

func TestSeverities(t *testing.T) {
	t.Parallel()
	var vulns []string
	raw := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "", "high", "NEGLIGIBLE"}
	for i, s := range raw {
		vulns = append(vulns, fmt.Sprintf(`{"VulnerabilityID": "CVE-2024-%04d", "PkgName": "p", "Severity": %q}`, 1000+i, s))
	}
	out := parse(t, report("/src", "filesystem", "", `{"Target": "go.mod", "Class": "lang-pkgs", "Type": "gomod", "Vulnerabilities": [`+strings.Join(vulns, ",")+`]}`))
	want := []severity.Level{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Unknown, severity.Unknown, severity.High, severity.Unknown}
	for i, f := range out.Findings {
		if f.Severity != want[i] {
			t.Errorf("%q → %s, want %s", raw[i], f.Severity, want[i])
		}
	}
}

func TestMisconfigurationsAndSecrets(t *testing.T) {
	t.Parallel()
	out := parse(t, report("/src", "filesystem", "",
		`{"Target": "deploy/app.yaml", "Class": "config", "Type": "kubernetes", "Misconfigurations": [
			{"ID": "KSV-0017", "Title": "Privileged", "Message": "Container 'api' should not be privileged", "Description": "Privileged containers ...",
			 "Resolution": "Set privileged to false", "Severity": "HIGH", "Status": "FAIL",
			 "CauseMetadata": {"StartLine": 13, "EndLine": 16, "Code": {"Lines": [
				{"Number": 12, "Content": "containers:"}, {"Number": 13, "Content": "  - name: api", "IsCause": true}, {"Number": 16, "Content": "    privileged: true", "IsCause": true}]}}},
			{"ID": "KSV-0001", "Title": "Passed", "Severity": "MEDIUM", "Status": "PASS"},
			{"ID": "KSV-0002", "Title": "Excepted", "Severity": "MEDIUM", "Status": "EXCEPTION"},
			{"AVDID": "AVD-AWS-0086", "Title": "Public bucket", "Severity": "CRITICAL", "Status": "FAIL",
			 "CauseMetadata": {"Resource": "aws_s3_bucket.logs", "StartLine": 3}}
		]}`,
		`{"Target": "config/settings.env", "Class": "secret", "Secrets": [
			{"RuleID": "github-pat", "Category": "GitHub", "Severity": "CRITICAL", "Title": "GitHub Personal Access Token",
			 "StartLine": 2, "EndLine": 2, "Match": "GITHUB_TOKEN=********", "Code": {"Lines": [{"Number": 2, "Content": "GITHUB_TOKEN=********", "IsCause": true}]}}
		]}`,
		`{"Target": "LICENSE", "Class": "license-file", "Licenses": [{"Name": "GPL-3.0"}, {"Name": "MIT"}]}`,
	))
	if len(out.Findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(out.Findings))
	}
	ksv, bucket, secret := out.Findings[0], out.Findings[1], out.Findings[2]
	if ksv.Kind != parser.KindMisconfiguration || ksv.Location.Snippet != "- name: api\n    privileged: true" ||
		ksv.Description != "Container 'api' should not be privileged\n\nPrivileged containers ..." || ksv.Remediation != "Set privileged to false" ||
		!slices.Equal(ksv.Identity.Components, []string{"deploy/app.yaml", "snippet:" + parser.HashText("- name: api\n    privileged: true")}) {
		t.Errorf("misconfiguration: %+v", ksv)
	}
	if bucket.RuleID != "AVD-AWS-0086" || !slices.Equal(bucket.Identity.Components, []string{"deploy/app.yaml", "resource:aws_s3_bucket.logs"}) {
		t.Errorf("misconfiguration with resource: %+v", bucket)
	}
	if secret.Kind != parser.KindSecret || secret.Location.Snippet != "" || secret.Location.StartLine != 2 ||
		!slices.Equal(secret.Identity.Components, []string{"config/settings.env", "match:" + parser.HashText("GITHUB_TOKEN=********")}) {
		t.Errorf("secret: %+v", secret)
	}
	want := map[parser.SkipReason]int{parser.SkipNotFailing: 1, parser.SkipSuppressed: 1, parser.SkipLicense: 2}
	for r, n := range want {
		if out.Report.Skipped[r] != n {
			t.Errorf("skipped[%s] = %d, want %d", r, out.Report.Skipped[r], n)
		}
	}
}

func TestTargets(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, artifact, typ, meta string
		want                      parser.Target
	}{
		{"image with registry and tag", "ghcr.io/acme/api:1.4.2", "container_image", "", parser.Target{
			AssetType: catalog.AssetContainerImage, Identifier: "ghcr.io/acme/api:1.4.2", Version: "1.4.2", VersionKind: catalog.VersionRelease,
		}},
		{"image by digest", "ghcr.io/acme/api@sha256:abc", "container_image", "", parser.Target{
			AssetType: catalog.AssetContainerImage, Identifier: "ghcr.io/acme/api@sha256:abc", Version: "sha256:abc", VersionKind: catalog.VersionRelease,
		}},
		{"image without tag", "localhost:5000/team/app", "container_image", "", parser.Target{
			AssetType: catalog.AssetContainerImage, Identifier: "localhost:5000/team/app",
		}},
		{"image from tar uses repo tags", "image.tar", "container_image", `{"RepoTags": ["acme/web:2.0"]}`, parser.Target{
			AssetType: catalog.AssetContainerImage, Identifier: "acme/web:2.0", Version: "2.0", VersionKind: catalog.VersionRelease,
		}},
		{"image from tar without tags", "/tmp/image.tar", "container_image", `{}`, parser.Target{}},
		{"remote repository", "https://github.com/acme/pay", "repository", `{"Branch": "main"}`, parser.Target{
			AssetType: catalog.AssetRepository, Identifier: "https://github.com/acme/pay", Version: "main", VersionKind: catalog.VersionBranch,
		}},
		{"repository at tag", "https://github.com/acme/pay", "repository", `{"Tag": "v1.0.0"}`, parser.Target{
			AssetType: catalog.AssetRepository, Identifier: "https://github.com/acme/pay", Version: "v1.0.0", VersionKind: catalog.VersionRelease,
		}},
		{"file system inside a clone", "/src", "filesystem", `{"RepoURL": "git@github.com:acme/pay.git", "Branch": "dev"}`, parser.Target{
			AssetType: catalog.AssetRepository, Identifier: "git@github.com:acme/pay.git", Version: "dev", VersionKind: catalog.VersionBranch,
		}},
		{"plain file system", ".", "filesystem", "", parser.Target{}},
		{"windows path", `C:\build\app`, "filesystem", "", parser.Target{}},
		{"vm", "ami-0123", "vm", "", parser.Target{}},
	}
	for _, tt := range tests {
		got := parse(t, report(tt.artifact, tt.typ, tt.meta)).Report.Targets
		if !slices.Equal(got, []parser.Target{tt.want}) {
			t.Errorf("%s: targets = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

func TestItemsBeforeTarget(t *testing.T) {
	t.Parallel()
	out := parse(t, []byte(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"p","Severity":"LOW"}],
		"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json"}]}`))
	if f := out.Findings[0]; f.Location.Path != "package-lock.json" {
		t.Errorf("buffered item did not get the late target: %+v", f.Location)
	}
}

func TestInvalidReports(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, data string
		code       parser.ErrorCode
	}{
		{"empty", ``, parser.CodeInvalidJSON},
		{"sarif", `{"version":"2.1.0","runs":[]}`, parser.CodeInvalidReport},
		{"schema 1", `{"SchemaVersion":1,"Results":[]}`, parser.CodeUnsupportedReport},
		{"kubernetes", `{"SchemaVersion":2,"ClusterName":"prod","Resources":[]}`, parser.CodeUnsupportedReport},
		{"results not an array", `{"SchemaVersion":2,"Results":{}}`, parser.CodeInvalidReport},
		{"malformed vulnerability", `{"SchemaVersion":2,"Results":[{"Target":"x","Vulnerabilities":[{"Severity":5}]}]}`, parser.CodeInvalidReport},
		{"truncated", `{"SchemaVersion":2,"Results":[{"Target":"x","Vulnerabilities":[`, parser.CodeInvalidJSON},
		{"schema version string", `{"SchemaVersion":"2"}`, parser.CodeInvalidReport},
	}
	for _, tt := range tests {
		_, err := parsertest.Parse(t, trivy.Parser{}, []byte(tt.data))
		var pe *parser.Error
		if !errors.As(err, &pe) || pe.Code != tt.code {
			t.Errorf("%s: error = %v, want code %s", tt.name, err, tt.code)
		}
	}
}

// TestReadErrorsPassThrough checks that a read error after the document (a size
// limit or a gzip checksum, detected only at the end of the stream) is returned as
// is instead of being reported as a problem of the report.
func TestReadErrorsPassThrough(t *testing.T) {
	t.Parallel()
	boom := errors.New("size limit")
	for _, doc := range []string{`{"SchemaVersion":2,"Results":[]}`, `{"SchemaVersion":2,"Results":[]}   `, `{"SchemaVersion":2,"Res`} {
		r := io.MultiReader(strings.NewReader(doc), iotestErrReader{boom})
		_, err := parser.Run(t.Context(), trivy.Parser{}, r, func(parser.Finding) error { return nil })
		if !errors.Is(err, boom) || parser.IsReportError(err) {
			t.Errorf("%q: error = %v, want the read error", doc, err)
		}
	}
}

type iotestErrReader struct{ err error }

func (r iotestErrReader) Read([]byte) (int, error) { return 0, r.err }

// TestStreaming parses a generated report with one result of 100,000 vulnerabilities
// (about 70 MB) and checks that memory does not grow with it.
func TestStreaming(t *testing.T) {
	const vulns = 100_000
	n := parsertest.AssertStreaming(t, trivy.Parser{}, func(w io.Writer) error {
		if _, err := io.WriteString(w, `{"SchemaVersion":2,"ArtifactName":"alpine:3","ArtifactType":"container_image","Results":[{"Target":"t","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[`); err != nil {
			return err
		}
		desc := strings.Repeat("lorem ipsum ", 50)
		for i := range vulns {
			sep := ","
			if i == 0 {
				sep = ""
			}
			if _, err := fmt.Fprintf(w, `%s{"VulnerabilityID":"CVE-2024-%d","PkgName":"pkg%d","InstalledVersion":"1.0","Severity":"HIGH","Description":"%s"}`,
				sep, 10000+i, i%300, desc); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, `]}]}`)
		return err
	}, 64<<20)
	if n != vulns {
		t.Errorf("parsed %d findings, want %d", n, vulns)
	}
}
