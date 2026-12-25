package sarif_test

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/importer/parser/sarif"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGolden(t *testing.T) {
	parsertest.Golden(t, sarif.Parser{})
}

func FuzzParse(f *testing.F) {
	parsertest.Fuzz(f, sarif.Parser{})
}

// log wraps runs in a SARIF log.
func log(runs ...string) []byte {
	return []byte(`{"version":"2.1.0","runs":[` + strings.Join(runs, ",") + `]}`)
}

func parse(t *testing.T, data []byte) parsertest.Output {
	t.Helper()
	return parsertest.MustParse(t, sarif.Parser{}, data)
}

func TestSeverityAndLevels(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Demo", "rules": [
			{"id": "R1", "defaultConfiguration": {"level": "error"}},
			{"id": "R2", "properties": {"security-severity": "9.1"}},
			{"id": "R3", "properties": {"security-severity": 4.5}},
			{"id": "R4", "properties": {"security-severity": "high"}}
		]}},
		"results": [
			{"ruleId": "R1", "message": {"text": "rule default level"}},
			{"ruleId": "R1", "level": "note", "message": {"text": "result level wins"}},
			{"ruleId": "R2", "level": "note", "message": {"text": "score wins over level"}},
			{"ruleId": "R3", "message": {"text": "numeric score"}},
			{"ruleId": "R4", "message": {"text": "invalid score falls back to the level"}},
			{"ruleId": "X", "message": {"text": "no rule: warning"}},
			{"ruleId": "X", "kind": "review", "message": {"text": "non-failing kinds default to none"}},
			{"ruleId": "X", "level": "fatal", "message": {"text": "unknown level"}},
			{"ruleId": "R2", "properties": {"security-severity": "0.0"}, "message": {"text": "result score wins"}}
		]
	}`))
	want := []struct {
		sev    severity.Level
		source severity.Source
		raw    string
	}{
		{severity.High, severity.SourceParser, "error"},
		{severity.Low, severity.SourceParser, "note"},
		{severity.Critical, severity.SourceCVSS, "note"},
		{severity.Medium, severity.SourceCVSS, "warning"},
		{severity.Medium, severity.SourceParser, "warning"},
		{severity.Medium, severity.SourceParser, "warning"},
		{severity.Info, severity.SourceParser, "none"},
		{severity.Unknown, severity.SourceParser, "fatal"},
		{severity.Info, severity.SourceCVSS, "warning"},
	}
	if len(out.Findings) != len(want) {
		t.Fatalf("got %d findings, want %d", len(out.Findings), len(want))
	}
	for i, w := range want {
		f := out.Findings[i]
		if f.Severity != w.sev || f.SeveritySource != w.source || f.ToolSeverity != w.raw {
			t.Errorf("finding %d (%s): got %s/%s/%q, want %s/%s/%q", i, f.Description,
				f.Severity, f.SeveritySource, f.ToolSeverity, w.sev, w.source, w.raw)
		}
	}
	if c := out.Findings[2].CVSS; c == nil || c.Score != 9.1 || c.Vector != "" {
		t.Errorf("security-severity not kept as score: %+v", c)
	}
}

func TestSkippedResults(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Demo"}},
		"results": [
			{"ruleId": "A", "kind": "pass", "message": {"text": "passed"}},
			{"ruleId": "A", "kind": "notApplicable", "message": {"text": "n/a"}},
			{"ruleId": "A", "suppressions": [{"kind": "inSource"}], "message": {"text": "suppressed"}},
			{"ruleId": "A", "suppressions": [{"kind": "external", "status": "accepted"}], "message": {"text": "accepted"}},
			{"ruleId": "A", "suppressions": [{"kind": "external", "status": "rejected"}], "message": {"text": "rejected suppression"}},
			{"ruleId": "A", "suppressions": [{"kind": "external", "status": "underReview"}], "message": {"text": "under review"}},
			{"ruleId": "A", "baselineState": "unchanged", "message": {"text": "baseline is ignored"}}
		]
	}`))
	if len(out.Findings) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(out.Findings), out.Findings)
	}
	want := map[parser.SkipReason]int{parser.SkipNotFailing: 2, parser.SkipSuppressed: 2}
	for reason, n := range want {
		if out.Report.Skipped[reason] != n {
			t.Errorf("skipped[%s] = %d, want %d", reason, out.Report.Skipped[reason], n)
		}
	}
}

func TestResultsBeforeTool(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"results": [{"ruleIndex": 0, "message": {"text": "late rules"}}],
		"tool": {"driver": {"name": "Late", "version": "1.0", "rules": [
			{"id": "L1", "shortDescription": {"text": "Late rule"}, "defaultConfiguration": {"level": "error"}}
		]}}
	}`))
	if len(out.Findings) != 1 {
		t.Fatalf("got %d findings", len(out.Findings))
	}
	f := out.Findings[0]
	if f.RuleID != "L1" || f.Title != "Late rule" || f.Severity != severity.High || f.Tool != "Late" {
		t.Errorf("buffered result not resolved against the late tool: %+v", f)
	}
	if !slices.Equal(out.Report.Tools, []parser.Tool{{Name: "Late", Version: "1.0"}}) {
		t.Errorf("tools = %+v", out.Report.Tools)
	}
}

func TestRuleLookup(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {
			"driver": {"name": "CodeQL", "semanticVersion": "2.20.0", "rules": [{"id": "D1", "shortDescription": {"text": "Driver rule"}}]},
			"extensions": [{"name": "pack", "rules": [
				{"id": "E0", "shortDescription": {"text": "Extension rule 0"}},
				{"id": "js/xss", "shortDescription": {"text": "Cross-site scripting"},
				 "properties": {"tags": ["security", "external/cwe/cwe-079", "external/cwe/cwe-116"], "security-severity": "6.1"}}
			]}]
		},
		"results": [
			{"ruleId": "js/xss", "rule": {"index": 1, "toolComponent": {"index": 0}}, "message": {"text": "via extension index"}},
			{"ruleId": "js/xss", "message": {"text": "via ID"}},
			{"ruleId": "D1/sub", "message": {"text": "hierarchical ID"}},
			{"rule": {"id": "E0"}, "message": {"text": "ID only in rule reference"}}
		]
	}`))
	titles := []string{"Cross-site scripting", "Cross-site scripting", "Driver rule", "Extension rule 0"}
	for i, f := range out.Findings {
		if f.Title != titles[i] {
			t.Errorf("finding %d: title %q, want %q", i, f.Title, titles[i])
		}
	}
	if f := out.Findings[0]; !slices.Equal(f.CWEs, []int{79, 116}) || f.Kind != parser.KindWeakness || f.Severity != severity.Medium {
		t.Errorf("CWE / kind / severity from extension rule: %+v", f)
	}
	if out.Findings[3].RuleID != "E0" {
		t.Errorf("rule ID from rule reference: %q", out.Findings[3].RuleID)
	}
}

func TestKindsAndVulnerabilityIDs(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Trivy", "rules": [
			{"id": "CVE-2024-0001", "properties": {"tags": ["vulnerability", "security", "HIGH"]}},
			{"id": "DS002", "properties": {"tags": ["misconfiguration", "security"]}},
			{"id": "aws-access-key-id", "properties": {"tags": ["secret", "security"]}},
			{"id": "GHSA-g3hv-75wg-m249", "name": "CVE-2026-118764", "deprecatedIds": ["CVE-2026-118764", "GHSA-g3hv-75wg-m249"]}
		]}},
		"results": [
			{"ruleId": "CVE-2024-0001", "message": {"text": "v"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "go.mod"}}}]},
			{"ruleId": "DS002", "message": {"text": "m"}},
			{"ruleId": "aws-access-key-id", "message": {"text": "s"}, "locations": [{"physicalLocation": {
				"artifactLocation": {"uri": "config/.env"}, "region": {"startLine": 3, "snippet": {"text": "AWS_KEY=AKIAIOSFODNN7EXAMPLE"}}}}]},
			{"ruleId": "GHSA-g3hv-75wg-m249", "message": {"text": "osv"}}
		]
	}`))
	kinds := []parser.Kind{parser.KindVulnerability, parser.KindMisconfiguration, parser.KindSecret, parser.KindVulnerability}
	for i, f := range out.Findings {
		if f.Kind != kinds[i] {
			t.Errorf("finding %d: kind %s, want %s", i, f.Kind, kinds[i])
		}
	}
	if got := out.Findings[3].VulnerabilityIDs; !slices.Equal(got, []string{"CVE-2026-118764", "GHSA-g3hv-75wg-m249"}) {
		t.Errorf("vulnerability IDs = %v, want CVE first", got)
	}
	secret := out.Findings[2]
	if secret.Location.Snippet != "" || !slices.Equal(secret.Identity.Components, []string{"config/.env", "line:3"}) {
		t.Errorf("secret snippet must be dropped and not hashed: %+v", secret)
	}
	if !slices.Equal(out.Findings[0].Identity.Components, []string{"go.mod"}) {
		t.Errorf("vulnerability identity = %v", out.Findings[0].Identity.Components)
	}
}

// TestGitleaksSample checks the real gitleaks report (testdata/README.md): gitleaks
// tags nothing, puts the secret into the snippet and commit metadata into the partial
// fingerprints. Before the end-of-M3 review its results were weaknesses that kept the
// snippet, and all results of one rule and author shared a fingerprint ("author:...").
func TestGitleaksSample(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "reports", "gitleaks-8.30.1.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	out := parse(t, data)
	if len(out.Findings) != 5 {
		t.Fatalf("got %d findings, want 5", len(out.Findings))
	}
	identities := map[string]bool{}
	for i, f := range out.Findings {
		if f.Kind != parser.KindSecret || f.Location.Snippet != "" || f.Identity.ToolFingerprint != "" {
			t.Errorf("finding %d: %+v", i, f)
		}
		identities[f.RuleID+"|"+strings.Join(f.Identity.Components, "|")] = true
	}
	if len(identities) != 5 {
		t.Errorf("findings share identities: %v", identities)
	}
	for _, leak := range []string{"REDACTED-SECRET", "redacted@example.com", "counter"} {
		if strings.Contains(fmt.Sprintf("%+v", out), leak) {
			t.Errorf("parser output contains %q", leak)
		}
	}
}

// TestSecretDetection covers secrets that carry no "secret" tag:
// results of secret scanners and of hard-coded credential rules. None of them may keep
// the snippet, a hash of it or a tool fingerprint.
func TestSecretDetection(t *testing.T) {
	t.Parallel()
	const secret = "TRIAGEX-PLANTED-SECRET-VALUE" // low entropy, so that gitleaks does not flag this file
	loc := func(line int) string {
		return fmt.Sprintf(`"locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.env"},
			"region": {"startLine": %d, "snippet": {"text": %q}}}}],
			"partialFingerprints": {"primaryLocationLineHash": "hash-of-the-line", "author": "dev"}`, line, secret)
	}
	scanner := func(name string) string {
		return `{"tool": {"driver": {"name": "` + name + `"}}, "results": [{"ruleId": "stripe-key", "message": {"text": "m"}, ` + loc(1) + `}]}`
	}
	out := parse(t, log(
		scanner("gitleaks"),
		scanner("TruffleHog"),
		scanner("detect-secrets"),
		scanner("GitHub Secret Scanning"),
		`{"tool": {"driver": {"name": "CodeQL", "rules": [
			{"id": "go/hardcoded-credentials", "properties": {"tags": ["security", "external/cwe/cwe-798"]}},
			{"id": "go/hardcoded-password", "properties": {"tags": ["CWE-259: Use of Hard-coded Password"]}},
			{"id": "go/tainted", "properties": {"tags": ["misconfiguration", "external/cwe/cwe-798"]}},
			{"id": "go/xss", "properties": {"tags": ["external/cwe/cwe-079"]}}
		]}}, "results": [
			{"ruleId": "go/hardcoded-credentials", "message": {"text": "m"}, `+loc(2)+`},
			{"ruleId": "go/hardcoded-password", "message": {"text": "m"}, `+loc(3)+`},
			{"ruleId": "go/tainted", "message": {"text": "m"}, `+loc(4)+`},
			{"ruleId": "go/xss", "message": {"text": "m"}, `+loc(5)+`},
			{"ruleId": "go/hardcoded-password", "message": {"text": "m"}, "suppressions": [{"kind": "inSource"}], `+loc(6)+`},
			{"ruleId": "go/xss", "message": {"text": "m"}, "suppressions": [{"kind": "inSource"}], `+loc(7)+`}
		]}`,
		`{"tool": {"driver": {"name": "gitleaks-custom-wrapper"}}, "results": [{"message": {"text": "m"}, `+loc(8)+`}]}`,
	))
	want := []parser.Kind{
		parser.KindSecret, parser.KindSecret, parser.KindSecret, parser.KindSecret,
		parser.KindSecret, parser.KindSecret, parser.KindSecret, parser.KindWeakness,
		parser.KindWeakness, // an unknown tool name is not a secret scanner
	}
	if len(out.Findings) != len(want) {
		t.Fatalf("got %d findings, want %d", len(out.Findings), len(want))
	}
	for i, f := range out.Findings {
		if f.Kind != want[i] {
			t.Errorf("finding %d (%s %s): kind %s, want %s", i, f.Tool, f.RuleID, f.Kind, want[i])
		}
		if f.Kind != parser.KindSecret {
			continue
		}
		if f.Location.Snippet != "" || f.Identity.ToolFingerprint != "" || strings.Contains(fmt.Sprintf("%+v", f), secret) ||
			!slices.Equal(f.Identity.Components, []string{"app.env", fmt.Sprintf("line:%d", f.Location.StartLine)}) {
			t.Errorf("finding %d keeps something derived from the secret: %+v", i, f)
		}
	}
	if out.Report.SkippedSecrets != 1 || out.Report.Skipped[parser.SkipSuppressed] != 2 {
		t.Errorf("skipped secrets = %d, skipped = %v; want 1 of 2", out.Report.SkippedSecrets, out.Report.Skipped)
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Demo"}},
		"originalUriBaseIds": {
			"SRCROOT": {"uri": "file:///home/runner/work/app/"},
			"NESTED": {"uri": "file:///home/runner/work/app/src/"},
			"WIN": {"uri": "file:///C:/build/app/"}
		},
		"artifacts": [{"location": {"uri": "lib/util.go"}}],
		"results": [
			{"message": {"text": "1"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/my%20file.go", "uriBaseId": "SRCROOT"}}}]},
			{"message": {"text": "2"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///home/runner/work/app/src/main.go"}}}]},
			{"message": {"text": "3"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/build/app/web/x.ts"}}}]},
			{"message": {"text": "4"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///opt/other/y.go"}}}]},
			{"message": {"text": "5"}, "locations": [{"physicalLocation": {"artifactLocation": {"index": 0}}}]},
			{"message": {"text": "6"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./a//b/../c.go"}}}]},
			{"message": {"text": "7"}, "locations": [{"logicalLocations": [{"name": "f"}]}]}
		]
	}`))
	want := []string{"src/my file.go", "main.go", "web/x.ts", "/opt/other/y.go", "lib/util.go", "a/c.go", ""}
	for i, f := range out.Findings {
		if f.Location.Path != want[i] {
			t.Errorf("result %d: path %q, want %q", i+1, f.Location.Path, want[i])
		}
	}
}

func TestMessages(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Demo", "rules": [
			{"id": "M", "messageStrings": {"default": {"text": "Value {0} flows to {1} ({2})."}}}
		]}},
		"results": [
			{"ruleId": "M", "message": {"id": "default", "arguments": ["user input", "a query"]}},
			{"ruleId": "N", "message": {"markdown": "**bold**\nsecond line"}}
		]
	}`))
	if got := out.Findings[0].Description; got != "Value user input flows to a query ({2})." {
		t.Errorf("message string with arguments = %q", got)
	}
	if got := out.Findings[1].Title; got != "**bold**" {
		t.Errorf("title from first message line = %q", got)
	}
}

func TestIdentity(t *testing.T) {
	t.Parallel()
	out := parse(t, log(`{
		"tool": {"driver": {"name": "Demo"}},
		"results": [
			{"ruleId": "A", "message": {"text": "1"}, "partialFingerprints": {"zzz": "9", "primaryLocationLineHash": "abc:1"},
			 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.go"}, "region": {"startLine": 10, "snippet": {"text": "  x := y  "}}}}]},
			{"ruleId": "A", "message": {"text": "2"}, "fingerprints": {"b": "2", "a": "1"}, "partialFingerprints": {"primaryLocationLineHash": "p"}},
			{"ruleId": "A", "message": {"text": "3"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.go"}, "region": {"startLine": 7}}}]}
		]
	}`))
	if got := out.Findings[0].Identity; got.ToolFingerprint != "primaryLocationLineHash:abc:1" ||
		!slices.Equal(got.Components, []string{"a.go", "snippet:" + parser.HashText("x := y")}) {
		t.Errorf("identity 1 = %+v", got)
	}
	if got := out.Findings[1].Identity.ToolFingerprint; got != "a:1" {
		t.Errorf("full fingerprints win, first name sorted: %q", got)
	}
	if got := out.Findings[2].Identity; got.ToolFingerprint != "" || !slices.Equal(got.Components, []string{"a.go", "line:7"}) {
		t.Errorf("identity 3 = %+v", got)
	}
}

func TestTarget(t *testing.T) {
	t.Parallel()
	run := func(repo, branch string) string {
		return fmt.Sprintf(`{"tool": {"driver": {"name": "Demo"}}, "versionControlProvenance": [{"repositoryUri": %q, "branch": %q}], "results": []}`, repo, branch)
	}
	out := parse(t, log(run("https://github.com/Acme/Pay.git", "refs/heads/main"), run("git@github.com:acme/pay.git", "dev")))
	want := parser.Target{AssetType: catalog.AssetRepository, Identifier: "https://github.com/Acme/Pay.git", Version: "main", VersionKind: catalog.VersionBranch}
	if !slices.Equal(out.Report.Targets, []parser.Target{want}) {
		t.Errorf("targets = %+v, want %+v", out.Report.Targets, want)
	}

	_, err := parsertest.Parse(t, sarif.Parser{}, log(run("https://github.com/acme/pay", ""), run("https://github.com/acme/other", "")))
	assertCode(t, err, parser.CodeUnsupportedReport)

	out = parse(t, log(`{"tool": {"driver": {"name": "Demo"}}, "versionControlProvenance": [{"repositoryUri": "file:///home/me/repo"}]}`))
	if !slices.Equal(out.Report.Targets, []parser.Target{{}}) {
		t.Errorf("local repository must leave the target unidentified: %+v", out.Report.Targets)
	}
}

func TestInvalidReports(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data string
		code parser.ErrorCode
	}{
		{"empty", ``, parser.CodeInvalidJSON},
		{"not json", `<xml/>`, parser.CodeInvalidJSON},
		{"truncated", `{"version":"2.1.0","runs":[{"tool":`, parser.CodeInvalidJSON},
		{"array", `[]`, parser.CodeInvalidReport},
		{"no version", `{"runs":[]}`, parser.CodeInvalidReport},
		{"no runs", `{"version":"2.1.0"}`, parser.CodeInvalidReport},
		{"old version", `{"version":"1.0.0","runs":[]}`, parser.CodeUnsupportedReport},
		{"run without tool", `{"version":"2.1.0","runs":[{"results":[]}]}`, parser.CodeInvalidReport},
		{"tool without name", `{"version":"2.1.0","runs":[{"tool":{"driver":{}}}]}`, parser.CodeInvalidReport},
		{"wrong type", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":5}}}]}`, parser.CodeInvalidReport},
		{"trailing data", `{"version":"2.1.0","runs":[]} {}`, parser.CodeInvalidReport},
		{"bad buffered result", `{"version":"2.1.0","runs":[{"results":[{"level":1}],"tool":{"driver":{"name":"x"}}}]}`, parser.CodeInvalidReport},
	}
	for _, tt := range tests {
		_, err := parsertest.Parse(t, sarif.Parser{}, []byte(tt.data))
		t.Run(tt.name, func(t *testing.T) { assertCode(t, err, tt.code) })
	}
}

func TestNullRuns(t *testing.T) {
	t.Parallel()
	out := parse(t, []byte(`{"version":"2.1.0","runs":null}`))
	if len(out.Findings) != 0 || len(out.Report.Targets) != 1 {
		t.Errorf("null runs: %+v", out)
	}
}

func assertCode(t *testing.T, err error, want parser.ErrorCode) {
	t.Helper()
	var pe *parser.Error
	if !errors.As(err, &pe) || pe.Code != want {
		t.Errorf("error = %v, want code %s", err, want)
	}
}

// TestStreaming parses a generated report of 100,000 results (about 60 MB) and checks
// that memory does not grow with it.
func TestStreaming(t *testing.T) {
	const results = 100_000
	n := parsertest.AssertStreaming(t, sarif.Parser{}, func(w io.Writer) error {
		if _, err := io.WriteString(w, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Gen","rules":[{"id":"R","shortDescription":{"text":"Generated"}}]}},"results":[`); err != nil {
			return err
		}
		pad := strings.Repeat("lorem ipsum ", 40)
		for i := range results {
			sep := ","
			if i == 0 {
				sep = ""
			}
			if _, err := fmt.Fprintf(w, `%s{"ruleId":"R","level":"warning","message":{"text":"result %d %s"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/f%d.go"},"region":{"startLine":%d}}}]}`,
				sep, i, pad, i%500, i%1000+1); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, `]}]}`)
		return err
	}, 64<<20)
	if n != results {
		t.Errorf("parsed %d findings, want %d", n, results)
	}
}
