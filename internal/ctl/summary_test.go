package ctl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBaseline(t *testing.T) {
	path := reportFile(t, []byte(`{}`))
	upload := []string{"scan", "upload", "-p", "checkout", "-f", "sarif", path}

	srv := &fakeServer{t: t, statuses: []string{"succeeded"}}
	r := run(t, srv, nil, append(upload, "--fail-on", "introduced:high", "--fail-on", "active:critical", "--baseline", "release/2.x")...)
	if r.code != ExitGateFailed || len(srv.gateQueries) != 1 {
		t.Fatalf("exit %d (%v), gate requests %d", r.code, r.err, len(srv.gateQueries))
	}
	if q := srv.gateQueries[0]; q.Get("baseline") != "release/2.x" || strings.Join(q["rule"], ",") != "introduced:high,active:critical" {
		t.Errorf("gate query = %v", q)
	}
	for _, s := range []string{
		"baseline: release/2.x\n", "WARN  grype (sarif) never scanned release/2.x: all its findings count as introduced",
		"FAIL  introduced:high: 23 findings",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("output lacks %q:\n%s", s, r.stdout)
		}
	}

	// Without --baseline no parameter is sent and the default version is named.
	srv = &fakeServer{t: t}
	r = run(t, srv, nil, "scan", "gate", "7", "--fail-on", "introduced:medium")
	if _, ok := srv.gateQueries[0]["baseline"]; ok || !strings.Contains(r.stdout, "baseline: main (default version)") {
		t.Errorf("default baseline: query %v, output:\n%s", srv.gateQueries[0], r.stdout)
	}

	// --baseline without an introduced rule fails before anything is uploaded.
	for _, args := range [][]string{
		append(upload, "--fail-on", "active:high", "--baseline", "main"),
		append(upload, "--baseline", "main"),
		{"scan", "gate", "7", "--fail-on", "new:high", "--baseline", "main"},
	} {
		srv = &fakeServer{t: t}
		if r := run(t, srv, nil, args...); r.code != ExitUsage || len(srv.uploads) != 0 || len(srv.gateQueries) != 0 {
			t.Errorf("%v: exit %d (%v), uploads %d", args, r.code, r.err, len(srv.uploads))
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSummary(t *testing.T) {
	path := reportFile(t, []byte(`{}`))
	upload := []string{"scan", "upload", "-p", "checkout", "-f", "sarif", path}
	dir := t.TempDir()
	step := filepath.Join(dir, "step-summary.md")
	github := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_STEP_SUMMARY": step}

	// In GitHub Actions the summary is appended to the job summary.
	srv := &fakeServer{t: t, statuses: []string{"succeeded"}}
	r := run(t, srv, github, append(upload, "--fail-on", "introduced:high", "--fail-on", "active:critical")...)
	if r.code != ExitGateFailed {
		t.Fatalf("exit %d (%v)", r.code, r.err)
	}
	doc := readFile(t, step)
	for _, s := range []string{
		"### ❌ TriageX quality gate failed\n",
		"/scans/7) of product ` checkout `, ` repository ` ` github.com/acme/app ` at ` main ` (` sarif `): ` succeeded `.",
		"| 12 | 1 | 2 | 0 | 9 | 0 | 0 |",
		"3 new, 8 unchanged, 1 reopened, 4 mitigated.",
		"Introduced rules compare with ` main ` (the default version). Never scanned there by ` grype ` (` sarif `)",
		"- ❌ ` introduced:high `: 23 findings\n- ✅ ` active:critical `\n",
		"- **critical** [#42](", "/findings/42) ` CVE-2024-3094 ` ` pkg:deb/debian/xz-utils `: ` xz backdoor `\n",
		"- … and more: see the [scan](",
		"- ` pkg:deb/debian/xz-utils ` ` 5.6.0 ` → ` 5.6.1+really5.4.5-1 `: 3 findings (1 critical, 2 high)\n",
	} {
		if !strings.Contains(doc, s) {
			t.Errorf("summary lacks %q:\n%s", s, doc)
		}
	}
	if strings.Contains(doc, "bogus") {
		t.Errorf("summary shows an unknown severity key:\n%s", doc)
	}
	if info, err := os.Stat(step); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("summary file mode = %v, %v", info.Mode(), err)
	}

	// A second run appends; --no-step-summary turns it off; --summary-file writes
	// elsewhere too, and the remediation view is only read with a gate.
	before := len(readFile(t, step))
	run(t, &fakeServer{t: t, statuses: []string{"succeeded"}, gatePassed: true}, github, append(upload, "--fail-on", "new:high")...)
	if after := readFile(t, step); len(after) <= before || !strings.Contains(after[before:], "### ✅ TriageX quality gate passed\n") {
		t.Errorf("second summary not appended:\n%s", after[before:])
	}
	before = len(readFile(t, step))
	file := filepath.Join(dir, "comment.md")
	srv = &fakeServer{t: t, statuses: []string{"succeeded"}}
	r = run(t, srv, github, append(upload, "--wait", "--no-step-summary", "--summary-file", file)...)
	if len(readFile(t, step)) != before || r.code != ExitOK || srv.remediations.Load() != 0 {
		t.Errorf("--no-step-summary: step summary changed or exit %d, remediation requests %d", r.code, srv.remediations.Load())
	}
	if doc := readFile(t, file); !strings.Contains(doc, "### TriageX scan succeeded\n") || !strings.Contains(doc, "No quality gate was evaluated.") {
		t.Errorf("--summary-file summary:\n%s", doc)
	}

	// Without --wait there is no result to summarize; outside GitHub Actions nothing
	// is written without --summary-file.
	file2 := filepath.Join(dir, "none.md")
	run(t, &fakeServer{t: t}, map[string]string{"GITHUB_STEP_SUMMARY": file2}, upload...)
	if _, err := os.Stat(file2); !os.IsNotExist(err) {
		t.Errorf("summary written without a result or outside GitHub Actions: %v", err)
	}

	// A remediation view that cannot be read, or a summary file that cannot be
	// written, are warnings: the exit code is the gate's.
	srv = &fakeServer{t: t, statuses: []string{"succeeded"}, gatePassed: true, remediationStatus: 403}
	r = run(t, srv, nil, "scan", "gate", "7", "--fail-on", "new:high", "--summary-file", filepath.Join(dir, "missing", "x.md"))
	if r.code != ExitOK || !strings.Contains(r.stderr, "warning: summary: reading the remediation view") || !strings.Contains(r.stderr, "warning: summary: open") {
		t.Errorf("summary problems: exit %d (%v), stderr:\n%s", r.code, r.err, r.stderr)
	}
	file3 := filepath.Join(dir, "failed.md")
	srv = &fakeServer{t: t, statuses: []string{"failed"}}
	if r := run(t, srv, nil, append(upload, "--fail-on", "new:high", "--summary-file", file3)...); r.code != ExitScanFailed {
		t.Errorf("failed scan: exit %d", r.code)
	}
	if doc := readFile(t, file3); !strings.Contains(doc, "The scan failed: ` invalid_json `. Nothing was imported.") {
		t.Errorf("failed scan summary:\n%s", doc)
	}
}

// outsideCode returns the text of a Markdown line outside its code spans, following
// the CommonMark rule: a backtick string opens a span that the next backtick string
// of the same length closes; an unmatched one is literal text.
func outsideCode(line string) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		if line[i] != '`' {
			out.WriteByte(line[i])
			i++
			continue
		}
		n := 0
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		closing := -1
		for j := i + n; j < len(line); {
			if line[j] != '`' {
				j++
				continue
			}
			m := 0
			for j+m < len(line) && line[j+m] == '`' {
				m++
			}
			if m == n {
				closing = j
				break
			}
			j += m
		}
		if closing < 0 {
			out.WriteString(line[i : i+n])
			i += n
			continue
		}
		i = closing + n
	}
	return out.String()
}

func TestSummaryEscaping(t *testing.T) {
	hostile := []string{
		"[click](https://evil.example/x)", "![pixel](https://evil.example/p.png)", "<img src=https://evil.example/p.png>",
		"@octocat please look", "evil fixes #9 and !2", "evil``` ```code", "`evil`", "``", "line\nbreak\r\n# evil heading",
		"\u202eevil\u202c reversed", "zero\u200bwidth evil", "| evil | cell |", "<!-- evil -->", "https://evil.example/bare",
		strings.Repeat("evil ", 100),
	}
	c, err := NewClient("https://triagex.example.com", "tgx_x")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hostile {
		scan := &Scan{ID: 7, Format: h, Status: statusSucceeded}
		scan.Product.Slug = h
		scan.Asset = &struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}{Type: h, Name: h}
		scan.Version = &struct {
			Name string `json:"name"`
		}{Name: h}
		gate := &GateResult{
			ScanID: 7, Version: VersionRef{ID: 3, Name: h},
			Baseline: &GateBaseline{Version: VersionRef{ID: 1, Name: h}, Scanned: true, UnscannedTools: []GateTool{{Format: h, Tool: h}}},
			Rules: []GateRuleResult{{Rule: h, Count: 1, Findings: []GateFinding{
				{ID: 1, Title: h, Severity: h, VulnerabilityID: h, Package: h},
			}}},
		}
		upgrades := &Remediation{}
		upgrades.Groups = append(upgrades.Groups, struct {
			Package          string         `json:"package"`
			InstalledVersion string         `json:"installed_version"`
			FixedVersions    []string       `json:"fixed_versions"`
			Findings         int            `json:"findings"`
			BySeverity       map[string]int `json:"by_severity"`
		}{Package: h, InstalledVersion: h, FixedVersions: []string{h, h}, Findings: 1, BySeverity: map[string]int{h: 1}})
		// A scan of several targets shows each target and the warnings.
		multi := &Scan{ID: 7, Format: h, Status: statusSucceeded, TargetCount: 2, Targets: []ScanTarget{
			{Asset: AssetRef{Type: h, Name: h}, Version: VersionRef{Name: h}, Status: h},
			{Asset: AssetRef{Type: h, Name: h}, Version: VersionRef{Name: h}, Status: "superseded"},
			{Asset: AssetRef{Type: h, Name: h}, Version: VersionRef{Name: h}, Status: "applied", Partial: true},
		}, CloseMissing: true}
		multi.Product.Slug = h
		multi.Stats = &scanStats{UnknownTargets: 2, Warnings: []ScanWarning{
			{Code: h, AssetType: h, Asset: h},
			{Code: "credentialed_checks_failed", AssetType: h, Asset: h},
			{Code: "unknown_target", AssetType: h, Asset: h},
		}}
		multiGate := &GateResult{ScanID: 7, Rules: gate.Rules, Targets: []GateTarget{
			{Asset: AssetRef{Type: h, Name: h}, Baseline: gate.Baseline}, {Asset: AssetRef{Type: h, Name: h}, Baseline: gate.Baseline},
		}}
		doc := renderSummary(c, scan, gate, upgrades, false) + renderSummary(c, multi, multiGate, nil, false)
		if !strings.Contains(doc, "2 targets") || !strings.Contains(doc, "(superseded: a newer upload was applied first)") ||
			!strings.Contains(doc, "Credentialed checks failed") || !strings.Contains(doc, "(partial: nothing mitigated)") ||
			!strings.Contains(doc, "Unknown target") || !strings.Contains(doc, "and 1 more unknown target.") {
			t.Errorf("multi-target summary lacks targets or warnings:\n%s", doc)
		}
		for _, line := range strings.Split(doc, "\n") {
			if outside := outsideCode(line); strings.Contains(outside, "evil") || strings.Contains(outside, "octocat") {
				t.Errorf("%q: untrusted text outside a code span:\n%s", h, line)
			}
			if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "### ") {
				t.Errorf("%q: a line starts a heading:\n%s", h, line)
			}
			if strings.ContainsAny(line, "\u202e\u202c\u200b\r") {
				t.Errorf("%q: invisible or bidirectional characters kept:\n%q", h, line)
			}
		}
	}
}

// TestSummaryGateWarnings: missing data, --strict and warnings in the job summary; a
// server's date that is not a date is not copied.
func TestSummaryGateWarnings(t *testing.T) {
	t.Parallel()
	c, err := NewClient("https://triagex.example", "tgx_secret")
	if err != nil {
		t.Fatal(err)
	}
	gate := &GateResult{ScanID: 7, Version: VersionRef{ID: 3, Name: "main"}, Passed: true, Rules: []GateRuleResult{
		{Rule: "active:kev", Passed: true, Intel: &GateIntel{Kind: "kev", Loaded: true, Stale: true, FileDate: "2026-11-02T00:00:00Z"}},
		{Rule: "active:epss>=0.5", Passed: false, Intel: &GateIntel{Kind: "epss"}},
		{Rule: "active:p1", Passed: true, RiskPending: true},
		{Rule: "active:epss>=0.1", Passed: true, Intel: &GateIntel{Kind: "epss", Loaded: true, Stale: true, FileDate: "**bold**"}},
	}}
	gate.applyStrict()
	doc := renderSummary(c, nil, gate, nil, false)
	for _, s := range []string{
		"quality gate failed", "- ❌ ` active:kev `: 0 findings, but warnings fail the gate (`--strict`)",
		"  - ⚠️ the KEV data of 2026-11-02 is stale", "- ❌ ` active:epss>=0.5 `: no EPSS data applied to the findings yet",
		"  - ⚠️ the product's risk scores are being recomputed", "the EPSS data of an unknown date is stale",
	} {
		if !strings.Contains(doc, s) {
			t.Errorf("summary lacks %q:\n%s", s, doc)
		}
	}
	if strings.Contains(doc, "**bold**") {
		t.Errorf("server text copied into the summary:\n%s", doc)
	}
}

func TestCode(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"plain", "` plain `"},
		{"a`b", "`` a`b ``"},
		{"``x```", "```` ``x``` ````"},
		{"`", "`` ` ``"},
		{" \n\t", "–"},
		{"a\nb", "` a b `"},
		{"x\u202ey\u2066z\x00\x1b", "` xyz `"},
		{strings.Repeat("é", 250), "` " + strings.Repeat("é", 200) + "… `"},
	} {
		if got := code(tt.in); got != tt.want {
			t.Errorf("code(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
