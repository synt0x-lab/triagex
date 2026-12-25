package jira

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestWikiEscapesMarkup(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"plain title":                     "plain title",
		"[click|https://evil.example]":    `\[click\|https://evil.example\]`,
		"{html}<script>{html}":            `\{html\}<script>\{html\}`,
		"*bold* _it_ -strike- +u+":        `\*bold\* \_it\_ \-strike\- \+u\+`,
		"[~admin] mention":                `\[\~admin\] mention`,
		"!https://evil.example/x.png!":    `\!https://evil.example/x.png\!`,
		"line\nbreak\r\nand\ttab":         "line break and tab",
		"bidi\u202eoverride\u200bzero":    "bidioverridezero",
		`back\slash`:                      `back\\slash`,
		"CVE-2024-1234 in lodash@4.17.20": `CVE\-2024\-1234 in lodash@4.17.20`,
	} {
		if got := wiki(in); got != want {
			t.Errorf("wiki(%q) = %q, want %q", in, got, want)
		}
	}
	if cell("") != " " {
		t.Error("an empty cell must keep the table")
	}
}

func TestSummary(t *testing.T) {
	t.Parallel()
	c := issueContent{Findings: []issueFinding{{ID: 1, Severity: "high", Title: "SQL injection\nin  login"}}}
	if got := c.summary(); got != "[TriageX] High: SQL injection in login" {
		t.Errorf("summary = %q", got)
	}
	c.Findings[0].Title = strings.Repeat("é", 400)
	if got := c.summary(); utf8.RuneCountInString(got) != maxSummary {
		t.Errorf("summary has %d characters, want %d", utf8.RuneCountInString(got), maxSummary)
	}
	g := issueContent{Summary: "Upgrade lodash", Findings: []issueFinding{{ID: 1}, {ID: 2}}}
	if g.summary() != "Upgrade lodash" {
		t.Errorf("grouped summary = %q", g.summary())
	}
}

func TestDescriptionSingle(t *testing.T) {
	t.Parallel()
	c := issueContent{
		Product: "Checkout", Creator: "Ada [admin]", PublicURL: "https://triagex.example.com/",
		Findings: []issueFinding{{
			ID: 42, Title: "Prototype pollution in lodash", Severity: "critical", Kind: "vulnerability",
			VulnerabilityID: "CVE-2020-8203", Package: "pkg:npm/lodash", Asset: "web", Versions: []string{"main", "v1.2"},
			Description: "secret description {noformat}{html}x{html}", Remediation: "upgrade",
		}},
	}
	d := c.description()
	for _, want := range []string{
		`Created in TriageX by Ada \[admin\].`, "|Severity|Critical|", `|Vulnerability|CVE\-2020\-8203|`,
		"|Open in versions|main, v1.2|", "|TriageX|[Finding 42|https://triagex.example.com/findings/42]|",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("description lacks %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "secret description") {
		t.Error("the scanner description is included without the connection option")
	}
	c.Details = true
	d = c.description()
	if !strings.Contains(d, "{noformat}\nsecret description { noformat }{html}x{html}\n{noformat}") {
		t.Errorf("details are not in a closed noformat block:\n%s", d)
	}
	c.PublicURL = ""
	if d := c.description(); !strings.Contains(d, "|TriageX|Finding 42|") || strings.Contains(d, "http") {
		t.Errorf("without a public URL the description must not link:\n%s", d)
	}
}

func TestDescriptionGroupedIsBounded(t *testing.T) {
	t.Parallel()
	c := issueContent{Product: "P", Creator: "x", Summary: "s", Details: true}
	for i := range MaxTicketFindings {
		c.Findings = append(c.Findings, issueFinding{
			ID: int64(i + 1), Title: strings.Repeat("t|", 200), Severity: "low",
			Description: strings.Repeat("d", maxDetailText*2),
		})
	}
	d := c.description()
	if len(d) > maxDescription || !strings.HasSuffix(d, "(truncated; see TriageX)") || !utf8.ValidString(d) {
		t.Errorf("description of %d bytes, suffix %q", len(d), d[len(d)-30:])
	}
	if !strings.Contains(d, `|Finding 1|Low|t\|t\|`) {
		t.Error("table cells are not escaped")
	}
}

func TestComments(t *testing.T) {
	t.Parallel()
	m := mitigatedComment(7, "release-*", "https://t.example", 3, false)
	if m != `The finding is no longer reported (TriageX). Last mitigated by scan 7 of version release\-\*. [Finding 3|https://t.example/findings/3]` {
		t.Errorf("mitigated comment = %q", m)
	}
	if g := mitigatedComment(0, "", "https://t.example", 3, true); g != "All findings of this issue are no longer reported (TriageX)." {
		t.Errorf("grouped comment = %q", g)
	}
	if r := reopenedComment(9, "main", "", 3, false); r != "The finding is reported again (TriageX). Reopened by scan 9 of version main." {
		t.Errorf("reopened comment = %q", r)
	}
}

func TestErrorFields(t *testing.T) {
	t.Parallel()
	got := errorFields([]byte(`{"errorMessages":["x"],"errors":{"summary":"bad","customfield_10010":"req","<script>":"x"}}`))
	if strings.Join(got, ",") != "customfield_10010,summary" {
		t.Errorf("errorFields = %v", got)
	}
	if errorFields([]byte("not json")) != nil {
		t.Error("errorFields of HTML")
	}
}
