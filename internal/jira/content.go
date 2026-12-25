package jira

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Patterns of values read from Jira or written into requests to it.
var (
	projectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	issueKey   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,40}-[1-9]\d{0,18}$`)
	remoteID   = regexp.MustCompile(`^[1-9]\d{0,18}$`)
	fieldName  = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)
)

// Bounds of issue texts.
const (
	maxSummary = 255
	// maxDescription stays below Jira's 32,767 characters of a text field.
	maxDescription = 30_000
	// maxDetailText bounds each scanner description and remediation text.
	maxDetailText = 2_000
	maxVersions   = 10
	maxComment    = 4_000
)

// issueFinding is what an issue says about one finding.
type issueFinding struct {
	ID              int64
	Title           string
	Severity        string
	Kind            string
	VulnerabilityID string
	Package         string
	Location        string
	Asset           string
	// Versions with an open occurrence (at most maxVersions are named).
	Versions    []string
	Description string
	Remediation string
}

// issueContent is the text of a new issue.
type issueContent struct {
	Product  string
	Creator  string
	Findings []issueFinding
	// Summary of a grouped issue, written by its creator.
	Summary string
	// PublicURL is the base of the links back to TriageX (empty: no links).
	PublicURL string
	// Details adds scanner descriptions and remediation texts (connection option).
	Details bool
}

// summary returns the issue's summary: the creator's for a grouped issue, else the
// severity and title of the finding.
func (c *issueContent) summary() string {
	if c.Summary != "" || len(c.Findings) != 1 {
		return clip(oneLine(c.Summary), maxSummary)
	}
	f := c.Findings[0]
	return clip(oneLine(fmt.Sprintf("[TriageX] %s: %s", capitalize(f.Severity), f.Title)), maxSummary)
}

// description returns the issue's description in Jira wiki markup. Every value from
// TriageX is escaped, so that a scanner title cannot add links, macros or mentions
// to the issue.
func (c *issueContent) description() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Created in TriageX by %s.\n\n", wiki(c.Creator))
	if len(c.Findings) == 1 {
		c.single(&b, &c.Findings[0])
	} else {
		c.table(&b)
	}
	if b.Len() > maxDescription {
		return clipBytes(b.String(), maxDescription-40) + "\n\n(truncated; see TriageX)"
	}
	return b.String()
}

func (c *issueContent) single(b *strings.Builder, f *issueFinding) {
	b.WriteString("||Field||Value||\n")
	row := func(name, value string) {
		if value != "" {
			fmt.Fprintf(b, "|%s|%s|\n", name, cell(value))
		}
	}
	row("Title", f.Title)
	row("Severity", capitalize(f.Severity))
	row("Kind", f.Kind)
	row("Vulnerability", f.VulnerabilityID)
	row("Package", f.Package)
	row("Location", f.Location)
	row("Product", c.Product)
	row("Asset", f.Asset)
	row("Open in versions", versions(f.Versions))
	if link := c.link(f.ID); link != "" {
		fmt.Fprintf(b, "|TriageX|[Finding %d|%s]|\n", f.ID, link)
	} else {
		fmt.Fprintf(b, "|TriageX|Finding %d|\n", f.ID)
	}
	if c.Details {
		section(b, "Description", f.Description)
		section(b, "Remediation", f.Remediation)
	}
}

func (c *issueContent) table(b *strings.Builder) {
	fmt.Fprintf(b, "%d findings of product %s:\n\n", len(c.Findings), wiki(c.Product))
	b.WriteString("||Finding||Severity||Title||Vulnerability||Package or location||\n")
	for i := range c.Findings {
		f := &c.Findings[i]
		ref := "Finding " + strconv.FormatInt(f.ID, 10)
		if link := c.link(f.ID); link != "" {
			ref = fmt.Sprintf("[%s|%s]", ref, link)
		}
		where := f.Package
		if where == "" {
			where = f.Location
		}
		fmt.Fprintf(b, "|%s|%s|%s|%s|%s|\n", ref, cell(capitalize(f.Severity)), cell(f.Title), cell(f.VulnerabilityID), cell(where))
	}
	if c.Details {
		for i := range c.Findings {
			f := &c.Findings[i]
			if f.Description == "" && f.Remediation == "" {
				continue
			}
			fmt.Fprintf(b, "\nh4. Finding %d\n", f.ID)
			section(b, "Description", f.Description)
			section(b, "Remediation", f.Remediation)
		}
	}
}

// link returns the URL of a finding in the web UI, empty without a public URL.
func (c *issueContent) link(id int64) string {
	if c.PublicURL == "" {
		return ""
	}
	return strings.TrimRight(c.PublicURL, "/") + "/findings/" + strconv.FormatInt(id, 10)
}

func section(b *strings.Builder, title, text string) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	// {noformat} shows the text as is, without markup; the closing tag inside the
	// text is the only way out, so it is broken up.
	text = strings.ReplaceAll(clip(text, maxDetailText), "{noformat}", "{ noformat }")
	fmt.Fprintf(b, "\n*%s*\n{noformat}\n%s\n{noformat}\n", title, controlFree(text, true))
}

func versions(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	if len(vs) > maxVersions {
		return strings.Join(vs[:maxVersions], ", ") + fmt.Sprintf(" and %d more", len(vs)-maxVersions)
	}
	return strings.Join(vs, ", ")
}

// mitigatedComment is the comment when every finding of an issue is mitigated.
func mitigatedComment(scan int64, version, publicURL string, findingID int64, grouped bool) string {
	what := "The finding is"
	if grouped {
		what = "All findings of this issue are"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s no longer reported (TriageX).", what)
	if scan != 0 {
		fmt.Fprintf(&b, " Last mitigated by scan %d", scan)
		if version != "" {
			fmt.Fprintf(&b, " of version %s", wiki(version))
		}
		b.WriteString(".")
	}
	appendLink(&b, publicURL, findingID, grouped)
	return clip(b.String(), maxComment)
}

// reopenedComment is the comment when a finding of a mitigated issue is reported again.
func reopenedComment(scan int64, version, publicURL string, findingID int64, grouped bool) string {
	what := "The finding is"
	if grouped {
		what = "A finding of this issue is"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s reported again (TriageX).", what)
	if scan != 0 {
		fmt.Fprintf(&b, " Reopened by scan %d", scan)
		if version != "" {
			fmt.Fprintf(&b, " of version %s", wiki(version))
		}
		b.WriteString(".")
	}
	appendLink(&b, publicURL, findingID, grouped)
	return clip(b.String(), maxComment)
}

func appendLink(b *strings.Builder, publicURL string, findingID int64, grouped bool) {
	if publicURL == "" || grouped || findingID == 0 {
		return
	}
	fmt.Fprintf(b, " [Finding %d|%s/findings/%d]", findingID, strings.TrimRight(publicURL, "/"), findingID)
}

// wikiSpecial are the characters of Jira wiki markup that start formatting
// (*bold*, _italic_, -strike-, +underline+, ^sup^, ~sub~, ??citation??), links and
// mentions ([...], [~user]), macros ({...}), table cells (|), images (!...!) and
// numbered lists (#). The renderer shows them literally after a backslash.
const wikiSpecial = `\{}[]|*_?-+^~#!`

// wiki escapes s for running text: one line, control characters removed, every
// markup character escaped with a backslash (which Jira's renderer drops).
func wiki(s string) string {
	s = controlFree(oneLine(s), false)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if strings.ContainsRune(wikiSpecial, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cell escapes s for a table cell; an empty cell needs a space to keep the table.
func cell(s string) string {
	if s = wiki(s); s == "" {
		return " "
	}
	return s
}

// oneLine joins the lines of s with spaces.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// controlFree removes control and format characters (bidirectional overrides,
// zero-width characters), keeping newlines if asked.
func controlFree(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' && keepNewlines {
			return r
		}
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func capitalize(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if size == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
}

// clip returns s cut to at most n characters.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// clipBytes returns s cut to at most n bytes on a character boundary.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
