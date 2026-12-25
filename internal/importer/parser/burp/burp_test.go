package burp_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/burp"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGolden(t *testing.T) { parsertest.Golden(t, burp.Parser{}) }

func FuzzParse(f *testing.F) { parsertest.Fuzz(f, burp.Parser{}) }

func TestParameter(t *testing.T) {
	for _, tt := range []struct{ path, location, want string }{
		{"/search.jsp", "/search.jsp [q parameter]", "q"},
		{"/basket.jsp", "/basket.jsp [b_id cookie]", "b_id"},
		{"/a", "/a [URL path filename]", "URL path filename"},
		{"/a", "/a", ""},
		{"/p[x]", "/p[x]", ""},
		{"/p[x]", "/p[x] [id parameter]", "id"},
		{"/a", "/other [q parameter]", ""},
		{"/a", "/a [ parameter]", "parameter"},
	} {
		if got := burp.ParameterForTest(tt.path, tt.location); got != tt.want {
			t.Errorf("parameter(%q, %q) = %q, want %q", tt.path, tt.location, got, tt.want)
		}
	}
}

func TestIssue(t *testing.T) {
	doc := `<?xml version="1.0"?>
<!DOCTYPE issues [<!ELEMENT issues (issue*)><!ATTLIST request method CDATA "">]>
<issues burpVersion="2024.1">
<issue><type>1049088</type><name>SQL injection</name><host ip="10.0.0.1">https://App.example:443</host>
<path><![CDATA[/item?id=1&sort=a]]></path><location><![CDATA[/item?id=1&sort=a [id parameter]]]></location>
<severity>High</severity><confidence>Firm</confidence>
<issueBackground><![CDATA[<p>Background</p>]]></issueBackground><issueDetail><![CDATA[The <b>id</b> parameter]]></issueDetail>
<references><![CDATA[<ul><li><a href="https://portswigger.net/web-security/sql-injection">SQLi</a></li><li><a href="javascript:alert(1)">x</a></li></ul>]]></references>
<vulnerabilityClassifications><![CDATA[<a href="https://cwe.mitre.org/data/definitions/89.html">CWE-89: SQL</a>]]></vulnerabilityClassifications>
<requestresponse><request method="POST" base64="false"><![CDATA[POST /item HTTP/1.1
Cookie: session=secret]]></request><response base64="false"><![CDATA[HTTP/1.1 500]]></response></requestresponse>
</issue>
<issue><type>1</type><name>FP</name><host>https://app.example</host><path>/</path><location>/</location><severity>False positive</severity><confidence>Certain</confidence></issue>
</issues>`
	out := parsertest.MustParse(t, burp.Parser{}, []byte(doc))
	if len(out.Findings) != 1 || out.Report.Skipped[parser.SkipSuppressed] != 1 || out.Report.HTTPMessages != 2 {
		t.Fatalf("findings %d, skipped %v, messages %d", len(out.Findings), out.Report.Skipped, out.Report.HTTPMessages)
	}
	f := out.Findings[0]
	switch {
	case f.RuleID != "1049088" || f.Severity != severity.High || f.Confidence != severity.ConfidenceMedium || f.ToolSeverity != "High":
		t.Errorf("mapping: %+v", f)
	case f.Location.Method != http.MethodPost || f.Location.URL != "/item?id&sort" || f.Location.Parameter != "id":
		t.Errorf("location: %+v", f.Location)
	case f.Description != "Background\n\nThe id parameter" || len(f.CWEs) != 1 || f.CWEs[0] != 89:
		t.Errorf("description/CWEs: %q %v", f.Description, f.CWEs)
	case len(f.References) != 1 || f.References[0] != "https://portswigger.net/web-security/sql-injection":
		t.Errorf("references: %v", f.References)
	case out.Report.Targets[0].Identifier != "https://app.example" || out.Report.Tools[0].Version != "2024.1":
		t.Errorf("report: %+v", out.Report)
	}
	for _, s := range []string{f.Description, f.Remediation, f.Location.Snippet} {
		if strings.Contains(s, "secret") {
			t.Errorf("message content leaked: %q", s)
		}
	}
}

// Entities declared in the internal subset are not expanded (no billion laughs,
// no XXE): strict decoding fails on them.
func TestEntities(t *testing.T) {
	for _, doc := range []string{
		`<!DOCTYPE issues [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><issues><issue><name>&b;</name></issue></issues>`,
		`<!DOCTYPE issues [<!ENTITY x SYSTEM "file:///etc/passwd">]><issues><issue><name>&x;</name></issue></issues>`,
	} {
		_, err := parsertest.Parse(t, burp.Parser{}, []byte(doc))
		var pe *parser.Error
		if !errors.As(err, &pe) || pe.Code != parser.CodeInvalidXML {
			t.Errorf("error = %v, want invalid_xml", err)
		}
	}
}

// TestStreaming parses an export with 20,000 issues whose responses total about 1 GB
// in bounded memory.
func TestStreaming(t *testing.T) {
	const issues = 20_000
	body := strings.Repeat("<html>lorem ipsum dolor</html>\n", 1700)
	n := parsertest.AssertStreaming(t, burp.Parser{}, func(w io.Writer) error {
		if _, err := io.WriteString(w, `<?xml version="1.0"?><issues burpVersion="2024.1">`); err != nil {
			return err
		}
		for i := range issues {
			if _, err := fmt.Fprintf(w, `<issue><type>%d</type><name>n</name><host>https://a.example</host><path>/p%d</path><location>/p%d</location><severity>Low</severity><confidence>Firm</confidence><requestresponse><request method="GET"><![CDATA[GET /]]></request><response><![CDATA[%s]]></response></requestresponse></issue>`, i%50, i, i, body); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, `</issues>`)
		return err
	}, 64<<20)
	if n != issues {
		t.Errorf("parsed %d findings, want %d", n, issues)
	}
}
