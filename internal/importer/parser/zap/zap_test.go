package zap_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/parsertest"
	"github.com/synt0x-lab/triagex/internal/importer/parser/zap"
	"github.com/synt0x-lab/triagex/internal/severity"
)

func TestGoldenJSON(t *testing.T) { parsertest.GoldenMatching(t, zap.JSONParser{}, "*.json") }

func TestGoldenXML(t *testing.T) { parsertest.GoldenMatching(t, zap.XMLParser{}, "*.xml") }

func FuzzJSON(f *testing.F) { parsertest.FuzzMatching(f, zap.JSONParser{}, "*.json") }

func FuzzXML(f *testing.F) { parsertest.FuzzMatching(f, zap.XMLParser{}, "*.xml") }

// The same alerts in both formats give the same findings.
func TestFormatsAgree(t *testing.T) {
	alert := func(risk, confidence, extra string) (string, string) {
		j := fmt.Sprintf(`{"pluginid":"10202","alertRef":"10202-1","alert":"Absence of Anti-CSRF Tokens","riskcode":%q,"confidence":%q,"desc":"<p>No token &amp; more</p>","solution":"<p>Use a token.</p>","reference":"<p>https://a.example/csrf</p><p>not a url</p>","cweid":"352","otherinfo":"","instances":[{"uri":"https://Shop.example:443/login?next=%%2Fhome&sid=abc","method":"post","param":"user","evidence":"<form action=\"/login\">","otherinfo":"Cookie: sid=secret"%s}]}`, risk, confidence, extra)
		x := fmt.Sprintf(`<alertitem><pluginid>10202</pluginid><alertRef>10202-1</alertRef><alert>Absence of Anti-CSRF Tokens</alert><riskcode>%s</riskcode><confidence>%s</confidence><desc>&lt;p&gt;No token &amp;amp; more&lt;/p&gt;</desc><solution>&lt;p&gt;Use a token.&lt;/p&gt;</solution><reference>&lt;p&gt;https://a.example/csrf&lt;/p&gt;&lt;p&gt;not a url&lt;/p&gt;</reference><cweid>352</cweid><instances><instance><uri>https://Shop.example:443/login?next=%%2Fhome&amp;sid=abc</uri><method>post</method><param>user</param><evidence>&lt;form action="/login"&gt;</evidence><otherinfo>Cookie: sid=secret</otherinfo></instance></instances></alertitem>`, risk, confidence)
		return j, x
	}
	j1, x1 := alert("2", "3", `,"requestHeader":"GET / HTTP/1.1\r\nCookie: sid=secret","responseBody":""`)
	j2, x2 := alert("0", "0", "")
	js := `{"@programName":"ZAP","@version":"2.17.1","site":[{"@name":"https://shop.example","alerts":[` + j1 + `,` + j2 + `]}]}`
	xs := `<?xml version="1.0"?><OWASPZAPReport version="2.17.1"><site name="https://shop.example"><alerts>` + x1 + x2 + `</alerts></site></OWASPZAPReport>`
	jo := parsertest.MustParse(t, zap.JSONParser{}, []byte(js))
	xo := parsertest.MustParse(t, zap.XMLParser{}, []byte(xs))
	if fmt.Sprint(jo.Findings) != fmt.Sprint(xo.Findings) {
		t.Fatalf("formats disagree:\njson %+v\nxml  %+v", jo.Findings, xo.Findings)
	}
	if len(jo.Findings) != 1 || jo.Report.Skipped[parser.SkipSuppressed] != 1 {
		t.Fatalf("got %d findings, skipped %v; want 1 and 1 suppressed (confidence 0)", len(jo.Findings), jo.Report.Skipped)
	}
	f := jo.Findings[0]
	switch {
	case f.Kind != parser.KindWeakness || f.RuleID != "10202-1" || f.Severity != severity.Medium || f.Confidence != severity.ConfidenceHigh:
		t.Errorf("mapping: %+v", f)
	case f.Location.Method != http.MethodPost || f.Location.URL != "/login?next&sid" || f.Location.Parameter != "user":
		t.Errorf("location must hold no query values: %+v", f.Location)
	case f.Description != "No token & more\n\nCookie: [redacted]":
		t.Errorf("description: %q", f.Description)
	case len(f.References) != 1 || f.CWEs[0] != 352:
		t.Errorf("references/CWEs: %v %v", f.References, f.CWEs)
	case jo.Report.Targets[f.Target].Identifier != "https://shop.example":
		t.Errorf("target: %+v", jo.Report.Targets)
	}
	if jo.Report.HTTPMessages != 1 {
		t.Errorf("HTTP messages = %d, want 1 (the empty response body does not count)", jo.Report.HTTPMessages)
	}
}

func TestInvalid(t *testing.T) {
	for _, tt := range []struct {
		p    parser.Parser
		in   string
		code parser.ErrorCode
	}{
		{zap.JSONParser{}, `{"foo":1}`, parser.CodeInvalidReport},
		{zap.JSONParser{}, `[1]`, parser.CodeInvalidReport},
		{zap.XMLParser{}, `<issues/>`, parser.CodeInvalidReport},
		{zap.XMLParser{}, `{"site":[]}`, parser.CodeInvalidXML},
	} {
		_, err := parsertest.Parse(t, tt.p, []byte(tt.in))
		var pe *parser.Error
		if !errors.As(err, &pe) || pe.Code != tt.code {
			t.Errorf("%T %s: error %v, want %s", tt.p, tt.in, err, tt.code)
		}
	}
}

// TestStreaming parses a ZAP JSON report with 100,000 instances and large response
// bodies (about 600 MB) in bounded memory: messages are dropped before decoding.
func TestStreaming(t *testing.T) {
	const alerts, instances = 1000, 100
	body := strings.Repeat("<html>lorem ipsum</html>", 250)
	n := parsertest.AssertStreaming(t, zap.JSONParser{}, func(w io.Writer) error {
		if _, err := io.WriteString(w, `{"@version":"2.17.1","site":[{"@name":"https://a.example","alerts":[`); err != nil {
			return err
		}
		for i := range alerts {
			sep := ","
			if i == 0 {
				sep = ""
			}
			if _, err := fmt.Fprintf(w, `%s{"alertRef":"%d","name":"n","riskcode":"1","confidence":"2","instances":[`, sep, i); err != nil {
				return err
			}
			for j := range instances {
				sep := ","
				if j == 0 {
					sep = ""
				}
				if _, err := fmt.Fprintf(w, `%s{"uri":"https://a.example/p%d","method":"GET","responseBody":"%s"}`, sep, j, body); err != nil {
					return err
				}
			}
			if _, err := io.WriteString(w, `]}`); err != nil {
				return err
			}
		}
		_, err := io.WriteString(w, `]}]}`)
		return err
	}, 64<<20)
	if n != alerts*instances {
		t.Errorf("parsed %d findings, want %d", n, alerts*instances)
	}
}

// Some ZAP versions and add-ons write numbers instead of strings.
func TestNumbers(t *testing.T) {
	out := parsertest.MustParse(t, zap.JSONParser{}, []byte(`{"@version":2.9,"site":[{"@name":"http://a.example","@port":80,"alerts":[{"pluginid":10020,"alert":"X-Frame-Options Header Not Set","riskcode":2,"confidence":3,"cweid":1021,"instances":[{"uri":"http://a.example/","method":"GET"}]}]}]}`))
	if len(out.Findings) != 1 {
		t.Fatalf("got %d findings", len(out.Findings))
	}
	f := out.Findings[0]
	if f.RuleID != "10020" || f.Severity != severity.Medium || f.Confidence != severity.ConfidenceHigh || f.CWEs[0] != 1021 || out.Report.Tools[0].Version != "2.9" {
		t.Errorf("mapping: %+v %+v", f, out.Report.Tools)
	}
}
