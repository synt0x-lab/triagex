package msgfilter

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func filterXML(t *testing.T, in string, names ...string) (string, int) {
	t.Helper()
	f := NewXML(iotest.OneByteReader(strings.NewReader(in)), names...)
	out, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), f.Dropped()
}

func TestXML(t *testing.T) {
	for _, tt := range []struct {
		name, in, want string
		dropped        int
	}{
		{"text", `<a><request method="GET">secret</request><b>keep</b></a>`, `<a><request method="GET"></request><b>keep</b></a>`, 1},
		{"cdata with end tag", `<request><![CDATA[x</request>y]]></request><n>1</n>`, `<request></request><n>1</n>`, 1},
		{"attribute with >", `<request method="a>b" base64="false">s</request>`, `<request method="a>b" base64="false"></request>`, 1},
		{"self-closing", `<a><response/><b>k</b></a>`, `<a><response/><b>k</b></a>`, 0},
		{"blank", `<response>  </response>`, `<response></response>`, 0},
		{"prefixed", `<x:response>s</x:response >`, `<x:response></x:response >`, 1},
		{"similar names", `<requestresponse><responses>keep</responses></requestresponse>`, `<requestresponse><responses>keep</responses></requestresponse>`, 0},
		{"name in cdata", `<detail><![CDATA[<response>keep</response>]]></detail>`, `<detail><![CDATA[<response>keep</response>]]></detail>`, 0},
		{"name in comment", `<!-- <response>keep</response> --><a/>`, `<!-- <response>keep</response> --><a/>`, 0},
		{"doctype", "<!DOCTYPE issues [\n<!ELEMENT response (#PCDATA)>\n<!ATTLIST request method CDATA \">\">\n]><response>s</response>", "<!DOCTYPE issues [\n<!ELEMENT response (#PCDATA)>\n<!ATTLIST request method CDATA \">\">\n]><response></response>", 1},
		{"comment and nested", `<response>a<!-- </response> --><b>c</b></response><k/>`, `<response></response><k/>`, 1},
		{"same name nested", `<request><request>a</request>b<request/></request><k/>`, `<request></request><k/>`, 1},
		{"tricky children", `<response><x a="</response>"/><?p </response>?><![CDATA[</response>]]></response>`, `<response></response>`, 1},
		{"pi", `<?xml version="1.0"?><response>s</response>`, `<?xml version="1.0"?><response></response>`, 1},
	} {
		got, n := filterXML(t, tt.in, "request", "response")
		if got != tt.want || n != tt.dropped {
			t.Errorf("%s: got %q, %d dropped; want %q, %d", tt.name, got, n, tt.want, tt.dropped)
		}
	}
}

// A huge response is dropped without being buffered.
func TestXMLStreams(t *testing.T) {
	body := strings.NewReader(strings.Repeat("A", 64<<20))
	in := io.MultiReader(strings.NewReader("<r><response>"), body, strings.NewReader("</response></r>"))
	f := NewXML(in, "response")
	out, err := io.ReadAll(f)
	if err != nil || string(out) != "<r><response></response></r>" || f.Dropped() != 1 {
		t.Fatalf("got %q, %v", out, err)
	}
}

func filterJSON(t *testing.T, in string) (string, int) {
	t.Helper()
	f := NewJSON(iotest.OneByteReader(strings.NewReader(in)), "requestHeader", "responseBody")
	out, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), f.Dropped()
}

func TestJSON(t *testing.T) {
	for _, tt := range []struct {
		name, in, want string
		dropped        int
	}{
		{"drop", `{"a":"requestHeader","requestHeader" : "GET / \"x\"\\","b":1}`, `{"a":"requestHeader","requestHeader" : "","b":1}`, 1},
		{"escaped key", `{"responseBody":"secret"}`, `{"responseBody":""}`, 1},
		{"non-string", `{"responseBody":null,"requestHeader":{"x":"y"}}`, `{"responseBody":null,"requestHeader":{"x":"y"}}`, 0},
		{"array of names", `["requestHeader","responseBody"]`, `["requestHeader","responseBody"]`, 0},
		{"empty", `{"responseBody":""}`, `{"responseBody":""}`, 0},
		{"nested", `{"i":[{"responseBody":"<html>"},{"q":"responseBody"}]}`, `{"i":[{"responseBody":""},{"q":"responseBody"}]}`, 1},
		{"value then key", `{"x":"responseBody","y":"z"}`, `{"x":"responseBody","y":"z"}`, 0},
	} {
		got, n := filterJSON(t, tt.in)
		if got != tt.want || n != tt.dropped {
			t.Errorf("%s: got %s, %d dropped; want %s, %d", tt.name, got, n, tt.want, tt.dropped)
		}
		if !json.Valid([]byte(got)) {
			t.Errorf("%s: output is not valid JSON", tt.name)
		}
	}
}

// xmlTokens decodes a document strictly and returns its tokens as strings, with the
// content of the dropped elements removed; ok is false for documents that are not
// well-formed.
func xmlTokens(s string, drop ...string) (out []string, ok bool) {
	d := xml.NewDecoder(strings.NewReader(s))
	d.Strict = true
	skip := 0 // depth inside a dropped element
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out, len(out) > 0
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if skip > 0 {
				skip++
				continue
			}
			out = append(out, fmt.Sprintf("start %v %v", t.Name, t.Attr))
			for _, n := range drop {
				if t.Name.Local == n {
					skip = 1
				}
			}
		case xml.EndElement:
			if skip > 1 {
				skip--
				continue
			}
			skip = 0
			out = append(out, fmt.Sprintf("end %v", t.Name))
		case xml.CharData:
			if skip == 0 {
				out = append(out, "text "+string(t))
			}
		case xml.Comment:
			if skip == 0 {
				out = append(out, "comment "+string(t))
			}
		case xml.ProcInst:
			if skip == 0 {
				out = append(out, fmt.Sprintf("pi %s %s", t.Target, t.Inst))
			}
		case xml.Directive:
			if skip == 0 {
				out = append(out, "directive "+string(t))
			}
		}
	}
}

// FuzzXML is the differential test of the XML pre-filter: for every well-formed
// document, the filtered document is well-formed and decodes to the same tokens apart
// from the content of the dropped elements. So the filter neither drops anything else
// nor lets a message through.
func FuzzXML(f *testing.F) {
	for _, s := range []string{
		`<a><request m="x">s</request><b>k</b></a>`, `<a><![CDATA[<response>]]><response><![CDATA[x]]></response></a>`,
		`<!DOCTYPE a [<!ELEMENT a ANY><!ATTLIST a x CDATA "<response>">]><a><!-- <request> --><request/></a>`,
		`<a x='<response>'><response a=">"><i>n</i>t<!--c--></response ></a>`, `<?pi <request>?><r:request xmlns:r="u">z</r:request>`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		want, ok := xmlTokens(in, "request", "response")
		if !ok {
			return
		}
		out, err := io.ReadAll(NewXML(strings.NewReader(in), "request", "response"))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := xmlTokens(string(out), "request", "response")
		if !ok {
			t.Fatalf("filter broke a well-formed document:\n%q\n%q", in, out)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("filtered tokens differ:\nin  %q\nout %q\nwant %q\ngot  %q", in, out, want, got)
		}
		// Nothing is left inside a dropped element: decoding the output without
		// dropping yields the same tokens.
		if all, _ := xmlTokens(string(out)); !slices.Equal(all, got) {
			t.Fatalf("content left in a dropped element:\nin  %q\nout %q", in, out)
		}
	})
}

// jsonTokens decodes JSON and returns its tokens, with the string values of the
// dropped keys replaced by "".
func jsonTokens(data []byte, drop ...string) ([]string, bool) {
	if !json.Valid(data) {
		return nil, false
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.UseNumber()
	var (
		out   []string
		stack []bool // per open container: is it an object
		key   = true // the next string in an object is a key
		last  string
	)
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		inObject := len(stack) > 0 && stack[len(stack)-1]
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				stack = append(stack, t == '{')
				key = t == '{'
			default:
				stack = stack[:len(stack)-1]
				key = len(stack) > 0 && stack[len(stack)-1]
			}
			out = append(out, t.String())
			continue
		case string:
			if inObject && key {
				last = t
				out = append(out, "key "+t)
				key = false
				continue
			}
			if inObject && slices.Contains(drop, last) {
				t = ""
			}
			out = append(out, "string "+t)
		default:
			out = append(out, fmt.Sprint(t))
		}
		key = inObject
	}
}

// FuzzJSON is the differential test for JSON: valid JSON stays valid and decodes to
// the same tokens, apart from the emptied values of the dropped keys.
func FuzzJSON(f *testing.F) {
	f.Add(`{"requestHeader":"a\"b","x":["responseBody"]}`)
	f.Add(`{"a":{"responseBody":"x","b":[{"requestHeader":"\u0041"}]},"responseBody":1}`)
	f.Add(`{"respon\u0073eBody":"s"}`)
	f.Fuzz(func(t *testing.T, in string) {
		want, ok := jsonTokens([]byte(in), "requestHeader", "responseBody")
		if !ok {
			return
		}
		out, err := io.ReadAll(NewJSON(strings.NewReader(in), "requestHeader", "responseBody"))
		if err != nil {
			t.Fatal(err)
		}
		got, ok := jsonTokens(out)
		if !ok {
			t.Fatalf("filter broke valid JSON:\n%q\n%q", in, out)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("filtered tokens differ:\nin  %q\nout %q\nwant %q\ngot  %q", in, out, want, got)
		}
	})
}
