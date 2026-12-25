package xmlstream

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

func code(err error) parser.ErrorCode {
	var pe *parser.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// walk reads a document and returns the text of every <v> element.
func walk(r io.Reader, drop ...string) ([]string, int, error) {
	d := New(r, drop...)
	if _, err := d.Root(); err != nil {
		return nil, 0, err
	}
	var out []string
	err := d.Children(func(start xml.StartElement) error {
		if start.Name.Local != "v" {
			return d.Skip()
		}
		s, err := d.Text()
		out = append(out, s)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return out, d.Dropped(), d.End()
}

func TestDecoder(t *testing.T) {
	got, dropped, err := walk(strings.NewReader(`<?xml version="1.0"?>
<!DOCTYPE r [<!ELEMENT r ANY><!ENTITY x "expanded">]>
<r><v>a &amp; b</v><response>secret</response><v><![CDATA[c]]></v></r>`), "response")
	if err != nil || strings.Join(got, "|") != "a & b|c" || dropped != 1 {
		t.Fatalf("got %q, %d, %v", got, dropped, err)
	}

	for _, tt := range []struct {
		name, in string
		want     parser.ErrorCode
	}{
		{"internal entity", `<!DOCTYPE r [<!ENTITY x "boom">]><r><v>&x;</v></r>`, parser.CodeInvalidXML},
		{"external entity", `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r><v>&x;</v></r>`, parser.CodeInvalidXML},
		{"truncated", `<r><v>a</v>`, parser.CodeInvalidXML},
		{"not xml", `{"json": true}`, parser.CodeInvalidXML},
		{"empty", ``, parser.CodeInvalidXML},
		{"two roots", `<r/><r/>`, parser.CodeInvalidXML},
		{"charset", `<?xml version="1.0" encoding="EBCDIC"?><r/>`, parser.CodeUnsupportedReport},
	} {
		if _, _, err := walk(strings.NewReader(tt.in)); code(err) != tt.want {
			t.Errorf("%s: error = %v, want %s", tt.name, err, tt.want)
		}
	}

	// Latin-1 is decoded.
	got, _, err = walk(strings.NewReader("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r><v>caf\xe9</v></r>"))
	if err != nil || got[0] != "café" {
		t.Errorf("latin-1: %q, %v", got, err)
	}
}

// A huge element that is not filtered fails with element_too_large instead of being
// buffered; a filtered one does not count.
func TestBudget(t *testing.T) {
	huge := func(name string) io.Reader {
		return io.MultiReader(strings.NewReader("<r><"+name+">"), strings.NewReader(strings.Repeat("A", 20<<20)), strings.NewReader("</"+name+"></r>"))
	}
	if _, _, err := walk(huge("v")); code(err) != parser.CodeElementTooLarge {
		t.Errorf("huge element: error = %v", err)
	}
	if _, n, err := walk(huge("response"), "response"); err != nil || n != 1 {
		t.Errorf("huge filtered element: %d, %v", n, err)
	}
}
