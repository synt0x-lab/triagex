// Package xmlstream reads XML reports element by element: strict
// decoding without DTD processing or external entities, an optional pre-filter that
// drops HTTP messages (package msgfilter), and a token budget (package limit), so
// that memory stays bounded by the largest element a parser decodes.
package xmlstream

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/text/encoding/charmap"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/limit"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/msgfilter"
)

// Decoder reads one XML document.
type Decoder struct {
	dec    *xml.Decoder
	budget *limit.Reader
	filter *msgfilter.XML
}

// New returns a decoder reading from r. The content of the elements named in drop
// is removed before decoding; Dropped counts the non-blank ones.
func New(r io.Reader, drop ...string) *Decoder {
	d := &Decoder{}
	if len(drop) > 0 {
		d.filter = msgfilter.NewXML(r, drop...)
		r = d.filter
	}
	d.budget = limit.NewReader(r, limit.DefaultBudget)
	d.dec = xml.NewDecoder(d.budget)
	// Strict: undefined entities and malformed markup are errors. encoding/xml never
	// reads DTDs or resolves external entities; entities declared in an internal
	// subset are not defined for it either.
	d.dec.Strict = true
	d.dec.CharsetReader = charsetReader
	return d
}

// charsetReader supports the encodings besides UTF-8 that report writers declare.
func charsetReader(label string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "iso-8859-1", "latin1", "latin-1", "iso8859-1":
		return charmap.ISO8859_1.NewDecoder().Reader(input), nil
	case "windows-1252", "cp1252":
		return charmap.Windows1252.NewDecoder().Reader(input), nil
	case "us-ascii", "ascii":
		return input, nil
	}
	return nil, errUnsupportedCharset
}

var errUnsupportedCharset = errors.New("unsupported character encoding")

// Dropped returns the number of dropped non-blank elements.
func (d *Decoder) Dropped() int {
	if d.filter == nil {
		return 0
	}
	return d.filter.Dropped()
}

// Offset returns the current byte offset in the (filtered) input.
func (d *Decoder) Offset() int64 { return d.dec.InputOffset() }

// Token returns the next token. Character data is only valid until the next call.
func (d *Decoder) Token() (xml.Token, error) {
	offset := d.Offset()
	tok, err := d.dec.Token()
	if err != nil {
		return nil, d.wrap(err, offset)
	}
	d.budget.Mark()
	return tok, nil
}

// Root reads up to the document element and returns it. Anything but the
// declaration, comments, processing instructions and a DOCTYPE before it is invalid.
func (d *Decoder) Root() (xml.StartElement, error) {
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return xml.StartElement{}, parser.Errorf(parser.CodeInvalidXML, d.Offset(), "the document is empty")
		}
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return xml.StartElement{}, parser.Errorf(parser.CodeInvalidXML, d.Offset(), "text before the document element")
			}
		}
	}
}

// Children calls fn for every child element of the element whose start tag was read
// last, until its end tag; fn must consume the child (Decode, Skip or Children).
// Text between children is ignored.
func (d *Decoder) Children(fn func(start xml.StartElement) error) error {
	for {
		tok, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return parser.Errorf(parser.CodeInvalidXML, d.Offset(), "unexpected end of input")
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := fn(t.Copy()); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

// Decode decodes the element whose start tag was just read into v.
func (d *Decoder) Decode(v any, start xml.StartElement) error {
	offset := d.Offset()
	if err := d.dec.DecodeElement(v, &start); err != nil {
		return d.wrap(err, offset)
	}
	d.budget.Mark()
	return nil
}

// Text returns the text content of the element whose start tag was just read;
// child elements are skipped.
func (d *Decoder) Text() (string, error) {
	var b strings.Builder
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", parser.Errorf(parser.CodeInvalidXML, d.Offset(), "unexpected end of input")
			}
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if depth == 0 {
				b.Write(t)
			}
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return b.String(), nil
			}
			depth--
		}
	}
}

// Skip consumes the rest of the element whose start tag was just read.
func (d *Decoder) Skip() error {
	depth := 0
	for {
		tok, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return parser.Errorf(parser.CodeInvalidXML, d.Offset(), "unexpected end of input")
			}
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return nil
			}
			depth--
		}
	}
}

// End checks that nothing but white space, comments and processing instructions
// follows the document element.
func (d *Decoder) End() error {
	for {
		tok, err := d.Token()
		switch {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return parser.Errorf(parser.CodeInvalidXML, d.Offset(), "a second document element")
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return parser.Errorf(parser.CodeInvalidXML, d.Offset(), "text after the document element")
			}
		}
	}
}

// Invalid returns a report error at the current offset; the message must not
// contain report content.
func (d *Decoder) Invalid(format string, args ...any) error {
	return parser.Errorf(parser.CodeInvalidReport, d.Offset(), format, args...)
}

// wrap turns decoder errors into report errors. Syntax errors of encoding/xml name a
// line and a short reason; element and attribute names may appear in them, never text
// content, but to be safe only the line is kept.
func (d *Decoder) wrap(err error, offset int64) error {
	var (
		syntax *xml.SyntaxError
		pe     *parser.Error
	)
	switch {
	case errors.As(err, &pe):
		return pe
	case errors.Is(err, limit.ErrTooLarge):
		return parser.Errorf(parser.CodeElementTooLarge, offset, "a single element is larger than %d MiB", limit.DefaultBudget>>20)
	case errors.Is(err, errUnsupportedCharset):
		return parser.Errorf(parser.CodeUnsupportedReport, 0, "the declared character encoding is not supported; use UTF-8")
	case errors.Is(err, io.ErrUnexpectedEOF):
		return parser.Errorf(parser.CodeInvalidXML, offset, "unexpected end of input")
	case errors.As(err, &syntax):
		return parser.Errorf(parser.CodeInvalidXML, d.Offset(), "not well-formed XML (line %d)", syntax.Line)
	case errors.Is(err, io.EOF):
		return err
	default:
		var unmarshal xml.UnmarshalError
		if errors.As(err, &unmarshal) {
			return parser.Errorf(parser.CodeInvalidReport, offset, "an element has an unexpected value")
		}
		var num *strconv.NumError
		if errors.As(err, &num) {
			return parser.Errorf(parser.CodeInvalidReport, offset, "a number field has an invalid value")
		}
		// Read errors (I/O, decompression, size limits) belong to the caller.
		return fmt.Errorf("read report: %w", err)
	}
}
