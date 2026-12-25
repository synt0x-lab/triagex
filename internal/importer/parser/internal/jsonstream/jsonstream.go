// Package jsonstream walks large JSON documents without loading them: objects and
// arrays are visited key by key and element by element, and only the values a
// parser asks for are decoded. Skipped values are consumed token by token, so memory
// stays bounded by the largest decoded value, not by the document.
package jsonstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/limit"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/msgfilter"
)

// Decoder reads one JSON document.
type Decoder struct {
	dec    *json.Decoder
	budget *limit.Reader
	filter *msgfilter.JSON
}

// New returns a decoder reading from r. A single value larger than the token budget
// (package limit) fails with element_too_large.
func New(r io.Reader) *Decoder {
	return newDecoder(r, nil)
}

// NewFiltered returns a decoder that empties the string values of the given keys
// before decoding (HTTP messages); Dropped counts the non-empty ones.
func NewFiltered(r io.Reader, keys ...string) *Decoder {
	f := msgfilter.NewJSON(r, keys...)
	return newDecoder(f, f)
}

func newDecoder(r io.Reader, f *msgfilter.JSON) *Decoder {
	b := limit.NewReader(r, limit.DefaultBudget)
	return &Decoder{dec: json.NewDecoder(b), budget: b, filter: f}
}

// Dropped returns the number of non-empty values the filter removed.
func (d *Decoder) Dropped() int {
	if d.filter == nil {
		return 0
	}
	return d.filter.Dropped()
}

// Offset returns the current byte offset in the input.
func (d *Decoder) Offset() int64 { return d.dec.InputOffset() }

// Object reads an object and calls fn for every key; fn must consume the value
// (Decode, Skip, Object or Array). A JSON null is treated as an absent object.
func (d *Decoder) Object(fn func(key string) error) error {
	ok, err := d.open('{', "object")
	if err != nil || !ok {
		return err
	}
	for d.dec.More() {
		tok, err := d.token()
		if err != nil {
			return err
		}
		key, isKey := tok.(string)
		if !isKey {
			return d.invalid("object key expected")
		}
		if err := fn(key); err != nil {
			return err
		}
	}
	return d.close()
}

// Array reads an array and calls fn for every element; fn must consume it. A JSON
// null is treated as an empty array.
func (d *Decoder) Array(fn func() error) error {
	ok, err := d.open('[', "array")
	if err != nil || !ok {
		return err
	}
	for d.dec.More() {
		if err := fn(); err != nil {
			return err
		}
	}
	return d.close()
}

// Decode decodes the next value into v.
func (d *Decoder) Decode(v any) error {
	offset := d.Offset()
	if err := d.dec.Decode(v); err != nil {
		return wrap(err, offset)
	}
	d.budget.Mark()
	return nil
}

// Skip consumes the next value without keeping it.
func (d *Decoder) Skip() error {
	depth := 0
	for {
		tok, err := d.token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
			default:
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// End checks that nothing but white space follows the document. Read errors (I/O,
// decompression, size limits) are passed through like everywhere else.
func (d *Decoder) End() error {
	_, err := d.dec.Token()
	var syntax *json.SyntaxError
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err == nil, errors.As(err, &syntax):
		return d.invalid("unexpected data after the document")
	default:
		return wrap(err, d.Offset())
	}
}

// Invalid returns a report error at the current offset; the message must not
// contain report content.
func (d *Decoder) Invalid(format string, args ...any) error {
	return parser.Errorf(parser.CodeInvalidReport, d.Offset(), format, args...)
}

func (d *Decoder) invalid(msg string) error {
	return parser.Errorf(parser.CodeInvalidReport, d.Offset(), "%s", msg)
}

// open reads the opening delimiter; ok is false for null.
func (d *Decoder) open(want json.Delim, what string) (ok bool, err error) {
	tok, err := d.token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return false, nil
	}
	if delim, isDelim := tok.(json.Delim); !isDelim || delim != want {
		return false, d.invalid(what + " expected")
	}
	return true, nil
}

func (d *Decoder) close() error {
	_, err := d.token() // The decoder guarantees the matching delimiter.
	return err
}

func (d *Decoder) token() (json.Token, error) {
	offset := d.Offset()
	tok, err := d.dec.Token()
	if err != nil {
		return nil, wrap(err, offset)
	}
	d.budget.Mark()
	return tok, nil
}

// wrap turns decoder errors into report errors. The standard library's messages
// name at most one offending character and Go types, never values.
func wrap(err error, offset int64) error {
	var (
		syntax  *json.SyntaxError
		typeErr *json.UnmarshalTypeError
	)
	switch {
	case errors.Is(err, limit.ErrTooLarge):
		return parser.Errorf(parser.CodeElementTooLarge, offset, "a single value is larger than %d MiB", limit.DefaultBudget>>20)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return parser.Errorf(parser.CodeInvalidJSON, offset, "unexpected end of input")
	case errors.As(err, &syntax):
		return parser.Errorf(parser.CodeInvalidJSON, syntax.Offset, "%s", syntax.Error())
	case errors.As(err, &typeErr):
		// Value is e.g. "number -5"; keep only the JSON type.
		kind, _, _ := strings.Cut(typeErr.Value, " ")
		return parser.Errorf(parser.CodeInvalidReport, typeErr.Offset,
			"field %q: %s value where %s is expected", typeErr.Field, kind, typeErr.Type)
	default:
		// Read errors (I/O, decompression, size limits) belong to the caller.
		return fmt.Errorf("read report: %w", err)
	}
}
