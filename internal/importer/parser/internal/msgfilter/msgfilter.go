// Package msgfilter removes HTTP requests and responses from DAST reports before
// they are decoded. The messages carry session cookies, tokens and
// personal data and are never stored; dropping them at the byte level also keeps
// large response bodies out of memory, because encoding/xml and encoding/json read a
// text element or string value as one token.
//
// The filters are streaming state machines that understand the lexical structure of
// their format (XML CDATA sections, comments, processing instructions, declarations
// and quoted attribute values; JSON strings and escapes), so that a message element
// name inside text or inside another value never starts a drop. Whatever they cannot
// classify is passed through: the decoder behind them still enforces
// well-formedness, and dropping too little is caught by the token budget (package
// limit).
package msgfilter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
)

// chunk is how much output a filter produces per Read at most before returning.
const chunk = 32 * 1024

// XML drops the content of the named elements. The start and end tags (with their
// attributes) stay, so the document remains well-formed and a parser still sees that
// the element was there.
type XML struct {
	in   *bufio.Reader
	drop map[string]bool
	out  []byte
	err  error

	state xmlState
	quote byte // open attribute or declaration quote
	depth int  // angle bracket depth of a declaration; -1 before its first byte
	// declComment is set inside a comment within a declaration; dashes holds its
	// last two bytes.
	declComment bool
	dashes      [2]byte
	nest        int  // element depth inside a dropped element
	last        byte // previous byte of a tag
	name        []byte
	named       bool // the tag name is complete

	skipState xmlState
	skipText  bool // the dropped element had content other than white space
	dropped   int
}

type xmlState int

const (
	xmlText xmlState = iota
	xmlCDATA
	xmlComment
	xmlPI
	xmlDecl
	xmlTag
	xmlEndTag
	xmlSkip
)

// NewXML returns a filter that drops the content of the elements with the given
// local names (as written, case-sensitive).
func NewXML(r io.Reader, names ...string) *XML {
	drop := make(map[string]bool, len(names))
	for _, n := range names {
		drop[n] = true
	}
	return &XML{in: bufio.NewReaderSize(r, 64*1024), drop: drop}
}

// Dropped returns the number of elements whose non-blank content was dropped.
func (f *XML) Dropped() int { return f.dropped }

// Read implements io.Reader.
func (f *XML) Read(p []byte) (int, error) {
	for len(f.out) < min(len(p), chunk) && f.err == nil {
		b, err := f.in.ReadByte()
		if err != nil {
			f.err = err
			break
		}
		f.step(b)
	}
	n := copy(p, f.out)
	f.out = f.out[n:]
	if n == 0 && f.err != nil {
		return 0, f.err
	}
	return n, nil
}

// next reports whether the input continues with s, and consumes it if so.
func (f *XML) next(s string) bool {
	b, err := f.in.Peek(len(s))
	if err != nil || string(b) != s {
		return false
	}
	_, _ = f.in.Discard(len(s))
	return true
}

func (f *XML) emit(b ...byte) { f.out = append(f.out, b...) }

func (f *XML) step(b byte) {
	switch f.state {
	case xmlText:
		if b != '<' {
			f.emit(b)
			return
		}
		f.emit(b)
		switch {
		case f.next("![CDATA["):
			f.emit([]byte("![CDATA[")...)
			f.state = xmlCDATA
		case f.next("!--"):
			f.emit([]byte("!--")...)
			f.state = xmlComment
		case f.next("?"):
			f.emit('?')
			f.state = xmlPI
		case f.next("!"):
			f.emit('!')
			f.state, f.depth, f.quote, f.declComment = xmlDecl, -1, 0, false
		case f.next("/"):
			f.emit('/')
			f.state = xmlEndTag
		default:
			f.state, f.quote, f.last, f.name, f.named = xmlTag, 0, '<', f.name[:0], false
		}
	case xmlCDATA:
		f.emit(b)
		if b == ']' && f.next("]>") {
			f.emit(']', '>')
			f.state = xmlText
		}
	case xmlComment:
		f.emit(b)
		if b == '-' && f.next("->") {
			f.emit('-', '>')
			f.state = xmlText
		}
	case xmlPI:
		f.emit(b)
		if b == '?' && f.next(">") {
			f.emit('>')
			f.state = xmlText
		}
	case xmlDecl:
		f.emit(b)
		if f.declStep(b, true) {
			f.state = xmlText
		}
	case xmlEndTag:
		f.emit(b)
		if b == '>' {
			f.state = xmlText
		}
	case xmlTag:
		f.emit(b)
		if !f.named {
			if isNameByte(b) {
				f.name = append(f.name, b)
			} else {
				f.named = true
			}
		}
		switch {
		case f.quote != 0:
			if b == f.quote {
				f.quote = 0
			}
		case b == '"' || b == '\'':
			f.quote = b
		case b == '>':
			if f.drop[string(localName(f.name))] && f.last != '/' {
				f.state, f.skipState, f.skipText, f.nest = xmlSkip, xmlText, false, 0
				return
			}
			f.state = xmlText
		}
		f.last = b
	case xmlSkip:
		f.skipStep(b)
	}
}

// skipStep discards the content of a dropped element until its end tag. It tracks
// the nesting of child elements (which may have the same name), CDATA sections,
// comments, processing instructions, directives and quoted attribute values, so that only the
// dropped element's own end tag ends the drop. In a document that is not well-formed
// the first unmatched end tag ends it; the decoder rejects the rest.
func (f *XML) skipStep(b byte) {
	switch f.skipState {
	case xmlCDATA:
		if b == ']' && f.next("]>") {
			f.skipState = xmlText
		} else if !isSpace(b) {
			f.skipText = true
		}
		return
	case xmlComment:
		if b == '-' && f.next("->") {
			f.skipState = xmlText
		}
		return
	case xmlPI:
		if b == '?' && f.next(">") {
			f.skipState = xmlText
		}
		return
	case xmlTag:
		switch {
		case f.quote != 0:
			if b == f.quote {
				f.quote = 0
			}
		case b == '"' || b == '\'':
			f.quote = b
		case b == '>':
			if f.last != '/' {
				f.nest++
			}
			f.skipState = xmlText
		}
		f.last = b
		return
	case xmlEndTag:
		if b == '>' {
			f.nest--
			f.skipState = xmlText
		}
		return
	case xmlDecl:
		if f.declStep(b, false) {
			f.skipState = xmlText
		}
		return
	}
	if b != '<' {
		if !isSpace(b) {
			f.skipText = true
		}
		return
	}
	if f.nest == 0 && f.peek('/') {
		if f.skipText {
			f.dropped++
		}
		f.emit('<')
		f.state = xmlEndTag
		return
	}
	// Anything but the end tag is content: CDATA, a comment, a processing instruction
	// or a child element.
	f.skipText = true
	switch {
	case f.next("![CDATA["):
		f.skipState = xmlCDATA
	case f.next("!--"):
		f.skipState = xmlComment
	case f.next("?"):
		f.skipState = xmlPI
	case f.next("!"):
		f.skipState, f.depth, f.quote, f.declComment = xmlDecl, -1, 0, false
	case f.next("/"):
		f.skipState = xmlEndTag
	default:
		f.skipState, f.quote, f.last = xmlTag, 0, '<'
	}
}

// declStep advances through a declaration ("<!DOCTYPE …>", "<!ELEMENT …>" or any
// other directive) exactly as encoding/xml reads it: quoted text, nested angle
// brackets and comments do not end it. It reports whether b ended it; out says
// whether consumed input is passed through.
func (f *XML) declStep(b byte, out bool) bool {
	if f.depth < 0 {
		// The first byte after "<!" is taken as it is, even a quote or '>'.
		f.depth = 0
		return false
	}
	if f.declComment {
		if f.dashes == [2]byte{'-', '-'} && b == '>' {
			f.declComment = false
			return false
		}
		f.dashes = [2]byte{f.dashes[1], b}
		return false
	}
	switch {
	case f.quote != 0:
		if b == f.quote {
			f.quote = 0
		}
	case b == '"' || b == '\'':
		f.quote = b
	case b == '>':
		if f.depth == 0 {
			return true
		}
		f.depth--
	case b == '<':
		if f.next("!--") {
			if out {
				f.emit('!', '-', '-')
			}
			f.declComment, f.dashes = true, [2]byte{}
		} else {
			f.depth++
		}
	}
	return false
}

// peek reports whether the next input byte is c.
func (f *XML) peek(c byte) bool {
	b, err := f.in.Peek(1)
	return err == nil && b[0] == c
}

func localName(name []byte) []byte {
	if i := bytes.LastIndexByte(name, ':'); i >= 0 {
		return name[i+1:]
	}
	return name
}

func isNameByte(b byte) bool {
	return b == ':' || b == '_' || b == '-' || b == '.' || b >= 0x80 ||
		'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// JSON replaces the string values of the named object keys with "".
type JSON struct {
	in   *bufio.Reader
	drop map[string]bool
	out  []byte
	err  error

	state   jsonState
	escape  bool
	key     []byte // the last string, while it may be a key
	keyLong bool   // the last string is too long to be a dropped key
	colon   bool   // a ':' followed the last string: a value comes next
	dropKey bool   // the coming value belongs to a dropped key

	skipNonEmpty bool
	dropped      int
}

type jsonState int

const (
	jsonOutside jsonState = iota
	jsonString
	jsonSkip
)

// maxKey bounds the length of a key the JSON filter compares.
const maxKey = 256

// NewJSON returns a filter that empties the string values of the given keys
// (compared after unescaping, case-sensitive).
func NewJSON(r io.Reader, keys ...string) *JSON {
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	return &JSON{in: bufio.NewReaderSize(r, 64*1024), drop: drop}
}

// Dropped returns the number of non-empty values dropped.
func (f *JSON) Dropped() int { return f.dropped }

// Read implements io.Reader.
func (f *JSON) Read(p []byte) (int, error) {
	for len(f.out) < min(len(p), chunk) && f.err == nil {
		b, err := f.in.ReadByte()
		if err != nil {
			f.err = err
			break
		}
		f.step(b)
	}
	n := copy(p, f.out)
	f.out = f.out[n:]
	if n == 0 && f.err != nil {
		return 0, f.err
	}
	return n, nil
}

func (f *JSON) step(b byte) {
	switch f.state {
	case jsonString:
		f.out = append(f.out, b)
		if !f.keyLong {
			if len(f.key) < maxKey {
				f.key = append(f.key, b)
			} else {
				f.keyLong = true
			}
		}
		switch {
		case f.escape:
			f.escape = false
		case b == '\\':
			f.escape = true
		case b == '"':
			f.state = jsonOutside
		}
	case jsonSkip:
		switch {
		case f.escape:
			f.escape = false
		case b == '\\':
			f.escape, f.skipNonEmpty = true, true
		case b == '"':
			f.out = append(f.out, '"')
			if f.skipNonEmpty {
				f.dropped++
			}
			f.state = jsonOutside
		default:
			f.skipNonEmpty = true
		}
	default:
		switch {
		case b == '"' && f.dropKey:
			f.out = append(f.out, b)
			f.state, f.dropKey, f.skipNonEmpty, f.escape = jsonSkip, false, false, false
		case b == '"':
			f.out = append(f.out, b)
			f.state, f.escape, f.key, f.keyLong, f.colon, f.dropKey = jsonString, false, append(f.key[:0], b), false, false, false
		case b == ':' && !f.colon && len(f.key) > 0:
			f.out = append(f.out, b)
			f.colon = true
			f.dropKey = !f.keyLong && f.drop[unquote(f.key)]
			f.key = f.key[:0]
		case isSpace(b):
			f.out = append(f.out, b)
		default:
			f.out = append(f.out, b)
			f.key, f.colon, f.dropKey = f.key[:0], false, false
		}
	}
}

// unquote decodes a JSON string literal; invalid literals yield "".
func unquote(lit []byte) string {
	var s string
	if json.Unmarshal(lit, &s) != nil {
		return ""
	}
	return s
}
