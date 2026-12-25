// Package parser defines how scan reports are turned into normalized findings:
// the Parser interface, the finding model, a registry of formats and Run, which
// every caller uses to execute a parser safely.
//
// Parsers stream: they pass findings to a callback one at a time, so memory does not
// grow with the size of a report. They are pure functions of their input (no
// database, network or clock), which keeps them deterministic and testable with
// golden files.
package parser

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Format names a report format, as given on upload.
type Format string

// Formats with a parser.
const (
	FormatSARIF   Format = "sarif"
	FormatTrivy   Format = "trivy"
	FormatZAPJSON Format = "zap-json"
	FormatZAPXML  Format = "zap-xml"
	FormatBurpXML Format = "burp-xml"
	FormatNessus  Format = "nessus"
)

// FormatManual is the format of manual scans: findings entered by people,
// published from assessments or retested. It has no parser and no report.
const FormatManual Format = "manual"

// ToolManual is the tool of every manual finding, so that manual scans have one scope
// per version.
const ToolManual = "manual"

// DAST reports whether reports of the format come from a dynamic application scanner.
// Their targets are the origins the scanner reached, third-party sites included, so
// a report with several of them creates no assets.
func (f Format) DAST() bool {
	return f == FormatZAPJSON || f == FormatZAPXML || f == FormatBurpXML
}

// Parser turns one report format into findings.
type Parser interface {
	// Format returns the format the parser reads.
	Format() Format
	// Parse reads a report from r and calls emit for every finding. It stops and
	// returns the error when emit fails. The returned Report describes the whole
	// file; it is only complete when Parse returns without error.
	//
	// Callers use Run instead of calling Parse directly.
	Parse(ctx context.Context, r io.Reader, emit func(Finding) error) (Report, error)
}

// Registry maps formats to parsers.
type Registry struct {
	parsers map[Format]Parser
}

// NewRegistry returns a registry of the given parsers. It panics on duplicate
// formats, which is a programming error.
func NewRegistry(parsers ...Parser) *Registry {
	r := &Registry{parsers: make(map[Format]Parser, len(parsers))}
	for _, p := range parsers {
		if _, dup := r.parsers[p.Format()]; dup {
			panic("parser: duplicate format " + string(p.Format()))
		}
		r.parsers[p.Format()] = p
	}
	return r
}

// Lookup returns the parser for f.
func (r *Registry) Lookup(f Format) (Parser, bool) {
	p, ok := r.parsers[f]
	return p, ok
}

// Formats returns the registered formats, sorted.
func (r *Registry) Formats() []Format {
	out := make([]Format, 0, len(r.parsers))
	for f := range r.parsers {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// ErrorCode classifies why a report could not be parsed. The codes are stable and
// translated by the UI.
type ErrorCode string

// Error codes.
const (
	// CodeInvalidJSON: the file is not well-formed JSON.
	CodeInvalidJSON ErrorCode = "invalid_json"
	// CodeInvalidXML: the file is not well-formed XML.
	CodeInvalidXML ErrorCode = "invalid_xml"
	// CodeElementTooLarge: a single value of the report is larger than the parser
	// reads at once.
	CodeElementTooLarge ErrorCode = "element_too_large"
	// CodeInvalidReport: well-formed, but not a valid report of the format.
	CodeInvalidReport ErrorCode = "invalid_report"
	// CodeUnsupportedReport: a valid report of a version or variant not supported.
	CodeUnsupportedReport ErrorCode = "unsupported_report"
	// CodeTooManyComponents: an inventory lists more components or vulnerabilities
	// than parsers read (MaxInventoryItems).
	CodeTooManyComponents ErrorCode = "too_many_components"
	// CodeParserFailure: the parser failed unexpectedly (a bug, not the report's fault).
	CodeParserFailure ErrorCode = "parser_failure"
)

// Error is a parse failure caused by the report. Its message never contains report
// content, which may include secrets; it names a byte offset instead.
type Error struct {
	Code ErrorCode
	// Offset is the approximate byte offset in the (decoded) input, or -1.
	Offset int64
	// Detail is a short, content-free explanation in English.
	Detail string
}

func (e *Error) Error() string {
	if e.Offset >= 0 {
		return fmt.Sprintf("%s at byte %d: %s", e.Code, e.Offset, e.Detail)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

// Errorf returns an *Error with a formatted detail. The arguments must not contain
// report content.
func Errorf(code ErrorCode, offset int64, format string, args ...any) *Error {
	return &Error{Code: code, Offset: offset, Detail: fmt.Sprintf(format, args...)}
}

// Run executes p on r: it decodes the text encoding (UTF-8 with or without byte
// order mark, UTF-16 with byte order mark, as written by Windows PowerShell 5.1
// redirection), cleans and validates every finding before passing it to emit,
// stops when ctx is canceled and turns parser panics into errors.
//
// Errors caused by the report are *Error; errors returned by emit and context
// errors are passed through.
func Run(ctx context.Context, p Parser, r io.Reader, emit func(Finding) error) (rep Report, err error) {
	defer func() {
		if v := recover(); v != nil {
			detail := "parser panicked"
			// Runtime errors (index out of range, nil dereference) carry no report
			// content; arbitrary panic values might.
			if re, ok := v.(runtime.Error); ok {
				detail += ": " + re.Error()
			}
			rep, err = Report{}, &Error{Code: CodeParserFailure, Offset: -1, Detail: detail}
		}
	}()

	maxTarget := -1
	rep, err = p.Parse(ctx, decodeText(r), func(f Finding) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f.normalize()
		if err := f.validate(); err != nil {
			return &Error{Code: CodeParserFailure, Offset: -1, Detail: err.Error()}
		}
		maxTarget = max(maxTarget, f.Target)
		return emit(f)
	})
	if err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	rep.normalize()
	if maxTarget >= len(rep.Targets) {
		return Report{}, &Error{Code: CodeParserFailure, Offset: -1, Detail: "finding refers to an unknown target"}
	}
	return rep, nil
}

// decodeText returns a reader of UTF-8 text: a UTF-8 byte order mark is dropped and
// UTF-16 input (recognized by its byte order mark) is transcoded. Input without a
// byte order mark is passed through unchanged.
func decodeText(r io.Reader) io.Reader {
	br := bufio.NewReaderSize(r, 64*1024)
	head, _ := br.Peek(3)
	switch {
	case len(head) >= 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF:
		_, _ = br.Discard(3)
		return br
	case len(head) >= 2 && (head[0] == 0xFF && head[1] == 0xFE || head[0] == 0xFE && head[1] == 0xFF):
		// The BOM selects little or big endian and is removed.
		return transform.NewReader(br, unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder())
	default:
		return br
	}
}

// IsReportError reports whether err was caused by the report (as opposed to emit,
// the context or the parser itself).
func IsReportError(err error) bool {
	var pe *Error
	return errors.As(err, &pe) && pe.Code != CodeParserFailure
}
