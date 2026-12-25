package license

import (
	"strings"
)

// Limits of expressions: licenses are at most 1,024 characters as stored
// (parser.MaxComponentLicensesLength), so these only bound pathological nesting.
const (
	maxDepth = 32
	maxTerms = 64
)

// Expression is a license as reported, normalized.
type Expression struct {
	// Text is the license as reported, trimmed.
	Text string
	// Reported is false when no license was reported: empty, NOASSERTION or NONE.
	Reported bool
	root     *node
}

// String is the normalized expression: SPDX IDs spelled canonically, deprecated IDs
// replaced, aliases resolved; unrecognized parts as written. Empty when nothing was
// reported.
func (e Expression) String() string {
	if e.root == nil {
		return ""
	}
	return e.root.String(true)
}

// Terms returns the licenses of the expression, in order.
func (e Expression) Terms() []Term {
	var out []Term
	var walk func(n *node)
	walk = func(n *node) {
		if n == nil {
			return
		}
		if n.term != nil {
			out = append(out, *n.term)
		}
		for _, k := range n.kids {
			walk(k)
		}
	}
	walk(e.root)
	return out
}

// Term is one license of an expression.
type Term struct {
	// ID is the canonical SPDX license ID, or a LicenseRef- as written; empty when
	// the license is not recognized.
	ID string
	// Text is the license as written when it is not recognized.
	Text string
	// OrLater: "+", the license or any later version, for licenses without an
	// "-or-later" ID.
	OrLater bool
	// Exception is the exception of a WITH, canonically spelled when it is an SPDX
	// exception ID.
	Exception string
}

// Recognized reports whether the term is an SPDX license ID or a LicenseRef-.
func (t *Term) Recognized() bool { return t.ID != "" }

// Ref reports whether the term is a LicenseRef- (or DocumentRef-): a license the
// document defines itself.
func (t *Term) Ref() bool {
	l := strings.ToLower(t.ID)
	return strings.HasPrefix(l, "licenseref-") || strings.HasPrefix(l, "documentref-")
}

func (t *Term) String() string {
	s := t.ID
	if s == "" {
		s = t.Text
	}
	if t.OrLater {
		s += "+"
	}
	if t.Exception != "" {
		s += " WITH " + t.Exception
	}
	return s
}

// node is an expression tree: an operator (AND, OR) with operands, or a license.
type node struct {
	op   string
	kids []*node
	term *Term
}

func (n *node) String(top bool) string {
	if n.term != nil {
		return n.term.String()
	}
	parts := make([]string, len(n.kids))
	for i, k := range n.kids {
		parts[i] = k.String(false)
	}
	s := strings.Join(parts, " "+n.op+" ")
	if !top {
		s = "(" + s + ")"
	}
	return s
}

// Normalize parses a license as reported: an SPDX expression ("MIT OR Apache-2.0",
// "GPL-2.0-only WITH Classpath-exception-2.0"), licenses joined with AND as the
// parsers write lists, or a name ("Apache License, Version 2.0"). Operators are
// case-insensitive; "A/B" of known licenses (old Cargo manifests) is A OR B. Text
// that does not parse is one unrecognized license.
func Normalize(text string) Expression {
	text = strings.TrimSpace(text)
	e := Expression{Text: text}
	if text == "" || strings.EqualFold(text, "NOASSERTION") || strings.EqualFold(text, "NONE") {
		return e
	}
	e.Reported = true
	if n, ok := resolveName(text, 0); ok {
		e.root = n
		return e
	}
	p := &exprParser{toks: tokenize(text)}
	n, ok := p.parseOr(0)
	if ok && p.pos == len(p.toks) && p.terms <= maxTerms {
		e.root = n
		return e
	}
	e.root = &node{term: &Term{Text: text}}
	return e
}

// token is an operator, a parenthesis, or the words of a license name.
type token struct {
	op   string // "AND", "OR", "WITH", "(", ")" or "" for a name
	text string
}

// tokenize splits an expression into operators, parentheses and names; consecutive
// words that are no operator form one name ("Apache License 2.0").
func tokenize(s string) []token {
	var toks []token
	var words []string
	flush := func() {
		if len(words) > 0 {
			toks = append(toks, token{text: strings.Join(words, " ")})
			words = nil
		}
	}
	for _, f := range strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s)) {
		switch u := strings.ToUpper(f); u {
		case "AND", "OR", "WITH", "(", ")":
			flush()
			toks = append(toks, token{op: u})
		default:
			words = append(words, f)
		}
	}
	flush()
	return toks
}

type exprParser struct {
	toks  []token
	pos   int
	terms int
}

func (p *exprParser) peek(op string) bool {
	return p.pos < len(p.toks) && p.toks[p.pos].op == op
}

func (p *exprParser) parseOr(depth int) (*node, bool) {
	return p.parseList(depth, "OR", p.parseAnd)
}

func (p *exprParser) parseAnd(depth int) (*node, bool) {
	return p.parseList(depth, "AND", p.parseWith)
}

// parseList parses operands joined by op; nested operators of the same kind are
// flattened ("A AND (B AND C)" is A AND B AND C).
func (p *exprParser) parseList(depth int, op string, operand func(int) (*node, bool)) (*node, bool) {
	first, ok := operand(depth)
	if !ok {
		return nil, false
	}
	if !p.peek(op) {
		return first, true
	}
	n := &node{op: op}
	add := func(k *node) {
		if k.op == op {
			n.kids = append(n.kids, k.kids...)
		} else {
			n.kids = append(n.kids, k)
		}
	}
	add(first)
	for p.peek(op) {
		p.pos++
		k, ok := operand(depth)
		if !ok {
			return nil, false
		}
		add(k)
	}
	return n, true
}

func (p *exprParser) parseWith(depth int) (*node, bool) {
	n, ok := p.parsePrimary(depth)
	if !ok || !p.peek("WITH") {
		return n, ok
	}
	p.pos++
	if p.pos >= len(p.toks) || p.toks[p.pos].op != "" || n.term == nil || n.term.Exception != "" {
		return nil, false
	}
	exc := p.toks[p.pos].text
	p.pos++
	if e, ok := exception(exc); ok {
		exc = e
	}
	t := *n.term
	t.Exception = exc
	return &node{term: &t}, true
}

func (p *exprParser) parsePrimary(depth int) (*node, bool) {
	if depth >= maxDepth || p.pos >= len(p.toks) {
		return nil, false
	}
	tok := p.toks[p.pos]
	switch tok.op {
	case "(":
		p.pos++
		n, ok := p.parseOr(depth + 1)
		if !ok || !p.peek(")") {
			return nil, false
		}
		p.pos++
		return n, true
	case "":
		p.pos++
		p.terms++
		if n, ok := resolveName(tok.text, depth); ok {
			return n, true
		}
		return &node{term: &Term{Text: tok.text}}, true
	}
	return nil, false
}

// resolveName resolves a license name: an SPDX ID (with "+"), a deprecated ID, a
// LicenseRef-, an alias, or "A/B" of known licenses.
func resolveName(name string, depth int) (*node, bool) {
	if depth >= maxDepth {
		return nil, false
	}
	base, orLater := name, false
	if len(name) > 1 && strings.HasSuffix(name, "+") {
		base, orLater = name[:len(name)-1], true
	}
	if info, ok := lookup(name); ok && successors[info.ID] != "" {
		return expand(successors[info.ID], depth)
	}
	if info, ok := lookup(base); ok {
		id := info.ID
		if s := successors[id]; s != "" {
			if !orLater || strings.Contains(s, " ") {
				return expand(s, depth)
			}
			id = s
		}
		if orLater {
			later := strings.TrimSuffix(id, "-only") + "-or-later"
			if l, ok := lookup(later); ok {
				return &node{term: &Term{ID: l.ID}}, true
			}
			return &node{term: &Term{ID: id, OrLater: true}}, true
		}
		return &node{term: &Term{ID: id}}, true
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "licenseref-") || strings.HasPrefix(lower, "documentref-") {
		if !strings.ContainsAny(name, " \t") {
			return &node{term: &Term{ID: name}}, true
		}
		return nil, false
	}
	if a, ok := aliases[normalizeAlias(name)]; ok {
		return expand(a, depth)
	}
	if strings.Contains(name, "/") && !strings.ContainsAny(name, " \t") {
		n := &node{op: "OR"}
		for _, part := range strings.Split(name, "/") {
			if _, ok := lookup(part); !ok {
				return nil, false
			}
			k, _ := resolveName(part, depth+1)
			n.kids = append(n.kids, k)
		}
		return n, true
	}
	return nil, false
}

// expand parses a replacement or alias expression of known licenses.
func expand(expr string, depth int) (*node, bool) {
	p := &exprParser{toks: tokenize(expr)}
	n, ok := p.parseOr(depth + 1)
	return n, ok && p.pos == len(p.toks)
}

// normalizeAlias folds a license name for the alias table: lower case, single spaces,
// no trailing period.
func normalizeAlias(s string) string {
	return strings.TrimSuffix(strings.Join(strings.Fields(strings.ToLower(s)), " "), ".")
}
