package license

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Category is how the policy rates a license.
type Category string

// Categories.
const (
	// Allowed: nothing happens.
	Allowed Category = "allowed"
	// Review: a finding of severity medium.
	Review Category = "review"
	// Denied: a finding of severity high.
	Denied Category = "denied"
)

// Categories lists the categories from the least to the most strict.
var Categories = []Category{Allowed, Review, Denied}

// Valid reports whether c is a category.
func (c Category) Valid() bool { return slices.Contains(Categories, c) }

func (c Category) rank() int { return slices.Index(Categories, c) }

// SchemaVersion is the version of the stored policy document.
const SchemaVersion = 1

// MaxEntries bounds the licenses a policy lists.
const MaxEntries = 2000

// refPattern is a LicenseRef- the policy may rate: generators name licenses they do
// not recognize like that, with a hash or a name.
var refPattern = regexp.MustCompile(`^LicenseRef-[A-Za-z0-9.\-]{1,100}$`)

// Policy is the instance license policy: every license is in one category.
type Policy struct {
	// Default rates the SPDX licenses that Licenses does not list.
	Default Category `json:"default"`
	// Unrecognized rates licenses that are reported but are no SPDX license (a name
	// without alias, a LicenseRef- not listed).
	Unrecognized Category `json:"unrecognized"`
	// NotReported rates components without license data: empty, NOASSERTION, NONE.
	NotReported Category `json:"not_reported"`
	// IncludeOSPackages evaluates the packages of operating system distributions
	// (Debian, Alpine, RPM, ...) too. Off by default: an image ships them as the
	// distribution built them, and they would make almost every image fail (GPL).
	IncludeOSPackages bool `json:"include_os_packages"`
	// Licenses rates SPDX license IDs and LicenseRef-s.
	Licenses map[string]Category `json:"licenses"`
}

// ValidationError is an invalid policy.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "license policy: " + e.Field + ": " + e.Reason }

// Validate checks the policy: known categories, current SPDX IDs (as the list spells
// them) or LicenseRef-s, at most MaxEntries.
func (p *Policy) Validate() error {
	for field, c := range map[string]Category{"default": p.Default, "unrecognized": p.Unrecognized, "not_reported": p.NotReported} {
		if !c.Valid() {
			return &ValidationError{Field: field, Reason: fmt.Sprintf("unknown category %q", c)}
		}
	}
	if len(p.Licenses) > MaxEntries {
		return &ValidationError{Field: "licenses", Reason: fmt.Sprintf("more than %d licenses", MaxEntries)}
	}
	for _, id := range slices.Sorted(mapKeys(p.Licenses)) {
		c := p.Licenses[id]
		if !Known(id) && !refPattern.MatchString(id) {
			reason := "not a current SPDX license ID or LicenseRef-"
			if info, ok := lookup(id); ok {
				reason = fmt.Sprintf("spelled %s in the SPDX list", info.ID)
				if info.Deprecated {
					reason = "a deprecated SPDX license ID"
				}
			}
			return &ValidationError{Field: "licenses." + id, Reason: reason}
		}
		if !c.Valid() {
			return &ValidationError{Field: "licenses." + id, Reason: fmt.Sprintf("unknown category %q", c)}
		}
	}
	return nil
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// DefaultPolicy is the policy of a new instance: a starting point, not legal advice.
// Permissive licenses are allowed; weak copyleft is to be reviewed; strong and
// network copyleft and non-commercial licenses are denied. Other SPDX licenses and
// unrecognized ones are to be reviewed; components without license data are allowed,
// since many generators and scanners report none; operating system packages are not
// evaluated.
func DefaultPolicy() Policy {
	p := Policy{Default: Review, Unrecognized: Review, NotReported: Allowed, Licenses: map[string]Category{}}
	for _, id := range []string{
		"0BSD", "AFL-2.1", "AFL-3.0", "Apache-1.1", "Apache-2.0", "Artistic-2.0", "BlueOak-1.0.0",
		"BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-2-Clause-Views", "BSD-3-Clause",
		"BSD-3-Clause-Clear", "BSD-4-Clause", "BSL-1.0", "CC-BY-3.0", "CC-BY-4.0", "CC0-1.0", "curl", "ISC",
		"MIT", "MIT-0", "MS-PL", "NCSA", "OpenSSL", "PostgreSQL", "PSF-2.0", "Python-2.0", "Ruby", "Unicode-3.0",
		"Unicode-DFS-2015", "Unicode-DFS-2016", "Unlicense", "UPL-1.0", "W3C", "WTFPL", "X11", "Zlib",
		"zlib-acknowledgement", "OFL-1.1",
	} {
		p.Licenses[id] = Allowed
	}
	for _, id := range []string{
		"CDDL-1.0", "CDDL-1.1", "CPL-1.0", "EPL-1.0", "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "LGPL-2.0-only",
		"LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
		"MPL-1.1", "MPL-2.0", "MPL-2.0-no-copyleft-exception", "MS-RL", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
	} {
		p.Licenses[id] = Review
	}
	for _, id := range []string{
		"AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "GPL-1.0-only",
		"GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
		"OSL-3.0", "SSPL-1.0",
	} {
		p.Licenses[id] = Denied
	}
	for _, l := range Licenses() {
		if !l.Deprecated && strings.HasPrefix(l.ID, "CC-BY-NC-") {
			p.Licenses[l.ID] = Denied
		}
	}
	return p
}

// osEcosystems are the package URL types of operating system distributions.
var osEcosystems = map[string]bool{"alpm": true, "apk": true, "deb": true, "opkg": true, "rpm": true}

// Evaluates reports whether the policy evaluates the licenses of a component of the
// ecosystem (package URL type).
func (p *Policy) Evaluates(ecosystem string) bool {
	return p.IncludeOSPackages || !osEcosystems[ecosystem]
}

// Decision is a license that decides the category of an expression.
type Decision struct {
	// Key identifies the license in the findings of a component: the SPDX ID or
	// LicenseRef-, "unrecognized:" with the folded text, or "not-reported".
	Key string
	// RuleID is the finding's rule: the SPDX ID or LicenseRef-, "unrecognized" or
	// "not-reported".
	RuleID string
	// Label names the license for people: the ID, the text as written, or "".
	Label    string
	Category Category
}

// Decision keys and rules without a license.
const (
	RuleUnrecognized = "unrecognized"
	RuleNotReported  = "not-reported"
)

// Evaluate rates an expression: A OR B takes the least strict category of its
// parts, A AND B the most strict, a WITH exception the category of its license. The
// decisions are the licenses that give the result; none when it is allowed.
func (p *Policy) Evaluate(e *Expression) (Category, []Decision) {
	if !e.Reported || e.root == nil {
		if p.NotReported == Allowed {
			return Allowed, nil
		}
		return p.NotReported, []Decision{{Key: RuleNotReported, RuleID: RuleNotReported, Category: p.NotReported}}
	}
	c := p.rate(e.root)
	if c == Allowed {
		return Allowed, nil
	}
	var out []Decision
	seen := map[string]bool{}
	var decide func(n *node)
	decide = func(n *node) {
		if n.term != nil {
			d := p.decision(n.term)
			if !seen[d.Key] {
				seen[d.Key] = true
				out = append(out, d)
			}
			return
		}
		for _, k := range n.kids {
			if p.rate(k) == c {
				decide(k)
			}
		}
	}
	decide(e.root)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return c, out
}

func (p *Policy) rate(n *node) Category {
	if n.term != nil {
		return p.categoryOf(n.term)
	}
	c := p.rate(n.kids[0])
	for _, k := range n.kids[1:] {
		kc := p.rate(k)
		if (n.op == "AND") == (kc.rank() > c.rank()) {
			c = kc
		}
	}
	return c
}

// categoryOf rates one license; an exception does not change it.
func (p *Policy) categoryOf(t *Term) Category {
	if c, ok := p.Licenses[t.ID]; ok && t.ID != "" {
		return c
	}
	if t.ID == "" || t.Ref() {
		return p.Unrecognized
	}
	return p.Default
}

func (p *Policy) decision(t *Term) Decision {
	c := p.categoryOf(t)
	if t.ID == "" {
		return Decision{Key: RuleUnrecognized + ":" + normalizeAlias(t.Text), RuleID: RuleUnrecognized, Label: t.Text, Category: c}
	}
	return Decision{Key: t.ID, RuleID: t.ID, Label: t.ID, Category: c}
}
