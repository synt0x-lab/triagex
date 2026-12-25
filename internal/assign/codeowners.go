package assign

import (
	"bufio"
	"bytes"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxCodeownersSize bounds an uploaded CODEOWNERS file. GitHub reads up to 3 MB; real
// files have a few hundred lines.
const MaxCodeownersSize = 64 * 1024

// maxOwnersPerLine bounds the owners of one line that are tried.
const maxOwnersPerLine = 20

// OwnerKind is the kind of a CODEOWNERS owner.
type OwnerKind string

// Owner kinds.
const (
	// OwnerUser is @username: a TriageX person with that username.
	OwnerUser OwnerKind = "user"
	// OwnerEmail is an e-mail address: the TriageX person with that address.
	OwnerEmail OwnerKind = "email"
	// OwnerTeam is @org/team, which TriageX cannot resolve to a person.
	OwnerTeam OwnerKind = "team"
)

// Owner is an owner named on a CODEOWNERS line.
type Owner struct {
	Kind OwnerKind
	// Value is the username without @ (lower case), the address (lower case) or the
	// team handle.
	Value string
}

// String returns the owner as written in CODEOWNERS.
func (o Owner) String() string {
	if o.Kind == OwnerEmail {
		return o.Value
	}
	return "@" + o.Value
}

// Line is a valid rule of a CODEOWNERS file.
type Line struct {
	// Number is the 1-based line number.
	Number  int
	Pattern *Pattern
	// Owners may be empty: the paths then have no owner.
	Owners []Owner
}

// Codeowners is a parsed CODEOWNERS file.
type Codeowners struct {
	Lines []Line
	// Invalid counts the lines that were skipped (bad pattern or owner), as GitHub
	// skips them.
	Invalid int
}

var (
	handle    = regexp.MustCompile(`^@[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$`)
	teamOwner = regexp.MustCompile(`^@[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$`)
)

// ParseCodeowners parses a CODEOWNERS file (GitHub's format, also used by GitLab
// without sections). Comments start with #, also after the owners. Lines with an
// invalid pattern or owner are counted and skipped. Package patterns are not part
// of CODEOWNERS and are invalid there. Sections of GitLab ([Section]) are skipped as
// invalid lines; their rules still apply.
func ParseCodeowners(content []byte) Codeowners {
	var out Codeowners
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 4096), MaxCodeownersSize+1)
	n := 0
	for sc.Scan() {
		n++
		raw := sc.Text()
		if !utf8.ValidString(raw) {
			out.Invalid++
			continue
		}
		fields := strings.Fields(raw)
		for i, f := range fields {
			if strings.HasPrefix(f, "#") {
				fields = fields[:i]
				break
			}
		}
		if len(fields) == 0 {
			continue
		}
		if strings.HasPrefix(fields[0], PackagePrefix) {
			out.Invalid++
			continue
		}
		p, err := Compile(fields[0])
		if err != nil {
			out.Invalid++
			continue
		}
		line := Line{Number: n, Pattern: p}
		ok := true
		for _, f := range fields[1:] {
			o, valid := parseOwner(f)
			if !valid {
				ok = false
				break
			}
			if len(line.Owners) < maxOwnersPerLine {
				line.Owners = append(line.Owners, o)
			}
		}
		if !ok {
			out.Invalid++
			continue
		}
		out.Lines = append(out.Lines, line)
	}
	return out
}

func parseOwner(f string) (Owner, bool) {
	switch {
	case teamOwner.MatchString(f):
		return Owner{Kind: OwnerTeam, Value: strings.ToLower(f[1:])}, true
	case handle.MatchString(f):
		return Owner{Kind: OwnerUser, Value: strings.ToLower(f[1:])}, true
	case strings.Contains(f, "@") && !strings.HasPrefix(f, "@") && len(f) <= 254:
		a, err := mail.ParseAddress(f)
		if err != nil || a.Address != f {
			return Owner{}, false
		}
		return Owner{Kind: OwnerEmail, Value: strings.ToLower(f)}, true
	}
	return Owner{}, false
}

// Match returns the line that decides the subject: the last matching line, as in
// GitHub. It returns nil when no line matches.
func (c *Codeowners) Match(s *Subject) *Line {
	for i := len(c.Lines) - 1; i >= 0; i-- {
		if c.Lines[i].Pattern.Match(s) {
			return &c.Lines[i]
		}
	}
	return nil
}
