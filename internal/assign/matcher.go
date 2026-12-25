package assign

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/synt0x-lab/triagex/internal/assign/db"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

// SkipReason says why an owner was not assigned.
type SkipReason string

// Skip reasons, part of the API contract.
const (
	// SkipTeam: a team handle (@org/team); TriageX does not know teams' members.
	SkipTeam SkipReason = "team"
	// SkipUnknown: no TriageX person has that username or e-mail address.
	SkipUnknown SkipReason = "unknown"
	// SkipNotAssignable: the person is disabled or cannot see the product's findings.
	SkipNotAssignable SkipReason = "not_assignable"
)

// SkipReasons lists all skip reasons.
var SkipReasons = []SkipReason{SkipTeam, SkipUnknown, SkipNotAssignable}

// maxUnresolved bounds the owners a summary names.
const maxUnresolved = 20

// Summary is what applying the rules skipped, for the scan's stats and the last
// application of a product's rules. Each owner is counted once.
type Summary struct {
	// SkippedOwners counts the skipped owners (CODEOWNERS owners and rule assignees)
	// by reason.
	SkippedOwners map[SkipReason]int `json:"skipped_owners,omitempty"`
	// Unresolved names up to 20 skipped CODEOWNERS owners as written.
	Unresolved []string `json:"unresolved_owners,omitempty"`
	// CodeownersReceived: the scan brought a CODEOWNERS file; InvalidLines counts
	// its lines that were skipped.
	CodeownersReceived bool `json:"codeowners_received,omitempty"`
	InvalidLines       int  `json:"codeowners_invalid_lines,omitempty"`
}

// Empty reports whether the summary has nothing to say.
func (s *Summary) Empty() bool {
	return len(s.SkippedOwners) == 0 && !s.CodeownersReceived
}

// rule is a compiled rule of a product.
type rule struct {
	position   int
	pattern    *Pattern
	assetID    int64 // 0: every asset
	assigneeID int64
}

// Decision is the assignee of a subject and the rule that decided.
type Decision struct {
	UserID int64
	// Source is finding.RuleSourceProduct or RuleSourceCodeowners; Pattern the
	// pattern; Position the rule's position or the CODEOWNERS line number.
	Source   string
	Pattern  string
	Position int
}

// Tried is an owner that a decision skipped.
type Tried struct {
	Source   string
	Position int
	Owner    string
	UserID   int64
	Reason   SkipReason
}

// ownerKey identifies an owner of any source in the caches.
type ownerKey struct {
	kind  OwnerKind
	value string
}

// Matcher decides the assignees of a product's findings. It caches the rules, the
// CODEOWNERS files of the assets, the resolution of owners to people and the
// decisions per location, so it is meant for one import or one application of the
// rules. It is not safe for concurrent use.
type Matcher struct {
	s         *Service
	conn      db.DBTX
	productID int64
	res       authz.Resource
	rules     []rule
	// codeowners per asset; nil for an asset without a file.
	codeowners map[int64]*Codeowners
	// people caches whether a user may be assigned; owners the resolution of a
	// CODEOWNERS owner (0: none).
	people  map[int64]bool
	owners  map[ownerKey]int64
	skipped map[ownerKey]bool
	memo    map[memoKey]Decision
	summary Summary
}

type memoKey struct {
	assetID            int64
	path, pkg, pkgName string
}

var _ finding.Assigner = (*Matcher)(nil)

// newMatcher loads the rules of a product. conn reads the CODEOWNERS files: an
// import passes its transaction, which may have just stored one.
func (s *Service) newMatcher(ctx context.Context, conn db.DBTX, productID int64) (*Matcher, error) {
	q := db.New(conn)
	team, err := q.GetProductTeam(ctx, productID)
	if err != nil {
		return nil, fmt.Errorf("assign: reading product %d: %w", productID, err)
	}
	rows, err := q.ListRulesForMatching(ctx, productID)
	if err != nil {
		return nil, fmt.Errorf("assign: reading the rules of product %d: %w", productID, err)
	}
	m := &Matcher{
		s: s, conn: conn, productID: productID, res: authz.Product(team, productID),
		rules:      make([]rule, 0, len(rows)),
		codeowners: map[int64]*Codeowners{},
		people:     map[int64]bool{},
		owners:     map[ownerKey]int64{},
		skipped:    map[ownerKey]bool{},
		memo:       map[memoKey]Decision{},
	}
	for _, r := range rows {
		p, err := Compile(r.Pattern)
		if err != nil {
			// Stored rules were valid when saved; a rule that no longer compiles (a
			// stricter syntax) is skipped rather than failing every import.
			s.log.WarnContext(ctx, "skipping an assignment rule that does not compile",
				"product_id", productID, "position", r.Position, "error", err)
			continue
		}
		m.rules = append(m.rules, rule{
			position: int(r.Position), pattern: p, assetID: r.AssetID.Int64, assigneeID: r.AssigneeID,
		})
	}
	return m, nil
}

// Summary returns what the matcher skipped so far.
func (m *Matcher) Summary() Summary {
	out := m.summary
	out.SkippedOwners = maps.Clone(out.SkippedOwners)
	out.Unresolved = slices.Clone(out.Unresolved)
	return out
}

// Assign implements finding.Assigner.
func (m *Matcher) Assign(ctx context.Context, assetID int64, loc *parser.Location) (finding.RuleAssignment, error) {
	s := Subject{Path: loc.Path, Package: finding.PackageKey(loc), PackageName: loc.PackageName}
	key := memoKey{assetID: assetID, path: s.Path, pkg: s.Package, pkgName: s.PackageName}
	d, ok := m.memo[key]
	if !ok {
		var err error
		if d, err = m.Decide(ctx, assetID, &s, nil); err != nil {
			return finding.RuleAssignment{}, err
		}
		m.memo[key] = d
	}
	return finding.RuleAssignment{UserID: d.UserID, Source: d.Source, Pattern: d.Pattern}, nil
}

// Decide returns the assignee of a subject of the asset: the person of the first
// matching product rule who may be assigned, else the first owner who may be
// assigned of the CODEOWNERS line that decides the subject (the last matching one,
// as in GitHub; earlier lines are overridden by it). trace, when given, receives the
// owners that were skipped.
func (m *Matcher) Decide(ctx context.Context, assetID int64, s *Subject, trace func(Tried)) (Decision, error) {
	for i := range m.rules {
		r := &m.rules[i]
		if (r.assetID != 0 && r.assetID != assetID) || !r.pattern.Match(s) {
			continue
		}
		ok, err := m.assignable(ctx, r.assigneeID)
		if err != nil {
			return Decision{}, err
		}
		if ok {
			return Decision{UserID: r.assigneeID, Source: finding.RuleSourceProduct, Pattern: r.pattern.String(), Position: r.position}, nil
		}
		m.skip(ownerKey{kind: "rule", value: strconv.FormatInt(r.assigneeID, 10)}, SkipNotAssignable, "")
		if trace != nil {
			trace(Tried{Source: finding.RuleSourceProduct, Position: r.position, UserID: r.assigneeID, Reason: SkipNotAssignable})
		}
	}
	co, err := m.codeownersOf(ctx, assetID)
	if err != nil || co == nil {
		return Decision{}, err
	}
	line := co.Match(s)
	if line == nil {
		return Decision{}, nil
	}
	for _, o := range line.Owners {
		id, reason, err := m.resolve(ctx, o)
		if err != nil {
			return Decision{}, err
		}
		if reason == "" {
			return Decision{UserID: id, Source: finding.RuleSourceCodeowners, Pattern: line.Pattern.String(), Position: line.Number}, nil
		}
		m.skip(ownerKey{kind: o.Kind, value: o.Value}, reason, o.String())
		if trace != nil {
			trace(Tried{Source: finding.RuleSourceCodeowners, Position: line.Number, Owner: o.String(), UserID: id, Reason: reason})
		}
	}
	return Decision{}, nil
}

// skip counts a skipped owner once.
func (m *Matcher) skip(k ownerKey, reason SkipReason, name string) {
	if m.skipped[k] {
		return
	}
	m.skipped[k] = true
	if m.summary.SkippedOwners == nil {
		m.summary.SkippedOwners = map[SkipReason]int{}
	}
	m.summary.SkippedOwners[reason]++
	if name != "" && len(m.summary.Unresolved) < maxUnresolved {
		m.summary.Unresolved = append(m.summary.Unresolved, name)
	}
}

// assignable reports whether a person may be assigned the product's findings.
func (m *Matcher) assignable(ctx context.Context, userID int64) (bool, error) {
	if ok, cached := m.people[userID]; cached {
		return ok, nil
	}
	ok, err := m.s.people.Assignable(ctx, userID, m.res)
	if err != nil {
		return false, fmt.Errorf("assign: checking user %d: %w", userID, err)
	}
	m.people[userID] = ok
	return ok, nil
}

// resolve finds the person of a CODEOWNERS owner: by username for @handles, by
// e-mail address otherwise. An empty reason means the person may be assigned.
func (m *Matcher) resolve(ctx context.Context, o Owner) (int64, SkipReason, error) {
	if o.Kind == OwnerTeam {
		return 0, SkipTeam, nil
	}
	k := ownerKey{kind: o.Kind, value: o.Value}
	id, cached := m.owners[k]
	if !cached {
		q := db.New(m.s.db)
		var err error
		if o.Kind == OwnerEmail {
			id, err = q.GetPersonByEmail(ctx, sql.NullString{String: o.Value, Valid: true})
		} else {
			id, err = q.GetPersonByUsername(ctx, o.Value)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, "", fmt.Errorf("assign: resolving owner %s: %w", o, err)
		}
		m.owners[k] = id
	}
	if id == 0 {
		return 0, SkipUnknown, nil
	}
	ok, err := m.assignable(ctx, id)
	if err != nil {
		return 0, "", err
	}
	if !ok {
		return id, SkipNotAssignable, nil
	}
	return id, "", nil
}

// codeownersOf returns the parsed CODEOWNERS file of an asset, nil without one.
func (m *Matcher) codeownersOf(ctx context.Context, assetID int64) (*Codeowners, error) {
	if co, ok := m.codeowners[assetID]; ok {
		return co, nil
	}
	content, err := db.New(m.conn).GetAssetCodeowners(ctx, assetID)
	if errors.Is(err, sql.ErrNoRows) {
		m.codeowners[assetID] = nil
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("assign: reading the CODEOWNERS file of asset %d: %w", assetID, err)
	}
	co := ParseCodeowners(content)
	m.codeowners[assetID] = &co
	return &co, nil
}
