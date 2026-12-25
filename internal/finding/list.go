package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// SortKey is a sort order of the finding list.
type SortKey string

// Sort keys. Ties are broken by ID in the same direction.
const (
	SortSeverity  SortKey = "severity"
	SortFirstSeen SortKey = "first_seen"
	SortLastSeen  SortKey = "last_seen"
	SortID        SortKey = "id"
	// SortDue sorts by the SLA due date; it lists only findings with an SLA.
	SortDue SortKey = "due"
	// SortEPSS sorts by the EPSS band; it lists only findings with an EPSS
	// score.
	SortEPSS SortKey = "epss"
	// SortRisk sorts by the risk score.
	SortRisk SortKey = "risk"
)

// SortKeys are all sort keys.
var SortKeys = []SortKey{SortRisk, SortSeverity, SortFirstSeen, SortLastSeen, SortID, SortDue, SortEPSS}

// sortColumns maps sort keys to columns of findings (a fixed set: sort columns are
// never taken from the request).
var sortColumns = map[SortKey]string{
	SortSeverity:  "f.severity_rank",
	SortFirstSeen: "f.first_seen_at",
	SortLastSeen:  "f.last_seen_at",
	SortID:        "f.id",
	SortDue:       "f.sla_due_at",
	SortEPSS:      "fi.epss_band", // finding_intel, joined for the sort (listFilter)
	SortRisk:      "fr.score",     // finding_risk, joined for the sort (listFilter)
}

// Sort is a sort key and direction.
type Sort struct {
	Key  SortKey
	Desc bool
}

// DefaultSort lists the riskiest findings first, newest first among equals.
var DefaultSort = Sort{Key: SortRisk, Desc: true}

// ParseSort parses "key" (ascending) or "-key" (descending); "" is DefaultSort.
func ParseSort(s string) (Sort, error) {
	if s == "" {
		return DefaultSort, nil
	}
	out := Sort{Key: SortKey(strings.TrimPrefix(s, "-")), Desc: strings.HasPrefix(s, "-")}
	if _, ok := sortColumns[out.Key]; !ok {
		return Sort{}, &ValidationError{Field: "sort", Reason: "unknown sort key"}
	}
	return out, nil
}

// String returns the sort in the form ParseSort accepts.
func (s Sort) String() string {
	if s.Desc {
		return "-" + string(s.Key)
	}
	return string(s.Key)
}

// ListOptions filter, sort and page the finding list. Zero values do not filter;
// several values of one filter match any of them.
type ListOptions struct {
	TeamIDs    []int64
	ProductIDs []int64
	AssetID    int64
	// VersionID lists the findings with an occurrence in the version; Status then
	// refers to that occurrence.
	VersionID int64
	// Status open lists findings with an open occurrence, mitigated those without.
	Status Status
	// Triage lists findings with an occurrence (in the version, if any) in one of
	// the states; Active adds those that are open and new or confirmed in the same
	// occurrence. Both together match either.
	Triage []TriageState
	Active bool
	// AssigneeID lists the findings assigned to a user, Unassigned those assigned to
	// nobody and AssignedToMe those assigned to the caller; at most one is set.
	AssigneeID   int64
	Unassigned   bool
	AssignedToMe bool
	// Severities match the effective severity (after an override).
	Severities []severity.Level
	Kinds      []parser.Kind
	// Tools and Formats match findings with a source of these tools and formats.
	Tools   []string
	Formats []parser.Format
	// SLA lists findings in one of the SLA statuses at the time of the query.
	SLA []sla.Status
	// Counted lists the findings that SLAs and dashboards count: active on an active
	// or maintained version.
	Counted bool
	// FirstSeenFrom lists findings first seen at or after it; MitigatedFrom those
	// whose last open occurrence was mitigated at or after it.
	FirstSeenFrom, MitigatedFrom time.Time
	// FixStates match the finding's fix state, or the occurrence's when listing a
	// version.
	FixStates []parser.FixState
	// Package is an exact package key (findings.package).
	Package string
	// Rules match the finding's rule ID exactly (the findings of one rule
	// of a DAST scan, one per URL).
	Rules []string
	// Tags match the effective tags of the finding's asset: its own and its
	// product's; unknown tags match nothing. Environments and Exposures
	// match the asset's attributes.
	Tags         []string
	Environments []catalog.Environment
	Exposures    []catalog.Exposure
	// ProductTags match the tags of the finding's product only: the dashboards'
	// tag filter, so that their numbers link to the findings they count.
	// Unknown tags match nothing.
	ProductTags []string
	// Tickets match the findings' Jira issues: none, any, or an issue in
	// one of Jira's status categories.
	Tickets []TicketFilter
	// KEV lists the findings whose CVE is (true) or is not (false) in the CISA KEV
	// catalog; EPSSMin those whose EPSS band is at least the band, in hundredths
	// (intel.Bands).
	KEV     *bool
	EPSSMin *int32
	// RiskMin lists the findings whose risk score is at least the value; Priorities
	// those in one of the priority bands of the policy in force.
	RiskMin    *int
	Priorities []risk.Priority
	// Query is an exact vulnerability ID, a package (purl) prefix, or words of the title.
	Query  string
	Sort   Sort
	Limit  int
	Cursor string
}

// ticketCondition is the condition of the Jira filter: any of the values. Like the
// tool filter, the issue links are probed per finding in sort order.
func ticketCondition(filters []TicketFilter, in func(col string, n int) string, args *[]any) string {
	var conds, categories []string
	for _, tf := range filters {
		switch tf {
		case TicketNone:
			conds = append(conds, "NOT EXISTS (SELECT 1 FROM jira_issue_findings jl WHERE jl.finding_id = f.id)")
		case TicketAny:
			conds = append(conds, "EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM jira_issue_findings jl WHERE jl.finding_id = f.id)")
		default:
			categories = append(categories, ticketCategories[tf])
		}
	}
	if len(categories) > 0 {
		conds = append(conds, "EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM jira_issue_findings jl"+
			" JOIN jira_issues ji ON ji.id = jl.issue_id WHERE jl.finding_id = f.id AND ji.missing = 0 AND "+
			in("ji.status_category", len(categories))+")")
		for _, c := range categories {
			*args = append(*args, c)
		}
	}
	return "(" + strings.Join(conds, " OR ") + ")"
}

// listKey is the keyset of the finding list: the sort it belongs to, the sort value
// of the last row (R for the severity rank, T for times) and its ID.
type listKey struct {
	S string    `json:"s"`
	R int       `json:"r,omitempty"`
	T time.Time `json:"t,omitzero"`
	I int64     `json:"i"`
}

// maxFilterValues bounds the values of one filter (each is a bound parameter).
const maxFilterValues = 100

// maxPackageLength is the length of findings.package.
const maxPackageLength = 512

// List returns the findings visible to the caller (finding.view) that match opts.
func (s *Service) List(ctx context.Context, opts ListOptions) (pagination.Page[Finding], error) {
	empty := pagination.Page[Finding]{Items: []Finding{}}
	if err := opts.validate(); err != nil {
		return empty, err
	}
	if opts.Sort.Key == "" {
		opts.Sort = DefaultSort
	}
	var after listKey
	hasAfter, err := pagination.Decode(opts.Cursor, &after)
	if err != nil || (hasAfter && after.S != opts.Sort.String()) {
		return empty, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list with this sort"}
	}
	lp, release, err := s.prepareList(ctx, &opts, authz.FindingView)
	if err != nil || lp.none {
		return empty, err
	}
	defer release()

	limit := pagination.Limit(opts.Limit)
	now := s.now()
	q := buildList(&opts, &lp, hasAfter, after, limit+1, now)
	q.sql = withHint(q.sql, database.MaxExecutionTimeHint(s.queryTimeout))
	rows, err := s.db.QueryContext(ctx, q.sql, q.args...)
	if err != nil {
		return empty, listErr(err)
	}
	defer rows.Close()
	var items []listRow
	for rows.Next() {
		var r listRow
		if err := rows.Scan(r.dest()...); err != nil {
			return empty, listErr(err)
		}
		items = append(items, r)
	}
	if err := rows.Err(); err != nil {
		return empty, listErr(err)
	}
	return pagination.Build(items, limit,
		func(r listRow) Finding { return r.toFinding(now, &lp.priorities) },
		func(r listRow) any { return keyOf(opts.Sort, &r) },
	), nil
}

// keyOf returns the keyset of a row in the given sort.
func keyOf(sort Sort, r *listRow) listKey {
	k := listKey{S: sort.String(), I: r.ID}
	switch sort.Key {
	case SortSeverity:
		k.R = int(r.SeverityRank)
	case SortEPSS:
		k.R = int(r.EPSSBand.Int32) // never NULL: the sort lists only findings with a score
	case SortRisk:
		k.R = int(r.RiskScore.Int16) // never NULL: the sort joins finding_risk
	case SortFirstSeen:
		k.T = r.FirstSeenAt
	case SortLastSeen:
		k.T = r.LastSeenAt
	case SortDue:
		k.T = r.SLADueAt.Time // never NULL: the sort lists only findings with an SLA
	case SortID:
	}
	return k
}

// listPlan is what the finding list and its groups need besides the options.
type listPlan struct {
	all      bool
	products []int64
	srch     search
	// assets is the condition on the finding's asset; nil when the products alone
	// decide (no asset filter, or every asset of the products matches).
	assets *assetFilter
	// none: the caller sees no findings matching the scope filters.
	none bool
	// priorities are the bands of the policy in force.
	priorities risk.Priorities
}

// assetFilter is the condition of the environment, exposure and tag filters on the
// finding's asset. Empty fields do not filter.
type assetFilter struct {
	environments []string
	exposures    []string
	// tagIDs are the known tags of the filter; taggedProducts the products with one
	// of them, whose assets all have it.
	tagIDs         []int64
	taggedProducts []int64
}

// prepareList validates the search, resolves "assigned to me" and the caller's
// scope of perm (finding.view; finding.export for exports), and takes a
// full-text search slot when needed (released by the returned function, which is
// never nil).
func (s *Service) prepareList(ctx context.Context, opts *ListOptions, perm authz.Permission) (listPlan, func(), error) {
	noop := func() {}
	var (
		lp  listPlan
		err error
	)
	if opts.Query != "" {
		var ok bool
		if lp.srch, ok = parseSearch(opts.Query); !ok {
			return lp, noop, &ValidationError{Field: "q", Reason: "needs a vulnerability ID, a package URL or a word of at least 3 characters"}
		}
	}
	if opts.AssignedToMe {
		if opts.AssigneeID, err = actor(ctx); err != nil {
			return lp, noop, err
		}
		opts.AssignedToMe = false
	}
	scope, err := s.authz.Scope(ctx, perm)
	if err != nil || scope.Empty() {
		lp.none = true
		return lp, noop, err
	}
	policy, err := risk.Current(ctx, s.db)
	if err != nil {
		lp.none = true
		return lp, noop, err
	}
	lp.priorities = policy.Priorities
	lp.all, lp.products, err = s.listProducts(ctx, scope, opts.TeamIDs, opts.ProductIDs)
	if err != nil || (!lp.all && len(lp.products) == 0) {
		lp.none = true
		return lp, noop, err
	}
	if err := s.planProductTags(ctx, opts.ProductTags, &lp); err != nil || lp.none {
		lp.none = true
		return lp, noop, err
	}
	if err := s.planAssetFilter(ctx, opts, &lp); err != nil || lp.none {
		lp.none = true
		return lp, noop, err
	}
	// A full-text search takes seconds on large instances: few may run at once, and
	// none waits for another.
	if lp.srch.kind == searchTitle {
		user, _ := actor(ctx) // 0 without a principal (CLI)
		release, err := s.searches.acquire(user)
		if err != nil {
			return lp, noop, err
		}
		return lp, release, nil
	}
	return lp, noop, nil
}

// withHint puts an optimizer hint right after the first SELECT of query, where MySQL
// reads statement-wide hints such as MAX_EXECUTION_TIME.
func withHint(query, hint string) string {
	if rest, ok := strings.CutPrefix(query, "SELECT "); ok && hint != "" {
		return "SELECT " + hint + rest
	}
	return query
}

// listErr maps a failed list query: MySQL stops it after database.query_timeout.
func listErr(err error) error {
	if database.IsQueryTimeout(err) {
		return ErrQueryTimeout
	}
	return fmt.Errorf("finding: listing findings: %w", err)
}

// TicketFilter matches findings by their Jira issues.
type TicketFilter string

// Ticket filters: no issue, any issue (also one not created yet), or an issue in a
// status category of Jira (to do, in progress, done).
const (
	TicketNone       TicketFilter = "none"
	TicketAny        TicketFilter = "any"
	TicketToDo       TicketFilter = "todo"
	TicketInProgress TicketFilter = "in_progress"
	TicketDone       TicketFilter = "done"
)

// TicketFilters lists the ticket filters.
var TicketFilters = []TicketFilter{TicketNone, TicketAny, TicketToDo, TicketInProgress, TicketDone}

// ticketCategories maps the status filters to Jira's status categories.
var ticketCategories = map[TicketFilter]string{TicketToDo: "new", TicketInProgress: "indeterminate", TicketDone: "done"}

func (o *ListOptions) validate() error {
	switch {
	case o.Status != "" && !o.Status.Valid():
		return &ValidationError{Field: "status", Reason: "unknown status"}
	case len(o.TeamIDs) > maxFilterValues, len(o.ProductIDs) > maxFilterValues, len(o.Severities) > maxFilterValues,
		len(o.Kinds) > maxFilterValues, len(o.Tools) > maxFilterValues, len(o.Formats) > maxFilterValues,
		len(o.Triage) > maxFilterValues, len(o.SLA) > maxFilterValues, len(o.FixStates) > maxFilterValues,
		len(o.Rules) > maxFilterValues, len(o.Tickets) > len(TicketFilters):
		return &ValidationError{Field: "filter", Reason: fmt.Sprintf("at most %d values per filter", maxFilterValues)}
	case o.AssigneeID < 0, (o.AssigneeID != 0 && (o.Unassigned || o.AssignedToMe)), o.Unassigned && o.AssignedToMe:
		return &ValidationError{Field: "assignee", Reason: "must be one user ID, me or none"}
	case o.Sort.Key != "" && sortColumns[o.Sort.Key] == "":
		return &ValidationError{Field: "sort", Reason: "unknown sort key"}
	case o.EPSSMin != nil && !slices.Contains(intel.Bands, *o.EPSSMin):
		return &ValidationError{Field: "epss_min", Reason: "must be 0 to 0.10 in steps of 0.01, or 0.15 to 1 in steps of 0.05"}
	case o.RiskMin != nil && (*o.RiskMin < 0 || *o.RiskMin > 100):
		return &ValidationError{Field: "risk_min", Reason: "must be 0 to 100"}
	case len(o.Priorities) > 4:
		return &ValidationError{Field: "priority", Reason: "at most p1, p2, p3 and p4"}
	}
	for _, p := range o.Priorities {
		if p < 1 || p > 4 {
			return &ValidationError{Field: "priority", Reason: "must be p1, p2, p3 or p4"}
		}
	}
	for _, l := range o.Severities {
		if !l.Valid() {
			return &ValidationError{Field: "severity", Reason: "unknown severity"}
		}
	}
	for _, k := range o.Kinds {
		if !k.Valid() {
			return &ValidationError{Field: "kind", Reason: "unknown kind"}
		}
	}
	for _, t := range o.Triage {
		if !t.Valid() {
			return &ValidationError{Field: "triage", Reason: "unknown triage state"}
		}
	}
	for _, st := range o.SLA {
		if !st.Valid() {
			return &ValidationError{Field: "sla_status", Reason: "unknown SLA status"}
		}
	}
	for _, st := range o.FixStates {
		if !st.Valid() {
			return &ValidationError{Field: "fix", Reason: "unknown fix state"}
		}
	}
	for _, tf := range o.Tickets {
		if !slices.Contains(TicketFilters, tf) {
			return &ValidationError{Field: "jira", Reason: "unknown Jira filter"}
		}
	}
	if utf8.RuneCountInString(o.Package) > maxPackageLength {
		return &ValidationError{Field: "package", Reason: fmt.Sprintf("must have at most %d characters", maxPackageLength)}
	}
	// Formats and tools are compared, not interpreted: unknown ones match nothing.
	for _, f := range o.Formats {
		if f == "" || len(f) > 32 {
			return &ValidationError{Field: "format", Reason: "must have 1 to 32 characters"}
		}
	}
	for _, t := range o.Tools {
		if t == "" || len(t) > 128 {
			return &ValidationError{Field: "tool", Reason: "must have 1 to 128 characters"}
		}
	}
	for _, r := range o.Rules {
		if r == "" || utf8.RuneCountInString(r) > parser.MaxRuleIDLength {
			return &ValidationError{Field: "rule", Reason: fmt.Sprintf("must have 1 to %d characters", parser.MaxRuleIDLength)}
		}
	}
	for _, e := range o.Environments {
		if !slices.Contains(catalog.Environments, e) {
			return &ValidationError{Field: "environment", Reason: "unknown environment"}
		}
	}
	for _, e := range o.Exposures {
		if !slices.Contains(catalog.Exposures, e) {
			return &ValidationError{Field: "exposure", Reason: "unknown exposure"}
		}
	}
	tags, err := catalog.NormalizeTags("tag", o.Tags, catalog.MaxTagFilterValues)
	if err != nil {
		var ve *catalog.ValidationError
		if errors.As(err, &ve) {
			return &ValidationError{Field: ve.Field, Reason: ve.Reason}
		}
		return err
	}
	o.Tags = tags
	productTags, err := catalog.NormalizeTags("product_tag", o.ProductTags, catalog.MaxTagFilterValues)
	if err != nil {
		var ve *catalog.ValidationError
		if errors.As(err, &ve) {
			return &ValidationError{Field: ve.Field, Reason: ve.Reason}
		}
		return err
	}
	o.ProductTags = productTags
	return nil
}

// planProductTags narrows lp to the products with any of the tags. The
// tagged products are intersected with the caller's, so the list never reaches
// beyond them; unknown tags match nothing.
func (s *Service) planProductTags(ctx context.Context, tags []string, lp *listPlan) error {
	if len(tags) == 0 {
		return nil
	}
	q := db.New(s.db)
	ids, err := q.FindTagIDs(ctx, tags)
	if err != nil {
		return fmt.Errorf("finding: resolving product tags: %w", err)
	}
	if len(ids) == 0 {
		lp.none = true
		return nil
	}
	tagged, err := q.ListTaggedProducts(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding: reading tagged products: %w", err)
	}
	if !lp.all {
		visible := make(map[int64]struct{}, len(lp.products))
		for _, id := range lp.products {
			visible[id] = struct{}{}
		}
		tagged = slices.DeleteFunc(tagged, func(id int64) bool {
			_, ok := visible[id]
			return !ok
		})
	}
	if len(tagged) == 0 {
		lp.none = true
		return nil
	}
	lp.all, lp.products = false, sortedUnique(tagged)
	return nil
}

// planAssetFilter resolves the environment, exposure and tag filters: the
// products without a matching asset drop out of lp, and the condition on the asset is
// kept only if some product has assets that do not match. Unknown tags match nothing.
// The products are the caller's (lp, from listProducts), so the counts and the
// tagged products never reach beyond them.
func (s *Service) planAssetFilter(ctx context.Context, o *ListOptions, lp *listPlan) error {
	if len(o.Environments) == 0 && len(o.Exposures) == 0 && len(o.Tags) == 0 {
		return nil
	}
	q := db.New(s.db)
	f := &assetFilter{
		environments: convertStrings(o.Environments),
		exposures:    convertStrings(o.Exposures),
	}
	if len(o.Tags) > 0 {
		ids, err := q.FindTagIDs(ctx, o.Tags)
		if err != nil {
			return fmt.Errorf("finding: resolving tags: %w", err)
		}
		if len(ids) == 0 {
			lp.none = true
			return nil
		}
		f.tagIDs = ids
		if f.taggedProducts, err = q.ListTaggedProducts(ctx, ids); err != nil {
			return fmt.Errorf("finding: reading tagged products: %w", err)
		}
	}
	rows, err := q.CountMatchingAssets(ctx, db.CountMatchingAssetsParams{
		AnyEnvironment: flag(len(f.environments) == 0), Environments: f.environments,
		AnyExposure: flag(len(f.exposures) == 0), Exposures: f.exposures,
		AnyTag: flag(len(f.tagIDs) == 0), TaggedProducts: f.taggedProducts, TagIds: f.tagIDs,
		AllProducts: flag(lp.all), ProductIds: lp.products,
	})
	if err != nil {
		return fmt.Errorf("finding: counting matching assets: %w", err)
	}
	products := make([]int64, 0, len(rows))
	partial := false
	for _, r := range rows {
		if r.Matching > 0 {
			products = append(products, r.ProductID)
			partial = partial || r.Matching < r.Assets
		}
	}
	if len(products) == 0 {
		lp.none = true
		return nil
	}
	slices.Sort(products)
	lp.all, lp.products = false, products
	if partial {
		lp.assets = f
	}
	return nil
}

func convertStrings[T ~string](in []T) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, string(v))
	}
	return out
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// listProducts resolves the caller's scope and the team and product filters to the
// products to list. all means every product (global scope without filters).
// Teams are resolved here rather than joined in the list query: products can move
// between teams, findings carry only the product.
func (s *Service) listProducts(ctx context.Context, scope authz.Filter, teams, products []int64) (bool, []int64, error) {
	q := db.New(s.db)
	productsOf := func(teams []int64) ([]int64, error) {
		if len(teams) == 0 {
			return nil, nil
		}
		ids, err := q.ListProductIDsOfTeams(ctx, teams)
		if err != nil {
			return nil, fmt.Errorf("finding: reading products of teams: %w", err)
		}
		return ids, nil
	}

	// The filters: nil means unrestricted.
	var wanted []int64
	if len(teams) > 0 {
		ids, err := productsOf(teams)
		if err != nil {
			return false, nil, err
		}
		wanted = ids
		if wanted == nil {
			wanted = []int64{}
		}
	}
	if len(products) > 0 {
		if wanted == nil {
			wanted = slices.Clone(products)
		} else {
			wanted = intersect(wanted, products)
		}
	}
	if scope.All {
		if wanted == nil {
			return true, nil, nil
		}
		return false, sortedUnique(wanted), nil
	}
	visible, err := productsOf(scope.TeamIDs)
	if err != nil {
		return false, nil, err
	}
	visible = append(visible, scope.ProductIDs...)
	if wanted != nil {
		visible = intersect(visible, wanted)
	}
	return false, sortedUnique(visible), nil
}

func intersect(a, b []int64) []int64 {
	out := []int64{}
	for _, v := range a {
		if slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func sortedUnique(ids []int64) []int64 {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return slices.Compact(ids)
}

// listQuery is a built SQL statement with its bound arguments.
type listQuery struct {
	sql  string
	args []any
}

// findingColumns are the columns of findings selected by the inner list query; the
// severity is the effective one.
const findingColumns = `f.id, f.product_id, f.asset_id, f.kind, f.title, f.rule_id, f.vulnerability_id, f.package,
       f.effective_severity AS severity, IF(f.severity_override IS NULL, f.severity_source, 'override') AS severity_source,
       f.severity_rank, f.occurrence_count, f.open_count, f.active_count, f.assignee_id, f.triage_revision,
       f.pending_proposal_id, f.first_seen_at, f.last_seen_at, f.sla_days, f.sla_warning_days, f.sla_grace_until,
       f.sla_due_at, f.counted_active_count`

// listColumns are the columns of the outer list query, in the order of listRow.dest.
const listColumns = `l.id, l.product_id, p.team_id, p.slug, p.name, l.asset_id, a.type, a.name, l.kind, l.title,
       l.rule_id, l.vulnerability_id, l.package, l.severity, l.severity_source, l.severity_rank,
       l.occurrence_count, l.open_count, l.active_count, l.status, l.triage_state, l.triage_mixed,
       l.assignee_id, COALESCE(u.username, ''), COALESCE(u.display_name, ''), u.disabled_at IS NOT NULL,
       l.triage_revision, l.pending_proposal_id IS NOT NULL, l.first_seen_at, l.last_seen_at, l.sla_days,
       l.sla_warning_days, l.sla_grace_until, l.sla_due_at, l.counted_active_count, l.fix_state, l.mitigated,
       COALESCE(fo.kev, FALSE), CAST(fo.epss_band * 100 AS SIGNED), es.epss, es.percentile, fro.score`

// listFilter builds the filters of the finding list, shared by the list
// and its groups. Without a version filter the query is driven by
// findings and their summary columns; with one, by the version's occurrences (and
// the status is that occurrence's). Every value is a bound parameter; columns come
// from constants.
//
// authz: scoped by products, the caller's finding.view scope resolved by
// listProducts (all only for a global scope without filters); the predicate
// f.product_id IN (...) is always added otherwise.
func listFilter(o *ListOptions, lp *listPlan, now time.Time) listFrom {
	all, products, srch := lp.all, lp.products, lp.srch
	var b strings.Builder
	var where []string
	var args []any
	in := func(col string, n int) string {
		if n == 1 {
			return col + " = ?"
		}
		return col + " IN (" + list(n) + ")"
	}

	// The triage filter: the states in any occurrence (or the version's), or active.
	var triage []string
	var triageArgs []any
	var cols string
	if o.VersionID != 0 {
		cols = ", o.status, o.triage_state, o.fix_state, o.mitigated_at AS mitigated"
		b.WriteString("      FROM occurrences o\n               JOIN findings f ON f.id = o.finding_id\n")
		where = append(where, "o.version_id = ?")
		args = append(args, o.VersionID)
		if o.Status != "" {
			where = append(where, "o.status = ?")
			args = append(args, string(o.Status))
		}
		if o.Active {
			triage = append(triage, "(o.status = 'open' AND o.triage_state IN ('new', 'confirmed'))")
		}
		if len(o.Triage) > 0 {
			triage = append(triage, in("o.triage_state", len(o.Triage)))
		}
		if len(o.FixStates) > 0 {
			where = append(where, in("o.fix_state", len(o.FixStates)))
			for _, st := range o.FixStates {
				args = append(args, string(st))
			}
		}
	} else {
		cols = ", IF(f.open_count > 0, 'open', 'mitigated') AS status, f.triage_state, f.fix_state, f.mitigated_at AS mitigated"
		b.WriteString("      FROM findings f")
		if o.Active {
			triage = append(triage, "f.active_count > 0")
		}
		if len(o.Triage) > 0 {
			// As a semi-join, MySQL materialized all occurrences in the states (2.4 s
			// on 1M findings); as a dependent subquery it follows the sort.
			triage = append(triage, "EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM occurrences ot WHERE ot.finding_id = f.id AND "+
				in("ot.triage_state", len(o.Triage))+")")
		}
		switch {
		case o.AssigneeID != 0:
			// A person's findings are few compared with a team's or product's, but the
			// optimizer prefers the product indexes and reads the whole scope
			// (measured: 0.3 ms with the index, 1.2 s without).
			b.WriteString(" FORCE INDEX (ix_findings_assignee)")
		case o.Sort.Key == SortID && !all:
			// The optimizer assumes a product's findings are spread evenly over the IDs
			// and scans the primary key backwards; after a large import they are not
			// (measured: 0.5 ms with the index, 0.8 s without).
			b.WriteString(" FORCE INDEX (ix_findings_product_id)")
		}
		b.WriteByte('\n')
		switch o.Status {
		case StatusOpen:
			where = append(where, "f.open_count > 0")
		case StatusMitigated:
			where = append(where, "f.open_count = 0")
		}
		if len(o.FixStates) > 0 {
			where = append(where, in("f.fix_state", len(o.FixStates)))
			for _, st := range o.FixStates {
				args = append(args, string(st))
			}
		}
	}

	if !all {
		where = append(where, in("f.product_id", len(products)))
		for _, id := range products {
			args = append(args, id)
		}
		if o.joinsIntel() {
			// The same scope on finding_intel, so that the list can start from its
			// indexes (few KEV findings; the EPSS sort of some products).
			where = append(where, in("fi.product_id", len(products)))
			for _, id := range products {
				args = append(args, id)
			}
		}
		if o.joinsRisk() {
			// And on finding_risk, for the risk sort of some products.
			where = append(where, in("fr.product_id", len(products)))
			for _, id := range products {
				args = append(args, id)
			}
		}
	}
	if o.AssetID != 0 {
		where = append(where, "f.asset_id = ?")
		args = append(args, o.AssetID)
	}
	if len(triage) > 0 {
		for _, t := range o.Triage {
			triageArgs = append(triageArgs, string(t))
		}
		where = append(where, "("+strings.Join(triage, " OR ")+")")
		args = append(args, triageArgs...)
	}
	switch {
	case o.AssigneeID != 0:
		where = append(where, "f.assignee_id = ?")
		args = append(args, o.AssigneeID)
	case o.Unassigned:
		where = append(where, "f.assignee_id IS NULL")
	}
	if len(o.Severities) > 0 {
		where = append(where, in("f.severity_rank", len(o.Severities)))
		for _, l := range o.Severities {
			args = append(args, severityRank(l))
		}
	}
	if len(o.Kinds) > 0 {
		where = append(where, in("f.kind", len(o.Kinds)))
		for _, k := range o.Kinds {
			args = append(args, string(k))
		}
	}
	if len(o.Tools) > 0 || len(o.Formats) > 0 {
		// Not as a semi-join: MySQL would scan all sources of the tool and sort the
		// findings found; probing per finding in sort order stops after one page.
		cond := "EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM finding_sources fs WHERE fs.finding_id = f.id"
		if len(o.Tools) > 0 {
			cond += " AND " + in("fs.tool", len(o.Tools))
			for _, t := range o.Tools {
				args = append(args, t)
			}
		}
		if len(o.Formats) > 0 {
			cond += " AND " + in("fs.format", len(o.Formats))
			for _, f := range o.Formats {
				args = append(args, string(f))
			}
		}
		where = append(where, cond+")")
	}
	if len(o.SLA) > 0 {
		// The statuses of sla.StatusAt, on the stored due date and the time of the query.
		var conds []string
		for _, st := range o.SLA {
			switch st {
			case sla.StatusOverdue:
				conds = append(conds, "(f.counted_active_count > 0 AND f.sla_due_at <= ?)")
				args = append(args, now)
			case sla.StatusDueSoon:
				conds = append(conds, "(f.counted_active_count > 0 AND f.sla_due_at > ? AND f.sla_due_at < ? + INTERVAL f.sla_warning_days DAY)")
				args = append(args, now, now)
			case sla.StatusOnTrack:
				conds = append(conds, "(f.counted_active_count > 0 AND f.sla_due_at >= ? + INTERVAL f.sla_warning_days DAY)")
				args = append(args, now)
			case sla.StatusNone:
				conds = append(conds, "(f.counted_active_count = 0 OR f.sla_due_at IS NULL)")
			}
		}
		where = append(where, "("+strings.Join(conds, " OR ")+")")
	}
	if o.Counted {
		where = append(where, "f.counted_active_count > 0")
	}
	if o.Package != "" {
		where = append(where, "f.package = ?")
		args = append(args, o.Package)
	}
	if !o.FirstSeenFrom.IsZero() {
		where = append(where, "f.first_seen_at >= ?")
		args = append(args, o.FirstSeenFrom.UTC())
	}
	if !o.MitigatedFrom.IsZero() {
		where = append(where, "f.mitigated_at >= ?")
		args = append(args, o.MitigatedFrom.UTC())
	}
	if o.Sort.Key == SortDue {
		where = append(where, "f.sla_due_at IS NOT NULL")
	}
	// Vulnerability intelligence: finding_intel has a row for each finding
	// with KEV or an EPSS band. It is joined for what needs a row (KEV, a minimum
	// band, the EPSS sort); findings without KEV are those without such a row.
	if o.KEV != nil && !*o.KEV {
		// kev = TRUE as an equality (below): MySQL materializes the KEV findings for the
		// anti-join, from the index rather than scanning all of it.
		where = append(where, "NOT EXISTS (SELECT 1 FROM finding_intel fk WHERE fk.finding_id = f.id AND fk.kev = TRUE)")
	}
	if o.KEV != nil && *o.KEV {
		// An equality, so that MySQL reads ix_finding_intel_kev from kev = TRUE: as a
		// bare boolean it scanned the whole index (140 ms over 900,000 rows).
		where = append(where, "fi.kev = TRUE")
	}
	if o.EPSSMin != nil {
		// An integer divided is a DECIMAL: compared exactly with the column (a float
		// parameter would compare as a double).
		where = append(where, "fi.epss_band >= ? / 100")
		args = append(args, *o.EPSSMin)
	}
	if o.Sort.Key == SortEPSS {
		where = append(where, "fi.epss_band IS NOT NULL")
	}
	if o.joinsIntel() {
		b.WriteString("               JOIN finding_intel fi ON fi.finding_id = f.id\n")
	}
	// The risk score: finding_risk has a row for every finding.
	if o.RiskMin != nil {
		where = append(where, "fr.score >= ?")
		args = append(args, *o.RiskMin)
	}
	if len(o.Priorities) > 0 {
		var bands []string
		for _, p := range o.Priorities {
			lowest, highest := lp.priorities.Range(p)
			bands = append(bands, "fr.score BETWEEN ? AND ?")
			args = append(args, lowest, highest)
		}
		where = append(where, "("+strings.Join(bands, " OR ")+")")
	}
	if o.joinsRisk() {
		b.WriteString("               JOIN finding_risk fr ON fr.finding_id = f.id\n")
	}
	switch srch.kind {
	case searchVulnerability:
		where = append(where, in("f.vulnerability_id", len(srch.values)))
		for _, v := range srch.values {
			args = append(args, v)
		}
	case searchPackage:
		where = append(where, "f.package LIKE ?")
		args = append(args, database.PrefixPattern(srch.values[0]))
	case searchTitle:
		where = append(where, "MATCH (f.title) AGAINST (? IN BOOLEAN MODE)")
		args = append(args, srch.booleanQuery())
	}
	if len(o.Tickets) > 0 {
		where = append(where, ticketCondition(o.Tickets, in, &args))
	}
	if len(o.Rules) > 0 {
		where = append(where, in("f.rule_id", len(o.Rules)))
		for _, r := range o.Rules {
			args = append(args, r)
		}
	}
	if af := lp.assets; af != nil {
		// Probed per finding in sort order, like the tool filter: the products already
		// hold only those with a matching asset (planAssetFilter).
		cond := "EXISTS (SELECT /*+ NO_SEMIJOIN() */ 1 FROM assets fa WHERE fa.id = f.asset_id"
		if len(af.environments) > 0 {
			cond += " AND " + in("fa.environment", len(af.environments))
			for _, e := range af.environments {
				args = append(args, e)
			}
		}
		if len(af.exposures) > 0 {
			cond += " AND " + in("fa.exposure", len(af.exposures))
			for _, e := range af.exposures {
				args = append(args, e)
			}
		}
		if len(af.tagIDs) > 0 {
			tagged := "EXISTS (SELECT 1 FROM asset_tags fat WHERE fat.asset_id = fa.id AND " + in("fat.tag_id", len(af.tagIDs)) + ")"
			if len(af.taggedProducts) > 0 {
				tagged = "(" + in("fa.product_id", len(af.taggedProducts)) + " OR " + tagged + ")"
				for _, id := range af.taggedProducts {
					args = append(args, id)
				}
			}
			cond += " AND " + tagged
			for _, id := range af.tagIDs {
				args = append(args, id)
			}
		}
		where = append(where, cond+")")
	}
	return listFrom{cols: cols, from: b.String(), where: where, args: args}
}

// listFrom is the filtered part of the finding list: the occurrence or finding
// columns that depend on the version filter, the FROM clause (with index hints),
// the conditions and their arguments.
type listFrom struct {
	cols, from string
	where      []string
	args       []any
}

// buildList builds the list query: the filters of listFilter, the keyset and the
// sort. The inner query filters, sorts and limits; only the page is then joined with
// assets and products: with the joins inside, MySQL starts from the small assets
// table and sorts every finding.
func buildList(o *ListOptions, lp *listPlan, hasAfter bool, after listKey, limit int, now time.Time) listQuery {
	var b strings.Builder
	lf := listFilter(o, lp, now)
	where, args := lf.where, lf.args

	// Whether the triage state differs between versions, for the rows of the page only.
	mixed := "EXISTS (SELECT 1 FROM occurrences om WHERE om.finding_id = l.id AND om.triage_state <> l.triage_state)"
	if o.VersionID != 0 {
		mixed = "FALSE" // the row shows the version's state
	}
	b.WriteString("SELECT ")
	b.WriteString(strings.Replace(listColumns, "l.triage_mixed", mixed, 1))
	b.WriteString("\nFROM (SELECT ")
	if riskFirst(o, lp) {
		b.WriteString("/*+ JOIN_ORDER(fr, f) */ ")
	}
	b.WriteString(findingColumns)
	b.WriteString(lf.cols + "\n")
	b.WriteString(lf.from)

	col, cmp, dir := sortColumns[o.Sort.Key], ">", "ASC"
	if o.Sort.Desc {
		cmp, dir = "<", "DESC"
	}
	// The tie-breaker. The EPSS sort names finding_intel's copy of the ID, so that the
	// order is that of its index (epss_band, finding_id): with f.id, MySQL does not see
	// the equality and sorts every finding with a band (3.3 s over 900,000).
	id := "f.id"
	switch o.Sort.Key {
	case SortEPSS:
		id = "fi.finding_id"
	case SortRisk:
		id = "fr.finding_id" // likewise (score, finding_id)
	}
	if hasAfter {
		var v any
		switch o.Sort.Key {
		case SortSeverity, SortEPSS, SortRisk:
			v = after.R
		case SortFirstSeen, SortLastSeen, SortDue:
			v = after.T
		case SortID:
		}
		if o.Sort.Key == SortID {
			where = append(where, "f.id "+cmp+" ?")
			args = append(args, after.I)
		} else {
			// Expanded rather than a row comparison, which MySQL cannot use for a range scan.
			p := "?"
			if o.Sort.Key == SortEPSS {
				p = "? / 100" // the band in hundredths, compared as a DECIMAL
			}
			where = append(where, "("+col+" "+cmp+" "+p+" OR ("+col+" = "+p+" AND "+id+" "+cmp+" ?))")
			args = append(args, v, v, after.I)
		}
	}

	if len(where) > 0 {
		b.WriteString("      WHERE ")
		b.WriteString(strings.Join(where, "\n        AND "))
		b.WriteByte('\n')
	}
	order := id + " " + dir
	if o.Sort.Key != SortID {
		order = col + " " + dir + ", " + order
	}
	b.WriteString("      ORDER BY " + order + "\n      LIMIT ?) l\n")
	outerOrder := strings.ReplaceAll(order, "f.", "l.")
	switch o.Sort.Key {
	case SortEPSS:
		outerOrder = "fo.epss_band " + dir + ", l.id " + dir
	case SortRisk:
		outerOrder = "fro.score " + dir + ", l.id " + dir
	}
	args = append(args, limit)
	b.WriteString("         JOIN assets a ON a.id = l.asset_id\n         JOIN products p ON p.id = l.product_id\n" +
		"         LEFT JOIN users u ON u.id = l.assignee_id\n" +
		// The intelligence of the page's rows, with the exact EPSS score of the
		// current load.
		"         LEFT JOIN finding_intel fo ON fo.finding_id = l.id\n" +
		// And their risk score.
		"         LEFT JOIN finding_risk fro ON fro.finding_id = l.id\n" +
		"         LEFT JOIN intel_state ies ON ies.kind = 'epss'\n" +
		"         LEFT JOIN epss_scores es ON es.load_id = ies.current_load_id AND es.cve = l.vulnerability_id\n")
	b.WriteString("ORDER BY " + outerOrder)
	return listQuery{sql: b.String(), args: args}
}

// severityRank is findings.severity_rank of a level.
func severityRank(l severity.Level) int {
	return len(severity.Levels) - 1 - l.Rank()
}

// listRow is a row of the list query.
type listRow struct {
	ID              int64
	ProductID       int64
	TeamID          int64
	ProductSlug     string
	ProductName     string
	AssetID         int64
	AssetType       string
	AssetName       string
	Kind            string
	Title           string
	RuleID          string
	VulnerabilityID string
	Package         string
	Severity        string
	SeveritySource  string
	SeverityRank    int16
	OccurrenceCount int32
	OpenCount       int32
	ActiveCount     int32
	Status          string
	TriageState     string
	TriageMixed     bool
	AssigneeID      sql.NullInt64
	AssigneeName    string
	AssigneeDisplay string
	AssigneeOff     bool
	TriageRevision  int32
	ProposalPending bool
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	SLADays         sql.NullInt32
	SLAWarningDays  int32
	SLAGraceUntil   sql.NullTime
	SLADueAt        sql.NullTime
	CountedActive   int32
	FixState        string
	// MitigatedAt is the finding's (open nowhere, findings.mitigated_at) or, when
	// listing a version, the occurrence's; only the export shows it.
	MitigatedAt sql.NullTime
	// KEV, the EPSS band in hundredths and the current score.
	KEV            bool
	EPSSBand       sql.NullInt32
	EPSS           sql.NullString
	EPSSPercentile sql.NullString
	// RiskScore is the stored risk score.
	RiskScore sql.NullInt16
}

func (r *listRow) dest() []any {
	return []any{
		&r.ID, &r.ProductID, &r.TeamID, &r.ProductSlug, &r.ProductName, &r.AssetID, &r.AssetType, &r.AssetName,
		&r.Kind, &r.Title, &r.RuleID, &r.VulnerabilityID, &r.Package, &r.Severity, &r.SeveritySource,
		&r.SeverityRank, &r.OccurrenceCount, &r.OpenCount, &r.ActiveCount, &r.Status, &r.TriageState, &r.TriageMixed,
		&r.AssigneeID, &r.AssigneeName, &r.AssigneeDisplay, &r.AssigneeOff, &r.TriageRevision,
		&r.ProposalPending, &r.FirstSeenAt, &r.LastSeenAt, &r.SLADays, &r.SLAWarningDays, &r.SLAGraceUntil,
		&r.SLADueAt, &r.CountedActive, &r.FixState, &r.MitigatedAt,
		&r.KEV, &r.EPSSBand, &r.EPSS, &r.EPSSPercentile, &r.RiskScore,
	}
}

func (r *listRow) toFinding(now time.Time, pr *risk.Priorities) Finding {
	var assignee *UserRef
	if r.AssigneeID.Valid {
		assignee = &UserRef{ID: r.AssigneeID.Int64, Username: r.AssigneeName, DisplayName: r.AssigneeDisplay, Disabled: r.AssigneeOff}
	}
	return Finding{
		ID:              r.ID,
		Product:         ProductRef{ID: r.ProductID, TeamID: r.TeamID, Slug: r.ProductSlug, Name: r.ProductName},
		Asset:           AssetRef{ID: r.AssetID, Type: catalog.AssetType(r.AssetType), Name: r.AssetName},
		Kind:            parser.Kind(r.Kind),
		Title:           r.Title,
		RuleID:          r.RuleID,
		VulnerabilityID: r.VulnerabilityID,
		Package:         r.Package,
		Severity:        severity.Level(r.Severity),
		SeveritySource:  severity.Source(r.SeveritySource),
		Status:          Status(r.Status),
		OccurrenceCount: int(r.OccurrenceCount),
		OpenCount:       int(r.OpenCount),
		ActiveCount:     int(r.ActiveCount),
		TriageState:     TriageState(r.TriageState),
		TriageMixed:     r.TriageMixed,
		Assignee:        assignee,
		TriageRevision:  int(r.TriageRevision),
		ProposalPending: r.ProposalPending,
		FirstSeenAt:     r.FirstSeenAt,
		LastSeenAt:      r.LastSeenAt,
		SLA:             newSLA(r.SLADays, r.SLAWarningDays, r.SLAGraceUntil, r.SLADueAt, r.CountedActive, now),
		FixState:        parser.FixState(r.FixState),
		KEV:             r.KEV,
		EPSS:            epssOf(r.EPSS, r.EPSSPercentile),
		Risk:            riskOf(r.RiskScore, pr),
	}
}

// joinsIntel reports whether the list joins finding_intel (as fi): for the KEV
// filter, a minimum EPSS band or the EPSS sort.
func (o *ListOptions) joinsIntel() bool {
	return (o.KEV != nil && *o.KEV) || o.EPSSMin != nil || o.Sort.Key == SortEPSS
}

// riskFirst reports whether the risk sort reads finding_risk's index first, in the
// order of the page, and looks up the findings of each row. The optimizer
// otherwise starts from the findings of the scope and sorts all of them (measured over
// 5.3 million findings): 2.5 s for the active findings of a product with a million and
// 3.2 s for its second page, 68 and 64 ms with the hint; 15.4 s for the active
// findings of production assets, which make the scope 258 products, 64 ms with it; an
// asset context matching one asset of the largest product 1.7 s, 252 ms with it (no
// index of findings serves the asset context either way). Not for the version's
// occurrences, and not with a filter that an index of findings serves and that leaves
// few of them (an assignee, asset, search, package, rule or ticket, or the
// intelligence join): there the scan of the risk index would read far past them.
func riskFirst(o *ListOptions, lp *listPlan) bool {
	return o.Sort.Key == SortRisk && o.VersionID == 0 && o.AssigneeID == 0 && o.AssetID == 0 &&
		lp.srch.kind == 0 && o.Package == "" && len(o.Rules) == 0 && len(o.Tickets) == 0 &&
		!o.joinsIntel()
}

// joinsRisk reports whether the list joins finding_risk (as fr): for the risk sort
// and filters.
func (o *ListOptions) joinsRisk() bool {
	return o.Sort.Key == SortRisk || o.RiskMin != nil || len(o.Priorities) > 0
}
