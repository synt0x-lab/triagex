package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
	"github.com/synt0x-lab/triagex/internal/sla"
)

// Saved filters: a name and a query string of the
// list-findings operation, validated and stored in canonical form, personal or shared
// with a team or the instance. They grant nothing: the list applies the caller's
// scope when a filter is used.

const (
	maxSavedFilterName  = 100
	maxSavedFilterQuery = 2000
	// MaxSavedFilters bounds the personal saved filters of one person.
	MaxSavedFilters = 50
	// MaxTeamFilters bounds the saved filters of one team.
	MaxTeamFilters = 50
	// MaxInstanceFilters bounds the saved filters of the instance.
	MaxInstanceFilters = 100
)

// FilterScope is who a saved filter belongs to.
type FilterScope string

// Scopes of saved filters.
const (
	FilterPersonal FilterScope = "personal"
	FilterTeam     FilterScope = "team"
	FilterInstance FilterScope = "instance"
)

// Reasons of saved-filter conflicts (part of the API contract).
const (
	// ReasonNameTaken: the owner (person, team or instance) already has a saved
	// filter of that name.
	ReasonNameTaken = "name_taken"
	// ReasonTooManyFilters: the owner has the most saved filters allowed.
	ReasonTooManyFilters = "too_many_filters"
)

// SavedFilterConflictError is a conflict with the caller's other saved filters.
type SavedFilterConflictError struct {
	Reason string
}

func (e *SavedFilterConflictError) Error() string { return "finding: saved filter: " + e.Reason }

// SavedFilter is a named query of the finding list.
type SavedFilter struct {
	ID    int64
	Scope FilterScope
	// TeamID and TeamName are set for team filters.
	TeamID   int64
	TeamName string
	Name     string
	// Query is the canonical query string of the list operation, e.g.
	// "severity=critical&triage=active".
	Query     string
	CreatedAt time.Time
	UpdatedAt time.Time
	// CreatedBy is the owner of a personal filter, the author of a shared one;
	// UpdatedBy the last editor (nil: never changed by another person).
	CreatedBy UserRef
	UpdatedBy *UserRef
	// Editable reports whether the caller may change or delete the filter.
	Editable bool
}

// SavedFilterInput is the content of a saved filter. Scope and TeamID apply to new
// filters only (empty: personal).
type SavedFilterInput struct {
	Name   string
	Query  string
	Scope  FilterScope
	TeamID int64
}

// listQueryParams are the query parameters of the list operation that a saved
// filter may contain, with the number of values each accepts (the list operation's
// bounds); paging parameters (limit, cursor) are not part of a filter.
var listQueryParams = map[string]int{
	"team_id": 100, "product_id": 100, "asset_id": 1, "version_id": 1, "status": 1, "triage": 7,
	"assignee": 1, "severity": 6, "kind": 5, "tool": 100, "format": 8, "sla_status": 4, "q": 1, "sort": 1,
	// Dashboard links.
	"counted": 1, "first_seen_from": 1, "mitigated_from": 1,
	// Fix availability and remediation links.
	"fix": 3, "package": 1,
	// Findings of a rule.
	"rule": 100,
	// Vulnerability intelligence.
	"kev": 1, "epss_min": 1,
	// Risk score.
	"risk_min": 1, "priority": 4,
	// Context of the asset.
	"tag": 20, "product_tag": 20, "environment": 5, "exposure": 4,
	// Jira issues.
	"jira": 5,
}

// ListQueryParams returns the query parameters a saved filter may contain, with the
// number of values each accepts.
func ListQueryParams() map[string]int {
	return maps.Clone(listQueryParams)
}

// ParseListQuery parses a query string of the list operation into list options and
// validates it like the list operation does. It returns the canonical form of the
// query (sorted parameters, values in the given order).
func ParseListQuery(raw string) (ListOptions, string, error) {
	invalid := func(reason string) error { return &ValidationError{Field: "query", Reason: reason} }
	if len(raw) > maxSavedFilterQuery {
		return ListOptions{}, "", invalid(fmt.Sprintf("must have at most %d bytes", maxSavedFilterQuery))
	}
	values, err := url.ParseQuery(strings.TrimPrefix(raw, "?"))
	if err != nil {
		return ListOptions{}, "", invalid("is not a query string")
	}
	var o ListOptions
	for key, vs := range values {
		limit, ok := listQueryParams[key]
		switch {
		case !ok:
			return ListOptions{}, "", invalid(fmt.Sprintf("unknown parameter %q", key))
		case len(vs) > limit:
			return ListOptions{}, "", invalid(fmt.Sprintf("%s: at most %d values", key, limit))
		}
		for _, v := range vs {
			if v == "" {
				return ListOptions{}, "", invalid(key + ": empty value")
			}
			if err := o.set(key, v); err != nil {
				return ListOptions{}, "", invalid(fmt.Sprintf("%s: %s", key, err))
			}
		}
	}
	if err := o.validate(); err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) {
			return ListOptions{}, "", invalid(fmt.Sprintf("%s: %s", ve.Field, ve.Reason))
		}
		return ListOptions{}, "", err
	}
	if o.Query != "" {
		if _, ok := parseSearch(o.Query); !ok {
			return ListOptions{}, "", invalid("q: needs a vulnerability ID, a package URL or a word of at least 3 characters")
		}
	}
	return o, values.Encode(), nil
}

// set applies one value of a list parameter.
func (o *ListOptions) set(key, v string) error {
	id := func() (int64, error) {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return 0, errors.New("must be a positive ID")
		}
		return n, nil
	}
	var err error
	switch key {
	case "team_id", "product_id":
		var n int64
		if n, err = id(); err == nil {
			if key == "team_id" {
				o.TeamIDs = append(o.TeamIDs, n)
			} else {
				o.ProductIDs = append(o.ProductIDs, n)
			}
		}
	case "asset_id":
		o.AssetID, err = id()
	case "version_id":
		o.VersionID, err = id()
	case "status":
		o.Status = Status(v)
	case "triage":
		if v == "active" {
			o.Active = true
		} else {
			o.Triage = append(o.Triage, TriageState(v))
		}
	case "assignee":
		switch v {
		case "me":
			o.AssignedToMe = true
		case "none":
			o.Unassigned = true
		default:
			o.AssigneeID, err = id()
		}
	case "severity":
		o.Severities = append(o.Severities, severity.Level(v))
	case "kind":
		o.Kinds = append(o.Kinds, parser.Kind(v))
	case "tool":
		o.Tools = append(o.Tools, v)
	case "format":
		o.Formats = append(o.Formats, parser.Format(v))
	case "sla_status":
		o.SLA = append(o.SLA, sla.Status(v))
	case "fix":
		o.FixStates = append(o.FixStates, parser.FixState(v))
	case "package":
		o.Package = v
	case "rule":
		o.Rules = append(o.Rules, v)
	case "tag":
		o.Tags = append(o.Tags, v)
	case "product_tag":
		o.ProductTags = append(o.ProductTags, v)
	case "environment":
		o.Environments = append(o.Environments, catalog.Environment(v))
	case "exposure":
		o.Exposures = append(o.Exposures, catalog.Exposure(v))
	case "jira":
		o.Tickets = append(o.Tickets, TicketFilter(v))
	case "counted":
		o.Counted, err = strconv.ParseBool(v)
		if err != nil {
			err = errors.New("must be true or false")
		}
	case "first_seen_from", "mitigated_from":
		var t time.Time
		if t, err = time.Parse(time.RFC3339Nano, v); err != nil {
			err = errors.New("must be an RFC 3339 date-time")
		} else if key == "first_seen_from" {
			o.FirstSeenFrom = t
		} else {
			o.MitigatedFrom = t
		}
	case "q":
		if utf8.RuneCountInString(v) > 256 {
			err = errors.New("must have at most 256 characters")
		}
		o.Query = v
	case "sort":
		o.Sort, err = ParseSort(v)
	}
	return err
}

func (in *SavedFilterInput) normalize() error {
	in.Name = strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(in.Name); n == 0 || n > maxSavedFilterName {
		return &ValidationError{Field: "name", Reason: fmt.Sprintf("must have 1 to %d characters", maxSavedFilterName)}
	}
	_, canonical, err := ParseListQuery(in.Query)
	if err != nil {
		return err
	}
	in.Query = canonical
	switch in.Scope {
	case "":
		in.Scope = FilterPersonal
		fallthrough
	case FilterPersonal, FilterInstance:
		if in.TeamID != 0 {
			return &ValidationError{Field: "team_id", Reason: "is only allowed for team filters"}
		}
	case FilterTeam:
		if in.TeamID < 1 {
			return &ValidationError{Field: "team_id", Reason: "is required for team filters"}
		}
	default:
		return &ValidationError{Field: "scope", Reason: "must be personal, team or instance"}
	}
	return nil
}

// person returns the caller's user ID; saved filters belong to people, not to
// service accounts.
func person(ctx context.Context) (int64, error) {
	pr, ok := auth.PrincipalFrom(ctx)
	switch {
	case !ok:
		return 0, authz.ErrUnauthenticated
	case pr.ServiceAccount:
		return 0, authz.ErrForbidden
	}
	return pr.UserID, nil
}

// seesTeam reports whether the team exists and the caller has finding.view on it or
// on one of its products: who may use the team's filters.
func (s *Service) seesTeam(ctx context.Context, teamID int64) (bool, error) {
	f, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil {
		return false, err
	}
	q := db.New(s.db)
	if !f.All && !slices.Contains(f.TeamIDs, teamID) {
		if len(f.ProductIDs) == 0 {
			return false, nil
		}
		// Products of a team imply the team.
		ok, err := q.TeamHasProducts(ctx, db.TeamHasProductsParams{TeamID: teamID, ProductIds: f.ProductIDs})
		if err != nil {
			return false, fmt.Errorf("finding: reading the products of team %d: %w", teamID, err)
		}
		return ok, nil
	}
	switch _, err := q.GetTeamName(ctx, teamID); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("finding: reading team %d: %w", teamID, err)
	}
	return true, nil
}

// authorizeScope checks that the caller may change the filters of a scope: their own
// personal filters, or saved_filter.publish on the team or in the global scope. A
// team the caller cannot see is ErrNotFound, like a missing one.
func (s *Service) authorizeScope(ctx context.Context, userID int64, scope FilterScope, teamID, ownerID int64) error {
	switch scope {
	case FilterPersonal:
		if ownerID != userID {
			return ErrNotFound
		}
		return nil
	case FilterTeam:
		ok, err := s.seesTeam(ctx, teamID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		return s.authz.Authorize(ctx, authz.SavedFilterPublish, authz.Resource{TeamID: teamID})
	default:
		return s.authz.Authorize(ctx, authz.SavedFilterPublish, authz.Resource{})
	}
}

// editable reports whether the caller may change a filter they can see.
func (s *Service) editable(ctx context.Context, f *SavedFilter, userID int64) (bool, error) {
	var res authz.Resource
	switch f.Scope {
	case FilterPersonal:
		return f.CreatedBy.ID == userID, nil
	case FilterTeam:
		res.TeamID = f.TeamID
	}
	err := s.authz.Authorize(ctx, authz.SavedFilterPublish, res)
	if errors.Is(err, authz.ErrForbidden) {
		return false, nil
	}
	return err == nil, err
}

// SavedFiltersOptions select the saved filters to list.
type SavedFiltersOptions struct {
	// TeamID adds the filters of a team the caller can see (for callers whose
	// finding.view is global, who otherwise get no team filters).
	TeamID int64
}

// SavedFilters returns the caller's personal filters, the filters of the teams the
// caller has a team or product role on (and of opts.TeamID) and the instance filters,
// grouped by scope and ordered by name.
func (s *Service) SavedFilters(ctx context.Context, opts SavedFiltersOptions) ([]SavedFilter, error) {
	userID, err := person(ctx)
	if err != nil {
		return nil, err
	}
	f, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil {
		return nil, err
	}
	var teams []sql.NullInt64
	var products []int64
	if !f.All {
		for _, id := range f.TeamIDs {
			teams = append(teams, sql.NullInt64{Int64: id, Valid: true})
		}
		products = f.ProductIDs
	}
	if opts.TeamID != 0 {
		ok, err := s.seesTeam(ctx, opts.TeamID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrNotFound
		}
		teams = append(teams, sql.NullInt64{Int64: opts.TeamID, Valid: true})
	}
	rows, err := db.New(s.db).ListSavedFilters(ctx, db.ListSavedFiltersParams{UserID: userID, TeamIds: teams, ProductIds: products})
	if err != nil {
		return nil, fmt.Errorf("finding: reading saved filters: %w", err)
	}
	out := make([]SavedFilter, 0, len(rows))
	for i := range rows {
		sf := savedFilterOf(db.GetSavedFilterRow(rows[i]))
		if sf.Editable, err = s.editable(ctx, &sf, userID); err != nil {
			return nil, err
		}
		out = append(out, sf)
	}
	return out, nil
}

func savedFilterOf(r db.GetSavedFilterRow) SavedFilter {
	f := SavedFilter{
		ID: r.ID, Scope: FilterScope(r.Scope), TeamID: r.TeamID.Int64, TeamName: r.TeamName.String,
		Name: r.Name, Query: r.Query, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		CreatedBy: UserRef{ID: r.UserID, Username: r.CreatedByUsername, DisplayName: r.CreatedByDisplayName},
	}
	if r.UpdatedBy.Valid {
		f.UpdatedBy = &UserRef{ID: r.UpdatedBy.Int64, Username: r.UpdatedByUsername.String, DisplayName: r.UpdatedByDisplayName.String}
	}
	return f
}

// CreateSavedFilter saves a filter: a personal one of the caller, or a shared one of
// a team or the instance (saved_filter.publish on the scope).
func (s *Service) CreateSavedFilter(ctx context.Context, in SavedFilterInput) (SavedFilter, error) {
	userID, err := person(ctx)
	if err != nil {
		return SavedFilter{}, err
	}
	if err := in.normalize(); err != nil {
		return SavedFilter{}, err
	}
	if err := s.authorizeScope(ctx, userID, in.Scope, in.TeamID, userID); err != nil {
		return SavedFilter{}, err
	}
	var id int64
	err = s.changeSavedFilters(ctx, func(tx *sql.Tx, q *db.Queries, now time.Time) error {
		if err := lockScope(ctx, q, in.Scope, in.TeamID, userID); err != nil {
			return err
		}
		team := sql.NullInt64{Int64: in.TeamID, Valid: in.Scope == FilterTeam}
		id, err = q.InsertSavedFilter(ctx, db.InsertSavedFilterParams{
			UserID: userID, Scope: string(in.Scope), TeamID: team, Name: in.Name, Query: in.Query,
			CreatedAt: now, UpdatedAt: now,
		})
		if err != nil || in.Scope == FilterPersonal {
			return err
		}
		return s.auditFilter(ctx, tx, audit.ActionSavedFilterPublish, id, in.Scope, in.TeamID, map[string]any{
			"name": in.Name, "query": in.Query,
		})
	})
	if err != nil {
		return SavedFilter{}, err
	}
	return s.savedFilter(ctx, id, userID)
}

// lockScope serializes the changes of a scope and checks its limit.
func lockScope(ctx context.Context, q *db.Queries, scope FilterScope, teamID, userID int64) error {
	var n int64
	var err error
	limit := int64(MaxSavedFilters)
	switch scope {
	case FilterPersonal:
		if _, err = q.LockUserForSavedFilters(ctx, userID); err != nil {
			return fmt.Errorf("finding: locking user %d: %w", userID, err)
		}
		n, err = q.CountPersonalFilters(ctx, userID)
	case FilterTeam:
		if _, err = q.LockTeamForSavedFilters(ctx, teamID); err != nil {
			return fmt.Errorf("finding: locking team %d: %w", teamID, err)
		}
		limit = MaxTeamFilters
		n, err = q.CountTeamFilters(ctx, sql.NullInt64{Int64: teamID, Valid: true})
	default:
		limit = MaxInstanceFilters
		n, err = q.LockInstanceFilters(ctx)
	}
	switch {
	case err != nil:
		return fmt.Errorf("finding: counting saved filters: %w", err)
	case n >= limit:
		return &SavedFilterConflictError{Reason: ReasonTooManyFilters}
	}
	return nil
}

// savedFilterFor returns a filter the caller may change: their own personal filter,
// or a shared filter with saved_filter.publish on its scope. Another person's
// personal filter, and a team filter of a team the caller cannot see, are
// ErrNotFound; a visible shared filter without the permission is ErrForbidden.
func (s *Service) savedFilterFor(ctx context.Context, q *db.Queries, id, userID int64) (db.LockSavedFilterRow, error) {
	r, err := q.LockSavedFilter(ctx, id)
	if err != nil {
		return r, err
	}
	if r.Scope == string(FilterInstance) {
		// Every person sees instance filters: a missing permission is a 403.
		return r, s.authz.Authorize(ctx, authz.SavedFilterPublish, authz.Resource{})
	}
	return r, s.authorizeScope(ctx, userID, FilterScope(r.Scope), r.TeamID.Int64, r.UserID)
}

// UpdateSavedFilter replaces the name and query of a saved filter the caller may
// change. The scope stays.
func (s *Service) UpdateSavedFilter(ctx context.Context, id int64, in SavedFilterInput) (SavedFilter, error) {
	userID, err := person(ctx)
	if err != nil {
		return SavedFilter{}, err
	}
	in.Scope, in.TeamID = FilterPersonal, 0
	if err := in.normalize(); err != nil {
		return SavedFilter{}, err
	}
	err = s.changeSavedFilters(ctx, func(tx *sql.Tx, q *db.Queries, now time.Time) error {
		old, err := s.savedFilterFor(ctx, q, id, userID)
		if err != nil {
			return err
		}
		shared := old.Scope != string(FilterPersonal)
		var by sql.NullInt64
		if shared {
			by = sql.NullInt64{Int64: userID, Valid: true}
		}
		if _, err := q.UpdateSavedFilter(ctx, db.UpdateSavedFilterParams{
			Name: in.Name, Query: in.Query, UpdatedAt: now, UpdatedBy: by, ID: id,
		}); err != nil || !shared {
			return err
		}
		return s.auditFilter(ctx, tx, audit.ActionSavedFilterUpdate, id, FilterScope(old.Scope), old.TeamID.Int64, map[string]any{
			"name": in.Name, "query": in.Query, "old_name": old.Name, "old_query": old.Query,
		})
	})
	if err != nil {
		return SavedFilter{}, err
	}
	return s.savedFilter(ctx, id, userID)
}

// DeleteSavedFilter deletes a saved filter the caller may change.
func (s *Service) DeleteSavedFilter(ctx context.Context, id int64) error {
	userID, err := person(ctx)
	if err != nil {
		return err
	}
	return s.changeSavedFilters(ctx, func(tx *sql.Tx, q *db.Queries, _ time.Time) error {
		old, err := s.savedFilterFor(ctx, q, id, userID)
		if err != nil {
			return err
		}
		if _, err := q.DeleteSavedFilter(ctx, id); err != nil || old.Scope == string(FilterPersonal) {
			return err
		}
		return s.auditFilter(ctx, tx, audit.ActionSavedFilterDelete, id, FilterScope(old.Scope), old.TeamID.Int64, map[string]any{
			"name": old.Name, "query": old.Query,
		})
	})
}

// auditFilter records a change of a shared filter; it must be the transaction's last
// statement.
func (s *Service) auditFilter(ctx context.Context, tx *sql.Tx, action string, id int64, scope FilterScope, teamID int64, details map[string]any) error {
	details["scope"] = string(scope)
	if teamID != 0 {
		details["team_id"] = teamID
	}
	e := audit.Event{
		Action: action, Outcome: audit.OutcomeSuccess, TargetType: audit.TargetTypeSavedFilter,
		TargetID: strconv.FormatInt(id, 10), Details: details,
	}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		e.ActorUserID, e.ActorName = p.UserID, p.Username
	}
	return s.audit.Record(ctx, tx, e)
}

// changeSavedFilters runs fn in a transaction and maps storage errors.
func (s *Service) changeSavedFilters(ctx context.Context, fn func(tx *sql.Tx, q *db.Queries, now time.Time) error) error {
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		return fn(tx, db.New(tx), s.now())
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case database.IsDuplicateKey(err):
		return &SavedFilterConflictError{Reason: ReasonNameTaken}
	}
	return err
}

func (s *Service) savedFilter(ctx context.Context, id, userID int64) (SavedFilter, error) {
	r, err := db.New(s.db).GetSavedFilter(ctx, id)
	if err != nil {
		return SavedFilter{}, fmt.Errorf("finding: reading saved filter %d: %w", id, err)
	}
	f := savedFilterOf(r)
	if f.Editable, err = s.editable(ctx, &f, userID); err != nil {
		return SavedFilter{}, err
	}
	return f, nil
}
