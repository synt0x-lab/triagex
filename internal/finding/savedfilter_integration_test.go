//go:build integration

package finding_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
)

// sharedFilterFixture: two teams; people with real role definitions on team A, on a
// product of team A, globally, and on team B.
type sharedFilterFixture struct {
	*triageFixture
	svc                                                            *finding.Service
	teamA, teamB, productA                                         int64
	lead, globalAnalyst, auditor, owner, champion, member          int64
	productChampion, productViewer, ownerB, productAnalyst, nobody int64
}

func newSharedFilterFixture(t *testing.T) *sharedFilterFixture {
	t.Helper()
	sf := &sharedFilterFixture{triageFixture: newTriageFixture(t)}
	sf.teamA, sf.productA = sf.product.Team.ID, sf.product.ID
	teamB, err := sf.cat.CreateTeam(t.Context(), catalog.TeamInput{Slug: "team-b", Name: "Team B"})
	if err != nil {
		t.Fatal(err)
	}
	sf.teamB = teamB.ID
	roles := roleSource{}
	for _, u := range []struct {
		id    *int64
		name  string
		role  authz.Role
		scope authz.Scope
	}{
		{&sf.lead, "lead", authz.RoleSecurityLead, authz.GlobalScope},
		{&sf.globalAnalyst, "ganalyst", authz.RoleSecurityAnalyst, authz.GlobalScope},
		{&sf.auditor, "auditor", authz.RoleSecurityAuditor, authz.GlobalScope},
		{&sf.owner, "owner", authz.RoleTeamOwner, authz.TeamScope(sf.teamA)},
		{&sf.champion, "champion", authz.RoleSecurityChampion, authz.TeamScope(sf.teamA)},
		{&sf.member, "member", authz.RoleTeamMember, authz.TeamScope(sf.teamA)},
		{&sf.productChampion, "pchampion", authz.RoleSecurityChampion, authz.ProductScope(sf.productA)},
		{&sf.productViewer, "pviewer", authz.RoleTeamViewer, authz.ProductScope(sf.productA)},
		{&sf.productAnalyst, "panalyst", authz.RoleSecurityAnalyst, authz.ProductScope(sf.productA)},
		{&sf.ownerB, "ownerb", authz.RoleTeamOwner, authz.TeamScope(sf.teamB)},
		{&sf.nobody, "nobody", "", authz.Scope{}},
	} {
		*u.id = sf.user(t, u.name)
		if u.role != "" {
			roles[*u.id] = []authz.Assignment{{Role: u.role, Scope: u.scope}}
		}
	}
	sf.svc = finding.NewService(finding.Options{
		DB: sf.db, Authorizer: authz.NewRBAC(roles), People: sf.people, Now: func() time.Time { return sf.now },
	})
	return sf
}

func (sf *sharedFilterFixture) create(t *testing.T, user int64, in finding.SavedFilterInput) finding.SavedFilter {
	t.Helper()
	if in.Query == "" {
		in.Query = "triage=active"
	}
	f, err := sf.svc.CreateSavedFilter(as(t.Context(), user), in)
	if err != nil {
		t.Fatalf("CreateSavedFilter(%+v) as %d: %v", in, user, err)
	}
	return f
}

// names lists the filters a user sees as scope/name, with "*" for editable ones.
func (sf *sharedFilterFixture) names(t *testing.T, user int64, opts finding.SavedFiltersOptions) []string {
	t.Helper()
	list, err := sf.svc.SavedFilters(as(t.Context(), user), opts)
	if err != nil {
		t.Fatalf("SavedFilters as %d: %v", user, err)
	}
	out := []string{}
	for i := range list {
		f := &list[i]
		s := fmt.Sprintf("%s/%s", f.Scope, f.Name)
		if f.Editable {
			s += "*"
		}
		out = append(out, s)
	}
	return out
}

func TestSharedFilterVisibility(t *testing.T) {
	t.Parallel()
	sf := newSharedFilterFixture(t)
	sf.create(t, sf.member, finding.SavedFilterInput{Name: "Mine"})
	sf.create(t, sf.owner, finding.SavedFilterInput{Name: "Team A", Scope: finding.FilterTeam, TeamID: sf.teamA})
	sf.create(t, sf.ownerB, finding.SavedFilterInput{Name: "Team B", Scope: finding.FilterTeam, TeamID: sf.teamB})
	sf.create(t, sf.lead, finding.SavedFilterInput{Name: "Everyone", Scope: finding.FilterInstance})

	for _, tc := range []struct {
		name string
		user int64
		opts finding.SavedFiltersOptions
		want []string
	}{
		{"member", sf.member, finding.SavedFiltersOptions{}, []string{"personal/Mine*", "team/Team A", "instance/Everyone"}},
		{"owner", sf.owner, finding.SavedFiltersOptions{}, []string{"team/Team A*", "instance/Everyone"}},
		{"champion", sf.champion, finding.SavedFiltersOptions{}, []string{"team/Team A*", "instance/Everyone"}},
		// A product role shows the product's team filters; publishing needs the team.
		{"product viewer", sf.productViewer, finding.SavedFiltersOptions{}, []string{"team/Team A", "instance/Everyone"}},
		{"product champion", sf.productChampion, finding.SavedFiltersOptions{}, []string{"team/Team A", "instance/Everyone"}},
		{"team B owner", sf.ownerB, finding.SavedFiltersOptions{}, []string{"team/Team B*", "instance/Everyone"}},
		// Global roles ask for a team.
		{"lead", sf.lead, finding.SavedFiltersOptions{}, []string{"instance/Everyone*"}},
		{"lead with team B", sf.lead, finding.SavedFiltersOptions{TeamID: sf.teamB}, []string{"team/Team B*", "instance/Everyone*"}},
		{"global analyst", sf.globalAnalyst, finding.SavedFiltersOptions{TeamID: sf.teamA}, []string{"team/Team A*", "instance/Everyone*"}},
		{"auditor", sf.auditor, finding.SavedFiltersOptions{TeamID: sf.teamA}, []string{"team/Team A", "instance/Everyone"}},
		{"nobody", sf.nobody, finding.SavedFiltersOptions{}, []string{"instance/Everyone"}},
	} {
		if got := sf.names(t, tc.user, tc.opts); !slices.Equal(got, tc.want) {
			t.Errorf("%s sees %q, want %q", tc.name, got, tc.want)
		}
	}
	// A team one cannot see answers like a missing one.
	for _, team := range []int64{sf.teamB, 999_999} {
		if _, err := sf.svc.SavedFilters(as(t.Context(), sf.member), finding.SavedFiltersOptions{TeamID: team}); !errors.Is(err, finding.ErrNotFound) {
			t.Errorf("member asking for team %d: %v", team, err)
		}
	}

	list, err := sf.svc.SavedFilters(as(t.Context(), sf.member), finding.SavedFiltersOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if team := list[1]; team.TeamID != sf.teamA || team.TeamName == "" || team.CreatedBy.ID != sf.owner || team.UpdatedBy != nil {
		t.Errorf("team filter = %+v", team)
	}
}

func TestSharedFilterPublishing(t *testing.T) {
	t.Parallel()
	sf := newSharedFilterFixture(t)
	ctx := t.Context()
	team := func(id int64) finding.SavedFilterInput {
		return finding.SavedFilterInput{Name: "T", Query: "severity=critical", Scope: finding.FilterTeam, TeamID: id}
	}
	instance := finding.SavedFilterInput{Name: "I", Query: "severity=critical", Scope: finding.FilterInstance}

	for _, tc := range []struct {
		name string
		user int64
		in   finding.SavedFilterInput
		want error
	}{
		{"member on own team", sf.member, team(sf.teamA), authz.ErrForbidden},
		{"product champion on the team", sf.productChampion, team(sf.teamA), authz.ErrForbidden},
		{"product analyst on the team", sf.productAnalyst, team(sf.teamA), authz.ErrForbidden},
		{"owner on another team", sf.owner, team(sf.teamB), finding.ErrNotFound},
		{"owner on a missing team", sf.owner, team(999_999), finding.ErrNotFound},
		{"lead on a missing team", sf.lead, team(999_999), finding.ErrNotFound},
		{"auditor on a team", sf.auditor, team(sf.teamA), authz.ErrForbidden},
		{"owner on the instance", sf.owner, instance, authz.ErrForbidden},
		{"champion on the instance", sf.champion, instance, authz.ErrForbidden},
	} {
		if _, err := sf.svc.CreateSavedFilter(as(ctx, tc.user), tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.want)
		}
	}
	var ve *finding.ValidationError
	if _, err := sf.svc.CreateSavedFilter(as(ctx, sf.lead), finding.SavedFilterInput{Name: "x", Scope: finding.FilterTeam}); !errors.As(err, &ve) || ve.Field != "team_id" {
		t.Errorf("team filter without team: %v", err)
	}
	if _, err := sf.svc.CreateSavedFilter(as(ctx, sf.lead), finding.SavedFilterInput{Name: "x", TeamID: sf.teamA}); !errors.As(err, &ve) || ve.Field != "team_id" {
		t.Errorf("personal filter with team: %v", err)
	}

	// Champion publishes, another holder changes it, a member cannot.
	f := sf.create(t, sf.champion, team(sf.teamA))
	sf.now = sf.now.Add(time.Minute)
	changed, err := sf.svc.UpdateSavedFilter(as(ctx, sf.owner), f.ID, finding.SavedFilterInput{Name: "T2", Query: "severity=high"})
	if err != nil || changed.Scope != finding.FilterTeam || changed.UpdatedBy == nil || changed.UpdatedBy.ID != sf.owner || changed.CreatedBy.ID != sf.champion {
		t.Errorf("update by another publisher = %+v, %v", changed, err)
	}
	if _, err := sf.svc.UpdateSavedFilter(as(ctx, sf.member), f.ID, finding.SavedFilterInput{Name: "x"}); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("update by a member: %v", err)
	}
	if err := sf.svc.DeleteSavedFilter(as(ctx, sf.ownerB), f.ID); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("delete by another team: %v", err)
	}
	// Names per scope: the same name in personal, team and instance scopes.
	sf.create(t, sf.lead, finding.SavedFilterInput{Name: "T2"})
	sf.create(t, sf.lead, finding.SavedFilterInput{Name: "T2", Scope: finding.FilterInstance})
	sf.create(t, sf.ownerB, finding.SavedFilterInput{Name: "T2", Scope: finding.FilterTeam, TeamID: sf.teamB})
	var ce *finding.SavedFilterConflictError
	if _, err := sf.svc.CreateSavedFilter(as(ctx, sf.globalAnalyst), finding.SavedFilterInput{Name: "T2", Scope: finding.FilterTeam, TeamID: sf.teamA}); !errors.As(err, &ce) || ce.Reason != finding.ReasonNameTaken {
		t.Errorf("duplicate team name: %v", err)
	}

	// Instance filters: changed by any global publisher, read-only for the others.
	i := sf.create(t, sf.lead, instance)
	if _, err := sf.svc.UpdateSavedFilter(as(ctx, sf.globalAnalyst), i.ID, finding.SavedFilterInput{Name: "I2"}); err != nil {
		t.Errorf("global analyst changes an instance filter: %v", err)
	}
	if err := sf.svc.DeleteSavedFilter(as(ctx, sf.owner), i.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("owner deletes an instance filter: %v", err)
	}
	if err := sf.svc.DeleteSavedFilter(as(ctx, sf.lead), i.ID); err != nil {
		t.Error(err)
	}

	// Audited: shared changes only.
	rows, err := sf.db.QueryContext(ctx, "SELECT action, target_id, JSON_UNQUOTE(JSON_EXTRACT(details, '$.scope')) FROM audit_events WHERE action LIKE 'saved_filter.%' ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var a, id, scope string
		if err := rows.Scan(&a, &id, &scope); err != nil {
			t.Fatal(err)
		}
		got = append(got, a+"/"+scope)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"saved_filter.publish/team", "saved_filter.update/team", "saved_filter.publish/instance",
		"saved_filter.publish/team", "saved_filter.publish/instance", "saved_filter.update/instance", "saved_filter.delete/instance",
	}
	if !slices.Equal(got, want) {
		t.Errorf("audit = %q, want %q", got, want)
	}
}

func TestSharedFilterLimitsAndTeamDeletion(t *testing.T) {
	t.Parallel()
	sf := newSharedFilterFixture(t)
	for i := range finding.MaxTeamFilters {
		sf.create(t, sf.ownerB, finding.SavedFilterInput{Name: fmt.Sprintf("f%02d", i), Scope: finding.FilterTeam, TeamID: sf.teamB})
	}
	var ce *finding.SavedFilterConflictError
	if _, err := sf.svc.CreateSavedFilter(as(t.Context(), sf.ownerB), finding.SavedFilterInput{Name: "more", Scope: finding.FilterTeam, TeamID: sf.teamB}); !errors.As(err, &ce) || ce.Reason != finding.ReasonTooManyFilters {
		t.Errorf("over the team limit: %v", err)
	}
	// Personal filters of the same person do not count against the team.
	sf.create(t, sf.ownerB, finding.SavedFilterInput{Name: "personal"})

	if err := sf.cat.DeleteTeam(t.Context(), sf.teamB); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := sf.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM saved_filters WHERE scope = 'team'").Scan(&n); err != nil || n != 0 {
		t.Errorf("team filters after deleting the team: %d, %v", n, err)
	}
}
