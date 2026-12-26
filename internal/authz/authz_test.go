package authz_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// source serves fixed assignments and counts how often it is asked.
type source struct {
	as    map[int64][]authz.Assignment
	calls int
	err   error
}

func (s *source) AssignmentsOf(_ context.Context, userID int64) ([]authz.Assignment, error) {
	s.calls++
	return s.as[userID], s.err
}

func caller(ctx context.Context, userID int64) context.Context {
	return auth.WithPrincipal(ctx, auth.Principal{UserID: userID, Username: "u"})
}

// Team 1 has products 10 and 11; team 2 has product 20.
var (
	team1    = authz.Team(1)
	team2    = authz.Team(2)
	product1 = authz.Product(1, 10)
	product2 = authz.Product(1, 11)
	product3 = authz.Product(2, 20)
)

func TestRBACAuthorize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		as    []authz.Assignment
		perm  authz.Permission
		res   authz.Resource
		allow bool
	}{
		{"no assignments", nil, authz.CatalogView, team1, false},

		{"global role, global resource", []authz.Assignment{{Role: authz.RoleSecurityLead, Scope: authz.GlobalScope}}, authz.TeamCreate, authz.Global, true},
		{"global role, any product", []authz.Assignment{{Role: authz.RoleSecurityLead, Scope: authz.GlobalScope}}, authz.CatalogManage, product3, true},
		{"role lacks permission", []authz.Assignment{{Role: authz.RoleSecurityAuditor, Scope: authz.GlobalScope}}, authz.CatalogManage, product1, false},
		{"instance admin sees but does not manage the catalog", []authz.Assignment{{Role: authz.RoleInstanceAdmin, Scope: authz.GlobalScope}}, authz.CatalogManage, product1, false},
		{"instance admin views the catalog", []authz.Assignment{{Role: authz.RoleInstanceAdmin, Scope: authz.GlobalScope}}, authz.CatalogView, product1, true},

		{"team role, own team", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.CatalogManage, team1, true},
		{"team role, product of own team", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.CatalogManage, product2, true},
		{"team role, other team", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.CatalogView, product3, false},
		{"team role, global resource", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.CatalogView, authz.Global, false},
		{"team owner cannot manage the team itself", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.TeamManage, team1, false},

		{"product role, own product", []authz.Assignment{{Role: authz.RoleSecurityAnalyst, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.CatalogManage, product1, true},
		{"product role, sibling product", []authz.Assignment{{Role: authz.RoleSecurityAnalyst, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.CatalogView, product2, false},
		{"product role views the owning team", []authz.Assignment{{Role: authz.RoleTeamViewer, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.CatalogView, team1, true},
		{"product role cannot manage the owning team", []authz.Assignment{{Role: authz.RoleSecurityAnalyst, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.CatalogManage, team1, false},
		{"product role cannot see other teams", []authz.Assignment{{Role: authz.RoleTeamViewer, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.CatalogView, team2, false},
		{"product role does not see team members", []authz.Assignment{{Role: authz.RoleTeamViewer, Scope: authz.ProductScope(10), ProductTeamID: 1}}, authz.RoleView, team1, false},

		{"unscoped permission from a team role", []authz.Assignment{{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)}}, authz.UserView, authz.Global, true},
		{"unscoped permission not in role", []authz.Assignment{{Role: authz.RoleTeamMember, Scope: authz.TeamScope(1)}}, authz.UserView, authz.Global, false},

		{
			"union of assignments",
			[]authz.Assignment{
				{Role: authz.RoleTeamViewer, Scope: authz.TeamScope(1)},
				{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(2)},
			},
			authz.CatalogManage, product3, true,
		},
		{
			"union does not mix role and scope",
			[]authz.Assignment{
				{Role: authz.RoleTeamViewer, Scope: authz.TeamScope(1)},
				{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(2)},
			},
			authz.CatalogManage, product1, false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := authz.NewRBAC(&source{as: map[int64][]authz.Assignment{7: tt.as}})
			err := p.Authorize(caller(t.Context(), 7), tt.perm, tt.res)
			switch {
			case tt.allow && err != nil:
				t.Errorf("Authorize(%s, %+v) = %v, want nil", tt.perm, tt.res, err)
			case !tt.allow && !errors.Is(err, authz.ErrForbidden):
				t.Errorf("Authorize(%s, %+v) = %v, want ErrForbidden", tt.perm, tt.res, err)
			}
		})
	}
}

func TestRBACUnauthenticated(t *testing.T) {
	t.Parallel()
	p := authz.NewRBAC(&source{})
	if err := p.Authorize(t.Context(), authz.CatalogView, authz.Global); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("Authorize() = %v, want ErrUnauthenticated", err)
	}
	if _, err := p.Scope(t.Context(), authz.CatalogView); !errors.Is(err, authz.ErrUnauthenticated) {
		t.Errorf("Scope() = %v, want ErrUnauthenticated", err)
	}
}

func TestRBACSourceError(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	p := authz.NewRBAC(&source{err: boom})
	if err := p.Authorize(caller(t.Context(), 1), authz.CatalogView, authz.Global); !errors.Is(err, boom) {
		t.Errorf("Authorize() = %v, want the source error (fail closed)", err)
	}
}

func TestRBACScope(t *testing.T) {
	t.Parallel()
	src := &source{as: map[int64][]authz.Assignment{
		1: {{Role: authz.RoleSecurityAuditor, Scope: authz.GlobalScope}},
		2: {
			{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(2)},
			{Role: authz.RoleTeamMember, Scope: authz.TeamScope(1)},
			{Role: authz.RoleTeamViewer, Scope: authz.TeamScope(2)},
			{Role: authz.RoleTeamViewer, Scope: authz.ProductScope(20), ProductTeamID: 2},
		},
	}}
	p := authz.NewRBAC(src)

	f, err := p.Scope(caller(t.Context(), 1), authz.CatalogView)
	if err != nil || !f.All {
		t.Errorf("Scope(global auditor) = %+v, %v, want All", f, err)
	}
	if f, _ := p.Scope(caller(t.Context(), 1), authz.CatalogManage); !f.Empty() {
		t.Errorf("Scope(auditor, manage) = %+v, want empty", f)
	}

	f, _ = p.Scope(caller(t.Context(), 2), authz.CatalogView)
	if f.All || !slices.Equal(f.TeamIDs, []int64{1, 2}) || !slices.Equal(f.ProductIDs, []int64{20}) {
		t.Errorf("Scope(team roles, view) = %+v, want teams [1 2], products [20]", f)
	}
	f, _ = p.Scope(caller(t.Context(), 2), authz.CatalogManage)
	if f.All || !slices.Equal(f.TeamIDs, []int64{2}) || len(f.ProductIDs) != 0 {
		t.Errorf("Scope(team roles, manage) = %+v, want team [2]", f)
	}
	if f, _ := p.Scope(caller(t.Context(), 2), authz.UserView); !f.All {
		t.Errorf("Scope(team owner, user.view) = %+v, want All (unscoped)", f)
	}
	if f, _ := p.Scope(caller(t.Context(), 3), authz.CatalogView); !f.Empty() {
		t.Errorf("Scope(no assignments) = %+v, want empty", f)
	}
}

func TestCache(t *testing.T) {
	t.Parallel()
	src := &source{as: map[int64][]authz.Assignment{1: {{Role: authz.RoleSecurityLead, Scope: authz.GlobalScope}}}}
	p := authz.NewRBAC(src)

	ctx := authz.WithCache(caller(t.Context(), 1))
	for range 3 {
		if err := p.Authorize(ctx, authz.CatalogView, team1); err != nil {
			t.Fatal(err)
		}
	}
	if src.calls != 1 {
		t.Errorf("source asked %d times within one request, want 1", src.calls)
	}

	// Without the cache every decision reads the current assignments.
	for range 2 {
		_ = p.Authorize(caller(t.Context(), 1), authz.CatalogView, team1)
	}
	if src.calls != 3 {
		t.Errorf("source asked %d times, want 3", src.calls)
	}
}

func TestGrants(t *testing.T) {
	t.Parallel()
	got := authz.Grants([]authz.Assignment{
		{Role: authz.RoleTeamOwner, Scope: authz.TeamScope(1)},
		{Role: authz.RoleTeamMember, Scope: authz.TeamScope(1)},
		{Role: authz.RoleSecurityAuditor, Scope: authz.GlobalScope},
	})
	want := []authz.Grant{
		{Permission: authz.CatalogView, Scope: authz.GlobalScope},
		{Permission: authz.CatalogManage, Scope: authz.TeamScope(1)},
		{Permission: authz.UserView, Scope: authz.GlobalScope},
		{Permission: authz.RoleView, Scope: authz.GlobalScope},
		{Permission: authz.RoleAssignTeam, Scope: authz.TeamScope(1)},
		{Permission: authz.ServiceAccountManage, Scope: authz.TeamScope(1)},
		{Permission: authz.AuditView, Scope: authz.GlobalScope},
		{Permission: authz.ScanImport, Scope: authz.TeamScope(1)},
		{Permission: authz.ScanView, Scope: authz.GlobalScope},
		{Permission: authz.ScanReportRead, Scope: authz.GlobalScope},
		{Permission: authz.ScanReportReadSensitive, Scope: authz.GlobalScope},
		{Permission: authz.FindingView, Scope: authz.GlobalScope},
		{Permission: authz.FindingTriagePropose, Scope: authz.TeamScope(1)},
		{Permission: authz.FindingAssign, Scope: authz.TeamScope(1)},
		{Permission: authz.FindingComment, Scope: authz.TeamScope(1)},
		{Permission: authz.SavedFilterPublish, Scope: authz.TeamScope(1)},
		{Permission: authz.FindingExport, Scope: authz.GlobalScope},
		{Permission: authz.FindingTicket, Scope: authz.TeamScope(1)},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Grants() =\n%+v\nwant\n%+v", got, want)
	}
	if g := authz.Grants(nil); len(g) != 0 {
		t.Errorf("Grants(nil) = %+v, want none", g)
	}
}

func TestRoleDefinitions(t *testing.T) {
	t.Parallel()
	for _, r := range authz.Roles {
		if !r.Valid() || len(r.Scopes()) == 0 || len(r.Permissions()) == 0 || r.AssignPermission() == "" {
			t.Errorf("role %s is incompletely defined", r)
		}
		if !r.Has(authz.CatalogView) {
			t.Errorf("role %s cannot see the catalog", r)
		}
	}
	if authz.Role("root").Valid() {
		t.Error("unknown role reported as valid")
	}
	// Platform roles are global only; team owners are team-scoped.
	if authz.RoleInstanceAdmin.AllowsScope(authz.ScopeTeam) || authz.RoleTeamOwner.AllowsScope(authz.ScopeProduct) {
		t.Error("unexpected scope allowed")
	}
	// The export lists findings where the caller holds finding.export: it
	// must never reach beyond what the same assignment shows.
	for _, r := range authz.Roles {
		if r.Has(authz.FindingExport) && !r.Has(authz.FindingView) {
			t.Errorf("role %s exports findings it cannot view", r)
		}
		// System settings are the Instance Admin's alone.
		if r.Has(authz.SettingsManage) != (r == authz.RoleInstanceAdmin) {
			t.Errorf("role %s: settings.manage = %v", r, r.Has(authz.SettingsManage))
		}
		if r.Machine() && r.Has(authz.FindingExport) {
			t.Errorf("machine role %s exports findings; pipelines read the list", r)
		}
	}
	// Nobody below instance_admin can hand out the platform roles.
	for _, r := range authz.Roles {
		if r != authz.RoleInstanceAdmin && r.Has(authz.RoleAssignPlatform) {
			t.Errorf("role %s can assign platform roles", r)
		}
	}
}

// TestMachineRoles guards the separation between people and service accounts:
// machine roles never administer access, so a stolen API token cannot
// be used to widen access, and they are assigned by whoever manages service accounts.
func TestMachineRoles(t *testing.T) {
	t.Parallel()
	administrative := []authz.Permission{
		authz.TeamCreate, authz.TeamManage, authz.UserView, authz.UserManage, authz.RoleView,
		authz.RoleAssignPlatform, authz.RoleAssignSecurity, authz.RoleAssignTeam,
		authz.ServiceAccountManage, authz.AuditView,
	}
	machine := 0
	for _, r := range authz.Roles {
		if !r.Machine() {
			if r.AssignPermission() == authz.ServiceAccountManage {
				t.Errorf("human role %s is assigned with service_account.manage", r)
			}
			continue
		}
		machine++
		if r.AssignPermission() != authz.ServiceAccountManage {
			t.Errorf("machine role %s is assigned with %s", r, r.AssignPermission())
		}
		for _, p := range administrative {
			if r.Has(p) {
				t.Errorf("machine role %s has administrative permission %s", r, p)
			}
		}
	}
	if machine == 0 {
		t.Error("no machine roles defined")
	}
	if !authz.RoleTeamOwner.Has(authz.ServiceAccountManage) || !authz.RoleInstanceAdmin.Has(authz.ServiceAccountManage) {
		t.Error("team owners and instance administrators must manage service accounts")
	}
}

// TestScanPermissions guards the scan permission rules.
func TestScanPermissions(t *testing.T) {
	t.Parallel()
	for _, r := range authz.Roles {
		if r.Has(authz.ScanImport) && !r.Has(authz.ScanView) {
			t.Errorf("role %s can import scans but not see them", r)
		}
		if r.Has(authz.ScanReportRead) && !r.Has(authz.ScanView) {
			t.Errorf("role %s can download reports but not see scans", r)
		}
		// Every person who sees scans may read their reports, except Team Viewers
		// and Security Testers, often external; pipelines may not.
		readers := !r.Machine() && r != authz.RoleTeamViewer && r != authz.RoleSecurityTester
		if r.Has(authz.ScanView) && r.Has(authz.ScanReportRead) != readers {
			t.Errorf("role %s: scan.report.read = %v, machine = %v", r, r.Has(authz.ScanReportRead), r.Machine())
		}
		// Reports with secrets: the security roles only, never without
		// scan.report.read.
		sensitive := r == authz.RoleSecurityLead || r == authz.RoleSecurityAnalyst || r == authz.RoleSecurityAuditor
		if r.Has(authz.ScanReportReadSensitive) != sensitive {
			t.Errorf("role %s: scan.report.read_sensitive = %v", r, r.Has(authz.ScanReportReadSensitive))
		}
		if r.Has(authz.ScanReportReadSensitive) && !r.Has(authz.ScanReportRead) {
			t.Errorf("role %s reads sensitive reports without scan.report.read", r)
		}
		// Findings follow the scans for people; pipelines read them only with the
		// explicitly granted reader role.
		if !r.Machine() && r.Has(authz.FindingView) != r.Has(authz.ScanView) {
			t.Errorf("role %s: finding.view = %v, scan.view = %v", r, r.Has(authz.FindingView), r.Has(authz.ScanView))
		}
		if r.Machine() && r.Has(authz.FindingView) != (r == authz.RoleServiceAccountReader) {
			t.Errorf("machine role %s: finding.view = %v", r, r.Has(authz.FindingView))
		}
		// Machine roles never triage, assign or comment.
		for _, p := range []authz.Permission{
			authz.FindingTriage, authz.FindingTriageApprove, authz.FindingTriagePropose, authz.FindingAssign, authz.FindingComment,
		} {
			if r.Machine() && r.Has(p) {
				t.Errorf("machine role %s has %s", r, p)
			}
		}
	}
	if authz.RoleInstanceAdmin.Has(authz.ScanView) || authz.RoleInstanceAdmin.Has(authz.FindingView) {
		t.Error("the instance administrator must not see scan results or findings")
	}
	for _, r := range []authz.Role{authz.RoleServiceAccount, authz.RoleServiceAccountReader} {
		if !r.Has(authz.ScanImport) || !r.Has(authz.ScanView) {
			t.Errorf("pipelines (%s) must import scans and poll their status", r)
		}
	}
	if authz.RoleSecurityAuditor.Has(authz.ScanImport) || authz.RoleTeamViewer.Has(authz.ScanImport) {
		t.Error("read-only roles must not import scans")
	}
}

func TestSystem(t *testing.T) {
	t.Parallel()
	var s authz.System
	if err := s.Authorize(t.Context(), authz.UserManage, authz.Global); err != nil {
		t.Errorf("System.Authorize() = %v", err)
	}
	if f, _ := s.Scope(t.Context(), authz.CatalogView); !f.All {
		t.Errorf("System.Scope() = %+v", f)
	}
}

func TestFilterEmpty(t *testing.T) {
	t.Parallel()
	tests := []struct {
		f    authz.Filter
		want bool
	}{
		{authz.Filter{}, true},
		{authz.Filter{All: true}, false},
		{authz.Filter{TeamIDs: []int64{1}}, false},
		{authz.Filter{ProductIDs: []int64{1}}, false},
	}
	for _, tt := range tests {
		if got := tt.f.Empty(); got != tt.want {
			t.Errorf("%+v.Empty() = %v, want %v", tt.f, got, tt.want)
		}
	}
}

// TestTriagePermissions guards the triage and approval permissions.
func TestTriagePermissions(t *testing.T) {
	t.Parallel()
	security := []authz.Role{authz.RoleSecurityLead, authz.RoleSecurityAnalyst}
	team := []authz.Role{authz.RoleSecurityChampion, authz.RoleTeamOwner, authz.RoleTeamMember}
	writers := append(slices.Clone(security), team...)
	want := map[authz.Permission][]authz.Role{
		authz.FindingTriage:        security,
		authz.FindingTriageApprove: {authz.RoleSecurityChampion},
		authz.FindingTriagePropose: team,
		authz.FindingAssign:        writers,
		// Security Testers comment on what they test.
		authz.FindingComment:     append(slices.Clone(writers), authz.RoleSecurityTester),
		authz.TriagePolicyManage: {authz.RoleSecurityLead},
	}
	for _, r := range authz.Roles {
		for p, roles := range want {
			if got, want := r.Has(p), slices.Contains(roles, r); got != want {
				t.Errorf("role %s: %s = %v, want %v", r, p, got, want)
			}
			// Every triage permission needs the findings to be visible.
			if r.Has(p) && !r.Has(authz.FindingView) {
				t.Errorf("role %s has %s without finding.view", r, p)
			}
		}
	}
	// The policy is instance configuration: only global assignments manage it.
	if slices.ContainsFunc(authz.Roles, func(r authz.Role) bool {
		return r.Has(authz.TriagePolicyManage) && !slices.Equal(r.Scopes(), []authz.ScopeType{authz.ScopeGlobal})
	}) {
		t.Error("triage_policy.manage is granted by a role with non-global scopes")
	}
}

// TestSLAPermissions guards the SLA policy permission: the Security Lead
// only, an instance-wide role (roles.md, "Define SLA, approval, license and risk policies").
func TestSLAPermissions(t *testing.T) {
	t.Parallel()
	for _, r := range authz.Roles {
		if got, want := r.Has(authz.SLAPolicyManage), r == authz.RoleSecurityLead; got != want {
			t.Errorf("role %s: sla_policy.manage = %v, want %v", r, got, want)
		}
		if r.Has(authz.SLAPolicyManage) && !slices.Equal(r.Scopes(), []authz.ScopeType{authz.ScopeGlobal}) {
			t.Errorf("sla_policy.manage is granted by %s, a role with non-global scopes", r)
		}
	}
}

// TestPrivilegedRoles pins the roles whose holders must use a second factor under
// the default MFA setting. A new role must be added here deliberately;
// every human role that administers users or reads the audit log or sensitive
// reports must be privileged.
func TestPrivilegedRoles(t *testing.T) {
	t.Parallel()
	want := map[authz.Role]bool{
		authz.RoleInstanceAdmin: true, authz.RoleSecurityLead: true,
		authz.RoleSecurityAnalyst: true, authz.RoleSecurityAuditor: true,
	}
	sensitive := []authz.Permission{authz.UserManage, authz.AuditView, authz.ScanReportReadSensitive}
	for _, r := range authz.Roles {
		if r.Privileged() != want[r] {
			t.Errorf("%s: Privileged() = %v, want %v", r, r.Privileged(), want[r])
		}
		for _, p := range sensitive {
			if r.Has(p) && !r.Machine() && !r.Privileged() {
				t.Errorf("%s has %s but is not privileged", r, p)
			}
		}
	}
	if authz.Privileged([]authz.Assignment{{Role: authz.RoleTeamOwner}, {Role: authz.RoleTeamViewer}}) {
		t.Error("team roles count as privileged")
	}
	if !authz.Privileged([]authz.Assignment{{Role: authz.RoleTeamOwner}, {Role: authz.RoleSecurityAuditor, Scope: authz.ProductScope(3)}}) {
		t.Error("a product-scoped auditor does not count as privileged")
	}
}

// TestRiskPolicyPermissions guards the license policy permission: the
// Security Lead only, an instance-wide role.
func TestRiskPolicyPermissions(t *testing.T) {
	t.Parallel()
	for _, r := range authz.Roles {
		if got, want := r.Has(authz.RiskPolicyManage), r == authz.RoleSecurityLead; got != want {
			t.Errorf("role %s: risk_policy.manage = %v, want %v", r, got, want)
		}
		if r.Has(authz.RiskPolicyManage) && !slices.Equal(r.Scopes(), []authz.ScopeType{authz.ScopeGlobal}) {
			t.Errorf("risk_policy.manage is granted by %s, a role with non-global scopes", r)
		}
	}
}

// TestManualFindingPermissions guards the permissions of manual findings: who enters
// findings, who manages assessments, and that testers never triage or publish.
func TestManualFindingPermissions(t *testing.T) {
	t.Parallel()
	want := map[authz.Permission][]authz.Role{
		authz.FindingCreate: {
			authz.RoleSecurityLead, authz.RoleSecurityAnalyst, authz.RoleSecurityChampion, authz.RoleSecurityTester,
		},
		authz.AssessmentManage: {authz.RoleSecurityLead, authz.RoleSecurityAnalyst},
	}
	for _, r := range authz.Roles {
		for p, roles := range want {
			if got, want := r.Has(p), slices.Contains(roles, r); got != want {
				t.Errorf("role %s: %s = %v, want %v", r, p, got, want)
			}
			if r.Has(p) && !r.Has(authz.FindingView) {
				t.Errorf("role %s has %s without finding.view", r, p)
			}
		}
	}
	tester := authz.RoleSecurityTester
	for _, p := range []authz.Permission{
		authz.FindingTriage, authz.FindingTriageApprove, authz.FindingTriagePropose, authz.FindingAssign,
		authz.AssessmentManage, authz.FindingExport, authz.ScanImport, authz.ScanReportRead,
	} {
		if tester.Has(p) {
			t.Errorf("security_tester has %s", p)
		}
	}
	if tester.AllowsScope(authz.ScopeGlobal) || tester.Privileged() || tester.Machine() {
		t.Errorf("security_tester: scopes %v, privileged %v", tester.Scopes(), tester.Privileged())
	}
}
