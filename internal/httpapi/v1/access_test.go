package v1

import (
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/user"
)

func TestAccessError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		err          error
		wantStatus   int
		wantLocation string
		wantReason   string
	}{
		{"not found", access.ErrNotFound, http.StatusNotFound, "", ""},
		{"forbidden", authz.ErrForbidden, http.StatusForbidden, "", ""},
		{"unauthenticated", authz.ErrUnauthenticated, http.StatusUnauthorized, "", ""},
		{"validation", &access.ValidationError{Field: "scope_id", Reason: "unknown team"}, http.StatusUnprocessableEntity, "body.scope_id", "invalid"},
		{"user validation", &user.ValidationError{Field: "email", Reason: "bad"}, http.StatusUnprocessableEntity, "body.email", "invalid"},
		{"password policy", &auth.PasswordPolicyError{Reason: "too_short", MinLength: 12}, http.StatusUnprocessableEntity, "body.password", "too_short"},
		{"conflict with field", &access.ConflictError{Reason: access.ReasonEmailTaken, Field: "email"}, http.StatusConflict, "body.email", access.ReasonEmailTaken},
		{"conflict", &access.ConflictError{Reason: access.ReasonLastAdmin}, http.StatusConflict, "", access.ReasonLastAdmin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var se huma.StatusError
			if !errors.As(accessError(tt.err), &se) || se.GetStatus() != tt.wantStatus {
				t.Fatalf("accessError(%v) = %v, want status %d", tt.err, se, tt.wantStatus)
			}
			if tt.wantReason == "" {
				return
			}
			model, ok := se.(*huma.ErrorModel)
			if !ok || len(model.Errors) != 1 {
				t.Fatalf("error model = %+v", se)
			}
			d := model.Errors[0]
			value, _ := d.Value.(map[string]any)
			if d.Location != tt.wantLocation || value["reason"] != tt.wantReason {
				t.Errorf("detail = %+v, want location %q and reason %q", d, tt.wantLocation, tt.wantReason)
			}
		})
	}

	other := errors.New("database down")
	if got := accessError(other); !errors.Is(got, other) {
		t.Errorf("unexpected errors must pass through unchanged, got %v", got)
	}
}

func TestAccessConflictMessagesComplete(t *testing.T) {
	t.Parallel()
	for _, r := range []string{
		access.ReasonUsernameTaken, access.ReasonEmailTaken, access.ReasonAssignmentExists,
		access.ReasonLastAdmin, access.ReasonSelf, access.ReasonScopeArchived, access.ReasonTokenNameTaken,
	} {
		if accessConflictMessages[r] == "" {
			t.Errorf("no message for conflict reason %q", r)
		}
	}
}

// Struct tags cannot refer to the authz lists, so the enums are repeated in the
// API types; this test keeps both in sync.
func TestEnumTagsMatchAuthz(t *testing.T) {
	t.Parallel()
	roles := names(authz.Roles)
	scopes := names(authz.ScopeTypes)
	perms := names(authz.Permissions)

	tests := []struct {
		typ   any
		field string
		want  []string
	}{
		{RoleInfo{}, "Role", roles},
		{RoleInfo{}, "AssignedWith", perms},
		{RoleInfo{}, "Scopes", scopes},
		{RoleInfo{}, "Permissions", perms},
		{RoleAssignment{}, "Role", roles},
		{RoleAssignment{}, "ScopeType", scopes},
		{CreateRoleAssignmentInput{}.Body, "Role", roles},
		{CreateRoleAssignmentInput{}.Body, "ScopeType", scopes},
		{Grant{}, "Permission", perms},
		{Grant{}, "ScopeType", scopes},
		{AuditEventListInput{}, "Category", audit.Categories},
		{AuditEventListInput{}, "Outcome", names(audit.Outcomes)},
		{AuditEvent{}, "Outcome", names(audit.Outcomes)},
	}
	for _, tt := range tests {
		typ := reflect.TypeOf(tt.typ)
		f, ok := typ.FieldByName(tt.field)
		if !ok {
			t.Fatalf("%s has no field %s", typ, tt.field)
		}
		if got := strings.Split(f.Tag.Get("enum"), ","); !slices.Equal(got, tt.want) {
			t.Errorf("%s.%s enum = %v, want %v", typ, tt.field, got, tt.want)
		}
	}
}

func names[T ~string](values []T) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return out
}
