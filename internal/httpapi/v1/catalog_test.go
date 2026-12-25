package v1

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

func TestCatalogError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		err          error
		wantStatus   int
		wantLocation string
		wantReason   string
	}{
		{"not found", fmt.Errorf("wrapped: %w", catalog.ErrNotFound), http.StatusNotFound, "", ""},
		{"forbidden", authz.ErrForbidden, http.StatusForbidden, "", ""},
		{"criticality lowered", fmt.Errorf("wrapped: %w", catalog.ErrCriticalityLowered), http.StatusForbidden, "", catalog.ReasonCriticalityLowered},
		{"unauthenticated", authz.ErrUnauthenticated, http.StatusUnauthorized, "", ""},
		{"validation body", &catalog.ValidationError{Field: "slug", Reason: "bad"}, http.StatusUnprocessableEntity, "body.slug", "invalid"},
		{"validation query", &catalog.ValidationError{Field: "cursor", Reason: "bad"}, http.StatusUnprocessableEntity, "query.cursor", "invalid"},
		{"conflict with field", &catalog.ConflictError{Reason: catalog.ReasonSlugTaken, Field: "slug"}, http.StatusConflict, "body.slug", catalog.ReasonSlugTaken},
		{"conflict", &catalog.ConflictError{Reason: catalog.ReasonNotEmpty}, http.StatusConflict, "", catalog.ReasonNotEmpty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var se huma.StatusError
			if !errors.As(catalogError(tt.err), &se) || se.GetStatus() != tt.wantStatus {
				t.Fatalf("catalogError(%v) = %v, want status %d", tt.err, se, tt.wantStatus)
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
	if got := catalogError(other); !errors.Is(got, other) {
		t.Errorf("unexpected errors must pass through unchanged, got %v", got)
	}
	if catalogError(nil) != nil {
		t.Error("catalogError(nil) != nil")
	}
}

// Every conflict reason must have a human-readable message.
func TestConflictMessagesComplete(t *testing.T) {
	t.Parallel()
	for _, r := range []string{
		catalog.ReasonSlugTaken, catalog.ReasonNameTaken, catalog.ReasonIdentityTaken, catalog.ReasonVersionExists,
		catalog.ReasonArchived, catalog.ReasonParentArchived, catalog.ReasonNotEmpty, catalog.ReasonDefaultVersion,
		catalog.ReasonNotVersioned, catalog.ReasonInactiveVersion,
	} {
		if conflictMessages[r] == "" {
			t.Errorf("no message for conflict reason %q", r)
		}
	}
}
