package v1

import (
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
)

// catalogBodyLimit bounds the request bodies of the catalog operations.
const catalogBodyLimit = 16 * 1024

// ListParams are the query parameters shared by all catalog lists.
type ListParams struct {
	Q               string `query:"q" maxLength:"128" doc:"Only items whose name contains this text (case-insensitive)"`
	IncludeArchived bool   `query:"include_archived" doc:"Also list archived items and items of archived parents"`
	Limit           int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor          string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// TeamRef is a short reference to a team.
type TeamRef struct {
	ID       int64  `json:"id"`
	Slug     string `json:"slug" example:"payments"`
	Name     string `json:"name" example:"Payments"`
	Archived bool   `json:"archived"`
}

// ProductRef is a short reference to a product.
type ProductRef struct {
	ID          int64  `json:"id"`
	Slug        string `json:"slug" example:"checkout"`
	Name        string `json:"name" example:"Checkout"`
	Criticality string `json:"criticality" enum:"critical,high,medium,low"`
	Archived    bool   `json:"archived"`
}

// ProductSummary identifies a product in scans and findings.
type ProductSummary struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// AssetRef is a short reference to an asset.
type AssetRef struct {
	ID   int64  `json:"id"`
	Type string `json:"type" enum:"repository,container_image,web_application,host,cloud_account,kubernetes_cluster,package,other"`
	Name string `json:"name"`
}

// VersionRef is a short reference to a version.
type VersionRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name" example:"main"`
}

// archivedAt returns nil for "not archived".
func archivedAt(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func teamRef(r catalog.TeamRef) TeamRef {
	return TeamRef{ID: r.ID, Slug: r.Slug, Name: r.Name, Archived: r.Archived}
}

// conflictMessages explain the conflict reasons of the catalog.
var conflictMessages = map[string]string{
	catalog.ReasonSlugTaken:       "The slug is already in use.",
	catalog.ReasonNameTaken:       "The name is already in use.",
	catalog.ReasonIdentityTaken:   "The product already has an asset of this type with the same identifier.",
	catalog.ReasonVersionExists:   "The asset already has a version with this name.",
	catalog.ReasonArchived:        "The object is archived and therefore read-only. Restore it first.",
	catalog.ReasonParentArchived:  "The team, product or asset this object belongs to is archived.",
	catalog.ReasonNotEmpty:        "The object is not empty. Delete or move its contents first.",
	catalog.ReasonDefaultVersion:  "The default version of an asset cannot be deleted, archived or marked end-of-life.",
	catalog.ReasonNotVersioned:    "Assets of this type have a single implicit version.",
	catalog.ReasonInactiveVersion: "An end-of-life or archived version cannot become the default version.",
	catalog.ReasonAssetNotFound:   "The asset does not exist, and the product does not allow imports to create assets.",
	catalog.ReasonTooManyTags:     "The instance has the most tags allowed (500); delete unused tags first.",
	catalog.ReasonTagInRiskPolicy: "The risk policy weighs this tag; remove it from the policy first.",
	catalog.ReasonLimitReached:    "The product has the most assets allowed, or the asset the most versions that are not archived (catalog.max_assets_per_product, catalog.max_active_versions_per_asset).",
}

// queryFields are input fields passed as query parameters rather than in the body.
// Errors about other fields refer to the request body.
var queryFields = map[string]bool{"q": true, "cursor": true, "type": true, "tag": true}

// catalogError translates errors of the catalog service into API problems. The
// reason codes in the error details are part of the API contract.
func catalogError(err error) error {
	var (
		ve *catalog.ValidationError
		ce *catalog.ConflictError
	)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, catalog.ErrNotFound):
		return huma.Error404NotFound("Not found.")
	case errors.Is(err, catalog.ErrBusy):
		return unavailable("Assets of this product are being created by others; try again in a moment.", "busy", 5*time.Second)
	case errors.Is(err, catalog.ErrCriticalityLowered):
		return huma.Error403Forbidden(
			"Lowering a criticality lengthens the deadlines of the open findings; the security team (catalog.manage in the global scope) makes this change.",
			&huma.ErrorDetail{Message: catalog.ReasonCriticalityLowered, Value: map[string]any{"reason": catalog.ReasonCriticalityLowered}},
		)
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return invalid(ve.Field, ve.Reason)
	case errors.As(err, &ce):
		return conflict(conflictMessages, ce.Reason, ce.Field)
	default:
		return err
	}
}

// invalid is the problem for a domain validation error (HTTP 422). The field name
// and the reason code "invalid" are part of the API contract.
func invalid(field, reason string) error {
	return huma.Error422UnprocessableEntity("Invalid input.", &huma.ErrorDetail{
		Location: location(field),
		Message:  reason,
		Value:    map[string]any{"reason": "invalid", "field": field},
	})
}

// conflict is the problem for a conflict with the current state (HTTP 409); the
// reason code is part of the API contract, messages explain the reasons.
func conflict(messages map[string]string, reason, field string) error {
	msg, ok := messages[reason]
	if !ok {
		msg = "The request conflicts with the current state."
	}
	detail := &huma.ErrorDetail{Message: reason, Value: map[string]any{"reason": reason}}
	if field != "" {
		detail.Location = location(field)
	}
	return huma.Error409Conflict(msg, detail)
}

func location(field string) string {
	if queryFields[field] {
		return "query." + field
	}
	return "body." + field
}

// Errors documented for the catalog operations.
var (
	readErrors   = []int{http.StatusNotFound}
	listErrors   = []int{http.StatusUnprocessableEntity}
	createErrors = []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity}
	updateErrors = []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity}
	deleteErrors = []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict}
)

// IDPath is the path parameter of operations on a single object.
type IDPath struct {
	ID int64 `path:"id" minimum:"1" doc:"Object ID"`
}

func registerCatalog(api huma.API, svc *catalog.Service) {
	registerTeams(api, svc)
	registerProducts(api, svc)
	registerAssets(api, svc)
	registerVersions(api, svc)
	registerTags(api, svc)
	registerVersionArchiving(api, svc)
}
