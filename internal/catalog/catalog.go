// Package catalog manages the core model: teams own products, products consist of
// typed assets (the concrete scan targets), and versioned assets have versions
// (branches, tags, releases).
//
// Teams, products and assets can be archived (read-only, hidden from lists by
// default, restorable) and can only be deleted when they are empty. Every change is
// authorized through internal/authz and recorded in the audit log in the same
// transaction.
package catalog

import (
	"errors"
	"slices"
	"time"
)

// ErrNotFound is returned for objects that do not exist or that the caller may not see.
var ErrNotFound = errors.New("catalog: not found")

// ErrBusy is returned when assets of the same product are being created by others
// for longer than the catalog waits; the request may be repeated.
var ErrBusy = errors.New("catalog: busy, try again")

// Conflict reasons, part of the API contract (the web UI translates them).
const (
	// ReasonSlugTaken: another team or product already uses the slug.
	ReasonSlugTaken = "slug_taken"
	// ReasonNameTaken: another team, or another product of the same team, already uses the name.
	ReasonNameTaken = "name_taken"
	// ReasonIdentityTaken: the product already has an asset of this type with the same identity.
	ReasonIdentityTaken = "identity_taken"
	// ReasonVersionExists: the asset already has a version with this name.
	ReasonVersionExists = "version_exists"
	// ReasonArchived: the object is archived and therefore read-only.
	ReasonArchived = "archived"
	// ReasonParentArchived: an ancestor (team, product or asset) is archived.
	ReasonParentArchived = "parent_archived"
	// ReasonNotEmpty: the object still has children and cannot be deleted.
	ReasonNotEmpty = "not_empty"
	// ReasonDefaultVersion: the operation is not allowed on the default version of an asset.
	ReasonDefaultVersion = "default_version"
	// ReasonNotVersioned: the asset type has a single implicit version.
	ReasonNotVersioned = "not_versioned"
	// ReasonInactiveVersion: an end-of-life or archived version cannot become the default.
	ReasonInactiveVersion = "inactive_version"
	// ReasonAssetNotFound: an import names an asset that does not exist, and the
	// product does not allow imports to create assets.
	ReasonAssetNotFound = "asset_not_found"
	// ReasonLimitReached: the product has catalog.max_assets_per_product assets, or
	// the asset catalog.max_active_versions_per_asset versions that are not
	// archived.
	ReasonLimitReached = "limit_reached"
	// ReasonTooManyTags: the instance has MaxTags tags.
	ReasonTooManyTags = "too_many_tags"
	// ReasonTagInRiskPolicy: the risk policy weighs the tag; remove it from
	// the policy first.
	ReasonTagInRiskPolicy = "tag_in_risk_policy"
)

// ConflictError reports an operation that is not possible in the current state.
type ConflictError struct {
	Reason string
	// Field is the input field that caused the conflict, if any.
	Field string
}

func (e *ConflictError) Error() string {
	if e.Field != "" {
		return "catalog: conflict on " + e.Field + ": " + e.Reason
	}
	return "catalog: conflict: " + e.Reason
}

// ValidationError reports an invalid input value.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return "catalog: invalid " + e.Field + ": " + e.Reason
}

// Criticality is the business criticality of a product or asset.
type Criticality string

// Criticalities. CriticalityInherit is only valid for assets.
const (
	CriticalityInherit  Criticality = "inherit"
	CriticalityCritical Criticality = "critical"
	CriticalityHigh     Criticality = "high"
	CriticalityMedium   Criticality = "medium"
	CriticalityLow      Criticality = "low"
)

// ProductCriticalities are the criticalities a product can have.
var ProductCriticalities = []Criticality{CriticalityCritical, CriticalityHigh, CriticalityMedium, CriticalityLow}

// AssetCriticalities are the criticalities an asset can have.
var AssetCriticalities = append([]Criticality{CriticalityInherit}, ProductCriticalities...)

// AssetType is the kind of scan target.
type AssetType string

// Asset types.
const (
	AssetRepository        AssetType = "repository"
	AssetContainerImage    AssetType = "container_image"
	AssetWebApplication    AssetType = "web_application"
	AssetHost              AssetType = "host"
	AssetCloudAccount      AssetType = "cloud_account"
	AssetKubernetesCluster AssetType = "kubernetes_cluster"
	AssetPackage           AssetType = "package"
	AssetOther             AssetType = "other"
)

// AssetTypes lists all asset types.
var AssetTypes = []AssetType{
	AssetRepository, AssetContainerImage, AssetWebApplication, AssetHost,
	AssetCloudAccount, AssetKubernetesCluster, AssetPackage, AssetOther,
}

// Versioned reports whether assets of type t can have several versions. Other
// types have a single implicit version (ImplicitVersionName).
func (t AssetType) Versioned() bool {
	switch t {
	case AssetRepository, AssetContainerImage, AssetPackage, AssetOther:
		return true
	default:
		return false
	}
}

// Environment is the deployment stage of an asset.
type Environment string

// Environments. EnvironmentNone is for assets that are not deployed (e.g. repositories).
const (
	EnvironmentProduction  Environment = "production"
	EnvironmentStaging     Environment = "staging"
	EnvironmentDevelopment Environment = "development"
	EnvironmentTest        Environment = "test"
	EnvironmentNone        Environment = "none"
)

// Environments lists all environments.
var Environments = []Environment{EnvironmentProduction, EnvironmentStaging, EnvironmentDevelopment, EnvironmentTest, EnvironmentNone}

// Exposure is how reachable an asset is.
type Exposure string

// Exposures.
const (
	ExposureInternetFacing Exposure = "internet_facing"
	ExposureInternal       Exposure = "internal"
	ExposureIsolated       Exposure = "isolated"
	ExposureUnknown        Exposure = "unknown"
)

// Exposures lists all exposures.
var Exposures = []Exposure{ExposureInternetFacing, ExposureInternal, ExposureIsolated, ExposureUnknown}

// VersionKind distinguishes branches from releases.
type VersionKind string

// Version kinds.
const (
	VersionBranch  VersionKind = "branch"
	VersionRelease VersionKind = "release"
)

// VersionKinds lists all version kinds.
var VersionKinds = []VersionKind{VersionBranch, VersionRelease}

// VersionState is the lifecycle state of a version.
type VersionState string

// Version states.
const (
	VersionActive     VersionState = "active"
	VersionMaintained VersionState = "maintained"
	VersionEndOfLife  VersionState = "end_of_life"
	VersionArchived   VersionState = "archived"
)

// VersionStates lists all version states.
var VersionStates = []VersionState{VersionActive, VersionMaintained, VersionEndOfLife, VersionArchived}

// Counted reports whether findings of versions in state s count in dashboards and SLAs.
func (s VersionState) Counted() bool {
	return s == VersionActive || s == VersionMaintained
}

// ImplicitVersionName is the name of the single version of non-versioned assets.
const ImplicitVersionName = "current"

// TeamRef is a short reference to the team that owns an object.
type TeamRef struct {
	ID       int64
	Slug     string
	Name     string
	Archived bool
}

// Team is a development team; it owns products.
type Team struct {
	ID          int64
	Slug        string
	Name        string
	Description string
	ArchivedAt  time.Time // zero if not archived
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Archived reports whether the team is archived.
func (t Team) Archived() bool { return !t.ArchivedAt.IsZero() }

// ProductRef is a short reference to the product an asset belongs to.
type ProductRef struct {
	ID          int64
	Slug        string
	Name        string
	Criticality Criticality
	Archived    bool
}

// Product is a business application or service, the unit of SLA and policy.
type Product struct {
	ID          int64
	Team        TeamRef
	Slug        string
	Name        string
	Description string
	Criticality Criticality
	// AutoCreateAssets allows imports to create assets in the product.
	AutoCreateAssets bool
	// ReportQuota overrides the instance's quota of stored reports (bytes); 0 means
	// the instance default.
	ReportQuota int64
	// Archiving overrides the instance's thresholds of automatic version archiving;
	// nil fields use the instance setting.
	Archiving ProductArchiving
	// Storage is the report storage of the product; only GetProduct and UpdateProduct
	// compute it.
	Storage *ReportStorage
	// Tags are the product's tags, ordered by name; nil where the product
	// was read without them (imports).
	Tags       []string
	ArchivedAt time.Time // zero if not archived
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ReportStorage is the use of a product's report quota.
type ReportStorage struct {
	// Used is what the product keeps in storage: Reports (as uploaded) and
	// Attachments.
	Used, Reports, Attachments int64
	// Quota is the effective quota: the product's override or the instance default;
	// 0 means unlimited (only without configuration, in tests).
	Quota int64
}

// EffectiveReportQuota returns the product's quota of stored reports: its override
// or def.
func (p Product) EffectiveReportQuota(def int64) int64 {
	if p.ReportQuota > 0 {
		return p.ReportQuota
	}
	return def
}

// Archived reports whether the product is archived.
func (p Product) Archived() bool { return !p.ArchivedAt.IsZero() }

// EffectivelyArchived reports whether the product or its team is archived.
func (p Product) EffectivelyArchived() bool { return p.Archived() || p.Team.Archived }

// VersionRef is a short reference to a version.
type VersionRef struct {
	ID   int64
	Name string
}

// Asset is a concrete, typed scan target of a product.
type Asset struct {
	ID      int64
	Team    TeamRef
	Product ProductRef
	Type    AssetType
	Name    string
	// IdentityKey is the normalized identity of the scan target (see NormalizeIdentity).
	IdentityKey    string
	Environment    Environment
	Exposure       Exposure
	Criticality    Criticality
	DefaultVersion VersionRef
	// Tags are the asset's own tags and ProductTags its product's, both ordered by
	// name; the effective tags are both together.
	Tags, ProductTags []string
	ArchivedAt        time.Time // zero if not archived
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// EffectiveTags returns the asset's own and its product's tags, ordered by name.
func (a Asset) EffectiveTags() []string {
	out := append(slices.Clone(a.Tags), a.ProductTags...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Archived reports whether the asset is archived.
func (a Asset) Archived() bool { return !a.ArchivedAt.IsZero() }

// EffectivelyArchived reports whether the asset, its product or its team is archived.
func (a Asset) EffectivelyArchived() bool {
	return a.Archived() || a.Product.Archived || a.Team.Archived
}

// EffectiveCriticality resolves CriticalityInherit to the product's criticality.
func (a Asset) EffectiveCriticality() Criticality {
	if a.Criticality == CriticalityInherit {
		return a.Product.Criticality
	}
	return a.Criticality
}

// Version is a branch, tag or release of an asset.
type Version struct {
	ID        int64
	AssetID   int64
	Name      string
	Kind      VersionKind
	State     VersionState
	IsDefault bool
	// LastScanAt is the upload time of the version's newest scan; zero if it was
	// never scanned.
	LastScanAt time.Time
	// ArchivedAutomatically: the version was archived because it was stale, and its
	// state has not changed since.
	ArchivedAutomatically bool
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

// oneOf validates that v is one of allowed.
func oneOf[T ~string](field string, v T, allowed []T) error {
	if slices.Contains(allowed, v) {
		return nil
	}
	return &ValidationError{Field: field, Reason: "unknown value " + quote(string(v))}
}

func quote(s string) string {
	const maxQuoted = 40
	r := []rune(s)
	if len(r) > maxQuoted {
		s = string(r[:maxQuoted]) + "…"
	}
	return `"` + s + `"`
}
