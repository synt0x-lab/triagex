// Package component keeps the components of versions that SBOMs list:
// the instance-wide catalog of packages, the components of each version per scan
// scope, written by the import of a scan, and the component view, which answers
// "which versions of my products contain this package".
package component

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// ErrNotFound is returned for components that do not exist or that no version the
// caller may see contains.
var ErrNotFound = errors.New("component: not found")

// ErrQueryTimeout is returned when a read ran longer than database.query_timeout.
var ErrQueryTimeout = errors.New("component: query timed out")

// ValidationError is returned for invalid input; Field names the offending field.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "component: invalid " + e.Field + ": " + e.Reason }

// Minimum length of a search, so that a search is an index range, not a scan.
const minQueryLength = 2

// Summary is a component found by a search, with what contains it.
type Summary struct {
	ID         int64
	PackageKey string
	Ecosystem  string
	Name       string
	// ComponentVersions, Products and Versions count what the caller may see.
	ComponentVersions int
	Products          int
	Versions          int
}

// Component is a component of the catalog with its versions in the caller's
// products.
type Component struct {
	ID         int64
	PackageKey string
	Ecosystem  string
	Name       string
	// Versions are the component versions with how many versions contain each.
	Versions []VersionCount
}

// VersionCount is a component version and how many versions contain it.
type VersionCount struct {
	Version  string
	Versions int
}

// Container is a version that contains a component.
type Container struct {
	ComponentVersion string
	PackageURL       string
	Dependency       string
	Licenses         string
	Format           string
	Tool             string
	Version          catalog.VersionRef
	VersionState     catalog.VersionState
	AssetID          int64
	AssetType        catalog.AssetType
	AssetName        string
	ProductID        int64
	ProductSlug      string
	ProductName      string
	LastScanID       int64
}

// VersionComponent is a component of a version.
type VersionComponent struct {
	ComponentID      int64
	PackageKey       string
	Ecosystem        string
	Name             string
	ComponentVersion string
	PackageURL       string
	Dependency       string
	Licenses         string
	Format           string
	Tool             string
	FirstScanID      int64
	LastScanID       int64
}

// Service reads the components of versions.
type Service struct {
	db      *sql.DB
	authz   authz.Authorizer
	catalog *catalog.Service
	audit   *audit.Recorder
	timeout time.Duration
}

// Options configure the service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Catalog    *catalog.Service
	// QueryTimeout bounds every read of the component view
	// (database.query_timeout); 0 does not bound it.
	QueryTimeout time.Duration
}

// NewService returns the component service.
func NewService(opts Options) *Service {
	return &Service{db: opts.DB, authz: opts.Authorizer, catalog: opts.Catalog, audit: audit.NewRecorder(time.Now), timeout: opts.QueryTimeout}
}

// reader returns the queries of the view: every SELECT stops after the timeout.
func (s *Service) reader() *db.Queries {
	return db.New(database.TimedReader(s.db, s.timeout))
}

// readErr maps a failed read.
func readErr(err error, what string) error {
	if database.IsQueryTimeout(err) {
		return ErrQueryTimeout
	}
	return fmt.Errorf("component: %s: %w", what, err)
}

// visibleProducts returns where the caller may view findings (the component view
// follows finding.view): all products, or the products of their scopes; none when
// empty.
func (s *Service) visibleProducts(ctx context.Context) (all bool, products []int64, err error) {
	scope, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil || scope.Empty() {
		return false, nil, err
	}
	if scope.All {
		return true, nil, nil
	}
	products = append(products, scope.ProductIDs...)
	if len(scope.TeamIDs) > 0 {
		ids, err := s.reader().ListProductIDsOfTeams(ctx, scope.TeamIDs)
		if err != nil {
			return false, nil, readErr(err, "reading products of teams")
		}
		products = append(products, ids...)
	}
	return false, products, nil
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// likePrefix escapes s for a LIKE prefix pattern.
func likePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s) + "%"
}

// SearchOptions select components.
type SearchOptions struct {
	// Q is the start of a package URL (pkg:maven/org.apache.logging.log4j/log4j-core),
	// of a name, or of the last segment of a name (log4j-core).
	Q               string
	IncludeArchived bool
	Limit           int
	Cursor          string
}

type searchKey struct {
	Name string `json:"n"`
	ID   int64  `json:"i"`
}

// Search returns the components matching opts that a version of the caller's
// products contains, ordered by name.
func (s *Service) Search(ctx context.Context, opts SearchOptions) (pagination.Page[Summary], error) {
	q := strings.TrimSpace(opts.Q)
	if len([]rune(q)) < minQueryLength {
		return pagination.Page[Summary]{}, &ValidationError{Field: "q", Reason: fmt.Sprintf("needs at least %d characters", minQueryLength)}
	}
	var after searchKey
	more, err := pagination.Decode(opts.Cursor, &after)
	if err != nil {
		return pagination.Page[Summary]{}, &ValidationError{Field: "cursor", Reason: "invalid"}
	}
	all, products, err := s.visibleProducts(ctx)
	if err != nil || (!all && len(products) == 0) {
		return pagination.Page[Summary]{Items: []Summary{}}, err
	}
	limit := pagination.Limit(opts.Limit)
	keyPattern := likePrefix(q)
	if strings.HasPrefix(strings.ToLower(q), "pkg:") {
		// Package URL types are stored in lower case (parser.PackageKey).
		typ, rest, _ := strings.Cut(q[len("pkg:"):], "/")
		keyPattern = likePrefix("pkg:" + strings.ToLower(typ) + "/" + rest)
		if !strings.Contains(q[len("pkg:"):], "/") {
			keyPattern = likePrefix("pkg:" + strings.ToLower(typ))
		}
	}
	reader := s.reader()
	rows, err := reader.SearchComponents(ctx, db.SearchComponentsParams{
		KeyPattern: keyPattern, NamePattern: likePrefix(q),
		AllVisible: flag(all), ProductIds: products, IncludeArchived: flag(opts.IncludeArchived),
		AfterName: sql.NullString{String: after.Name, Valid: more}, AfterID: after.ID,
		Limit: int32(limit + 1), //nolint:gosec // G115: bounded by pagination.MaxLimit
	})
	if err != nil {
		return pagination.Page[Summary]{}, readErr(err, "searching")
	}
	page := pagination.Build(rows, limit, func(r db.SearchComponentsRow) Summary {
		return Summary{ID: r.ID, PackageKey: r.PackageKey, Ecosystem: r.Ecosystem, Name: r.Name}
	}, func(r db.SearchComponentsRow) any { return searchKey{Name: r.Name, ID: r.ID} })
	if len(page.Items) == 0 {
		return page, nil
	}
	ids := make([]int64, len(page.Items))
	for i := range page.Items {
		ids[i] = page.Items[i].ID
	}
	usage, err := reader.CountComponentUsage(ctx, db.CountComponentUsageParams{
		ComponentIds: ids, AllVisible: flag(all), ProductIds: products, IncludeArchived: flag(opts.IncludeArchived),
	})
	if err != nil {
		return pagination.Page[Summary]{}, readErr(err, "counting search results")
	}
	byID := make(map[int64]db.CountComponentUsageRow, len(usage))
	for _, u := range usage {
		byID[u.ComponentID] = u
	}
	for i := range page.Items {
		u := byID[page.Items[i].ID]
		page.Items[i].ComponentVersions, page.Items[i].Products, page.Items[i].Versions =
			int(u.ComponentVersions), int(u.Products), int(u.Versions)
	}
	return page, nil
}

// Get returns a component with its versions in the caller's products. A component
// that no version of those contains is not found, so that the catalog never tells
// what other teams use.
func (s *Service) Get(ctx context.Context, id int64, includeArchived bool) (Component, error) {
	all, products, err := s.visibleProducts(ctx)
	if err != nil {
		return Component{}, err
	}
	if !all && len(products) == 0 {
		return Component{}, ErrNotFound
	}
	q := s.reader()
	n, err := q.CountComponentVersions(ctx, db.CountComponentVersionsParams{
		ComponentID: id, AllVisible: flag(all), ProductIds: products, IncludeArchived: flag(includeArchived),
	})
	if err != nil {
		return Component{}, readErr(err, fmt.Sprintf("counting versions of component %d", id))
	}
	if n == 0 {
		return Component{}, ErrNotFound
	}
	row, err := q.GetComponent(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Component{}, ErrNotFound
	}
	if err != nil {
		return Component{}, fmt.Errorf("component: reading component %d: %w", id, err)
	}
	counts, err := q.ListComponentVersionCounts(ctx, db.ListComponentVersionCountsParams{
		ComponentID: id, AllVisible: flag(all), ProductIds: products, IncludeArchived: flag(includeArchived),
	})
	if err != nil {
		return Component{}, readErr(err, fmt.Sprintf("reading versions of component %d", id))
	}
	c := Component{ID: row.ID, PackageKey: row.PackageKey, Ecosystem: row.Ecosystem, Name: row.Name, Versions: make([]VersionCount, 0, len(counts))}
	for _, r := range counts {
		c.Versions = append(c.Versions, VersionCount{Version: r.ComponentVersion, Versions: int(r.Versions)})
	}
	return c, nil
}

// ContainerOptions select the versions that contain a component.
type ContainerOptions struct {
	// ComponentVersion limits the list to one component version ("" for all).
	ComponentVersion string
	IncludeArchived  bool
	Limit            int
	Cursor           string
}

type containerKey struct {
	ID int64 `json:"i"`
}

// Containers lists the versions of the caller's products that contain a component.
func (s *Service) Containers(ctx context.Context, id int64, opts ContainerOptions) (pagination.Page[Container], error) {
	var after containerKey
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[Container]{}, &ValidationError{Field: "cursor", Reason: "invalid"}
	}
	all, products, err := s.visibleProducts(ctx)
	if err != nil || (!all && len(products) == 0) {
		return pagination.Page[Container]{Items: []Container{}}, err
	}
	limit := pagination.Limit(opts.Limit)
	rows, err := s.reader().ListComponentContainers(ctx, db.ListComponentContainersParams{
		ComponentID:      id,
		ComponentVersion: sql.NullString{String: opts.ComponentVersion, Valid: opts.ComponentVersion != ""},
		AllVisible:       flag(all), ProductIds: products, IncludeArchived: flag(opts.IncludeArchived),
		AfterID: after.ID, Limit: int32(limit + 1), //nolint:gosec // G115: bounded by pagination.MaxLimit
	})
	if err != nil {
		return pagination.Page[Container]{}, readErr(err, fmt.Sprintf("listing versions of component %d", id))
	}
	return pagination.Build(rows, limit, func(r db.ListComponentContainersRow) Container {
		return Container{
			ComponentVersion: r.ComponentVersion, PackageURL: r.PackageUrl, Dependency: r.Dependency, Licenses: r.Licenses,
			Format: r.Format, Tool: r.Tool,
			Version: catalog.VersionRef{ID: r.VersionID, Name: r.VersionName}, VersionState: catalog.VersionState(r.VersionState),
			AssetID: r.AssetID, AssetType: catalog.AssetType(r.AssetType), AssetName: r.AssetName,
			ProductID: r.ProductID, ProductSlug: r.ProductSlug, ProductName: r.ProductName, LastScanID: r.LastScanID,
		}
	}, func(r db.ListComponentContainersRow) any { return containerKey{ID: r.ID} }), nil
}

type versionKey struct {
	Name string `json:"n"`
	ID   int64  `json:"i"`
}

// ListVersionComponents lists the components of a version, ordered by name. The
// caller needs finding.view on the version's product.
func (s *Service) ListVersionComponents(ctx context.Context, versionID int64, limit int, cursor string) (pagination.Page[VersionComponent], error) {
	var after versionKey
	more, err := pagination.Decode(cursor, &after)
	if err != nil {
		return pagination.Page[VersionComponent]{}, &ValidationError{Field: "cursor", Reason: "invalid"}
	}
	if _, err := s.authorizeVersion(ctx, authz.FindingView, versionID); err != nil {
		return pagination.Page[VersionComponent]{}, err
	}
	limit = pagination.Limit(limit)
	rows, err := s.versionPage(ctx, versionID, after, more, limit+1)
	if err != nil {
		return pagination.Page[VersionComponent]{}, err
	}
	return pagination.Build(rows, limit, func(r db.ListVersionComponentsRow) VersionComponent { return versionComponent(&r) },
		func(r db.ListVersionComponentsRow) any { return versionKey{Name: r.Name, ID: r.ID} }), nil
}

// authorizeVersion returns the version if the caller holds perm on its product. A
// version the caller may not see, or whose findings they may not view, is not found;
// one they see without perm is forbidden.
func (s *Service) authorizeVersion(ctx context.Context, perm authz.Permission, versionID int64) (catalog.Version, error) {
	v, err := s.catalog.GetVersion(ctx, versionID)
	if err != nil {
		return catalog.Version{}, err
	}
	a, err := s.catalog.GetAsset(ctx, v.AssetID)
	if err != nil {
		return catalog.Version{}, err
	}
	res := authz.Product(a.Team.ID, a.Product.ID)
	if err := s.authz.Authorize(ctx, authz.FindingView, res); err != nil {
		if errors.Is(err, authz.ErrForbidden) {
			return catalog.Version{}, catalog.ErrNotFound
		}
		return catalog.Version{}, err
	}
	if perm != authz.FindingView {
		if err := s.authz.Authorize(ctx, perm, res); err != nil {
			return catalog.Version{}, err
		}
	}
	return v, nil
}

func (s *Service) versionPage(ctx context.Context, versionID int64, after versionKey, more bool, n int) ([]db.ListVersionComponentsRow, error) {
	rows, err := s.reader().ListVersionComponents(ctx, db.ListVersionComponentsParams{
		VersionID: versionID, AfterName: sql.NullString{String: after.Name, Valid: more}, AfterID: after.ID,
		Limit: int32(n), //nolint:gosec // G115: a page size or exportBatch
	})
	if err != nil {
		return nil, readErr(err, fmt.Sprintf("listing components of version %d", versionID))
	}
	return rows, nil
}

func versionComponent(r *db.ListVersionComponentsRow) VersionComponent {
	return VersionComponent{
		ComponentID: r.ComponentID, PackageKey: r.PackageKey, Ecosystem: r.Ecosystem, Name: r.Name,
		ComponentVersion: r.ComponentVersion, PackageURL: r.PackageUrl, Dependency: r.Dependency, Licenses: r.Licenses,
		Format: r.Format, Tool: r.Tool, FirstScanID: r.FirstScanID, LastScanID: r.LastScanID,
	}
}

// exportBatch is the number of rows an export reads at a time.
const exportBatch = 2000

// VersionExport reads the components of a version for an export, batch by batch.
type VersionExport struct {
	s         *Service
	versionID int64
	after     versionKey
	more      bool
	done      bool
	// Version is the exported version.
	Version catalog.Version
}

// ExportVersionComponents starts the export of a version's components, after
// auditing it (component.export, with the format). The caller needs finding.export
// on the version's product. A version has at most 100,000 components per
// scope (parser.MaxInventoryItems).
func (s *Service) ExportVersionComponents(ctx context.Context, versionID int64, format string) (*VersionExport, error) {
	v, err := s.authorizeVersion(ctx, authz.FindingExport, versionID)
	if err != nil {
		return nil, err
	}
	e := audit.Event{
		Action: audit.ActionComponentExport, Outcome: audit.OutcomeSuccess,
		TargetType: audit.TargetTypeVersion, TargetID: strconv.FormatInt(versionID, 10),
		Details: map[string]any{"format": format, "version": v.Name},
	}
	if p, ok := auth.PrincipalFrom(ctx); ok {
		e.ActorUserID, e.ActorName = p.UserID, p.Username
	}
	if err := s.audit.Record(ctx, s.db, e); err != nil {
		return nil, fmt.Errorf("component: auditing an export: %w", err)
	}
	return &VersionExport{s: s, versionID: versionID, Version: v}, nil
}

// Next returns the next batch of components in the list's order; an empty batch at
// the end.
func (e *VersionExport) Next(ctx context.Context) ([]VersionComponent, error) {
	if e.done {
		return nil, nil
	}
	rows, err := e.s.versionPage(ctx, e.versionID, e.after, e.more, exportBatch)
	if err != nil {
		return nil, err
	}
	if len(rows) < exportBatch {
		e.done = true
	}
	if len(rows) == 0 {
		return nil, nil
	}
	last := rows[len(rows)-1]
	e.after, e.more = versionKey{Name: last.Name, ID: last.ID}, true
	out := make([]VersionComponent, len(rows))
	for i := range rows {
		out[i] = versionComponent(&rows[i])
	}
	return out, nil
}
