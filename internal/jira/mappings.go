package jira

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Mapping is the Jira project of a product.
type Mapping struct {
	ProductID         int64
	ConnectionID      int64
	ConnectionName    string
	ConnectionKind    Kind
	ConnectionEnabled bool
	ProjectKey        string
	ProjectName       string
	IssueTypeID       string
	IssueTypeName     string
	// DoneStatus is the status issues are moved to when their findings are
	// mitigated; empty for a comment only.
	DoneStatus string
	UpdatedAt  time.Time
}

// ConnectionRef is a connection as product managers see it: no address, no account.
type ConnectionRef struct {
	ID      int64
	Name    string
	Kind    Kind
	Enabled bool
}

// ProductJira is the Jira configuration of a product.
type ProductJira struct {
	// Mapping is nil while the product is not mapped.
	Mapping *Mapping
	// Connections the caller can map the product to: the enabled connections when
	// they may manage the product, else none.
	Connections []ConnectionRef
}

// MappingInput maps a product.
type MappingInput struct {
	ConnectionID int64
	ProjectKey   string
	IssueTypeID  string
	DoneStatus   string
}

// product reads a product and authorizes the caller: catalog.view (else
// ErrNotFound), then perm (else authz.ErrForbidden).
func (s *Service) product(ctx context.Context, q *db.Queries, id int64, perm authz.Permission) (db.GetProductRow, error) {
	p, err := q.GetProduct(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, fmt.Errorf("jira: reading product %d: %w", id, err)
	}
	res := authz.Product(p.TeamID, p.ID)
	if err := s.authz.Authorize(ctx, authz.CatalogView, res); errors.Is(err, authz.ErrForbidden) {
		return p, ErrNotFound
	} else if err != nil {
		return p, err
	}
	if perm != authz.CatalogView {
		if err := s.authz.Authorize(ctx, perm, res); err != nil {
			return p, err
		}
	}
	return p, nil
}

func mappingOf(m *db.GetMappingRow) *Mapping {
	return &Mapping{
		ProductID: m.ProductID, ConnectionID: m.ConnectionID, ConnectionName: m.ConnectionName,
		ConnectionKind: Kind(m.ConnectionKind), ConnectionEnabled: m.ConnectionEnabled,
		ProjectKey: m.ProjectKey, ProjectName: m.ProjectName, IssueTypeID: m.IssueTypeID,
		IssueTypeName: m.IssueTypeName, DoneStatus: m.DoneStatus, UpdatedAt: m.UpdatedAt,
	}
}

// ProductJira returns the mapping of a product (catalog.view) and, for those who
// manage the product, the connections to choose from.
func (s *Service) ProductJira(ctx context.Context, productID int64) (ProductJira, error) {
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogView)
	if err != nil {
		return ProductJira{}, err
	}
	out := ProductJira{Connections: []ConnectionRef{}}
	m, err := q.GetMapping(ctx, productID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return ProductJira{}, fmt.Errorf("jira: reading the mapping of product %d: %w", productID, err)
	default:
		out.Mapping = mappingOf(&m)
	}
	if err := s.authz.Authorize(ctx, authz.CatalogManage, authz.Product(p.TeamID, p.ID)); errors.Is(err, authz.ErrForbidden) {
		return out, nil
	} else if err != nil {
		return ProductJira{}, err
	}
	refs, err := q.ListConnectionNames(ctx)
	if err != nil {
		return ProductJira{}, fmt.Errorf("jira: listing connections: %w", err)
	}
	for _, r := range refs {
		if r.Enabled {
			out.Connections = append(out.Connections, ConnectionRef{ID: r.ID, Name: r.Name, Kind: Kind(r.Kind), Enabled: r.Enabled})
		}
	}
	return out, nil
}

// enabledConnection reads a connection for a product manager: it must exist and be
// enabled.
func (s *Service) enabledConnection(ctx context.Context, q *db.Queries, id int64) (db.JiraConnection, error) {
	c, err := q.GetConnection(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return c, &ValidationError{Field: "connection_id", Reason: "is not a connection"}
	}
	if err != nil {
		return c, fmt.Errorf("jira: reading connection %d: %w", id, err)
	}
	if !c.Enabled {
		return c, &ConflictError{Reason: ReasonConnectionDisabled}
	}
	return c, nil
}

// Projects returns the Jira projects of a connection that the connection's account
// can see, for mapping a product (catalog.manage on it). Jira is asked while the
// caller waits; a failure is a *RemoteError.
func (s *Service) Projects(ctx context.Context, productID, connectionID int64) ([]Project, error) {
	q := db.New(s.db)
	if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
		return nil, err
	}
	c, err := s.enabledConnection(ctx, q, connectionID)
	if err != nil {
		return nil, err
	}
	st, err := s.site(&c)
	if err != nil {
		return nil, classify(err)
	}
	ps, err := st.projects(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "listing jira projects failed", "connection", connectionID, "error", err)
		return nil, classify(err)
	}
	return ps, nil
}

// IssueTypes returns the issue types of a project with their statuses (catalog.manage
// on the product).
func (s *Service) IssueTypes(ctx context.Context, productID, connectionID int64, project string) ([]IssueType, error) {
	if !projectKey.MatchString(project) {
		return nil, &ValidationError{Field: "project", Reason: "is not a Jira project key"}
	}
	q := db.New(s.db)
	if _, err := s.product(ctx, q, productID, authz.CatalogManage); err != nil {
		return nil, err
	}
	c, err := s.enabledConnection(ctx, q, connectionID)
	if err != nil {
		return nil, err
	}
	st, err := s.site(&c)
	if err != nil {
		return nil, classify(err)
	}
	types, err := st.issueTypes(ctx, project)
	if err != nil {
		s.log.WarnContext(ctx, "listing jira issue types failed", "connection", connectionID, "error", err)
		return nil, classify(err)
	}
	return types, nil
}

// PutMapping maps a product to a Jira project and issue type (catalog.manage on the
// product; audited). The project, issue type and status are checked against Jira,
// so that issue creation does not fail later on a typo.
func (s *Service) PutMapping(ctx context.Context, productID int64, in MappingInput) (ProductJira, error) {
	in.ProjectKey = strings.TrimSpace(in.ProjectKey)
	in.DoneStatus = strings.TrimSpace(in.DoneStatus)
	if !projectKey.MatchString(in.ProjectKey) {
		return ProductJira{}, &ValidationError{Field: "project_key", Reason: "is not a Jira project key"}
	}
	if !remoteID.MatchString(in.IssueTypeID) {
		return ProductJira{}, &ValidationError{Field: "issue_type_id", Reason: "is not a Jira issue type ID"}
	}
	if len(in.DoneStatus) > 255 || strings.ContainsFunc(in.DoneStatus, isControl) {
		return ProductJira{}, &ValidationError{Field: "done_status", Reason: "must be at most 255 characters"}
	}
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogManage)
	if err != nil {
		return ProductJira{}, err
	}
	if p.ArchivedAt.Valid {
		return ProductJira{}, &ConflictError{Reason: ReasonArchived}
	}
	c, err := s.enabledConnection(ctx, q, in.ConnectionID)
	if err != nil {
		return ProductJira{}, err
	}
	st, err := s.site(&c)
	if err != nil {
		return ProductJira{}, classify(err)
	}
	projectName, err := st.projectName(ctx, in.ProjectKey)
	if status(err) == 404 {
		return ProductJira{}, &ValidationError{Field: "project_key", Reason: "is not a project the connection's account can see"}
	}
	if err != nil {
		return ProductJira{}, classify(err)
	}
	types, err := st.issueTypes(ctx, in.ProjectKey)
	if err != nil {
		return ProductJira{}, classify(err)
	}
	i := slices.IndexFunc(types, func(t IssueType) bool { return t.ID == in.IssueTypeID })
	if i < 0 {
		return ProductJira{}, &ValidationError{Field: "issue_type_id", Reason: "is not an issue type of the project"}
	}
	if in.DoneStatus != "" && !slices.ContainsFunc(types[i].Statuses, func(st string) bool { return strings.EqualFold(st, in.DoneStatus) }) {
		return ProductJira{}, &ValidationError{Field: "done_status", Reason: "is not a status of the issue type's workflow"}
	}
	actor, err := caller(ctx)
	if err != nil {
		return ProductJira{}, err
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if err := q.UpsertMapping(ctx, db.UpsertMappingParams{
			ProductID: productID, ConnectionID: c.ID, ProjectKey: in.ProjectKey, ProjectName: projectName,
			IssueTypeID: in.IssueTypeID, IssueTypeName: types[i].Name, DoneStatus: in.DoneStatus,
			UpdatedAt: s.now(), UpdatedBy: nullID(actor.UserID),
		}); err != nil {
			return fmt.Errorf("jira: mapping product %d: %w", productID, err)
		}
		return s.record(ctx, tx, audit.ActionJiraMappingUpdate, audit.TargetTypeProduct, productID, map[string]any{
			"connection_id": c.ID, "project_key": in.ProjectKey, "issue_type_id": in.IssueTypeID, "done_status": in.DoneStatus,
		})
	})
	if err != nil {
		return ProductJira{}, err
	}
	return s.ProductJira(ctx, productID)
}

// DeleteMapping removes the mapping of a product (catalog.manage; audited). Its
// issues keep their links and their synchronization.
func (s *Service) DeleteMapping(ctx context.Context, productID int64) error {
	q := db.New(s.db)
	p, err := s.product(ctx, q, productID, authz.CatalogManage)
	if err != nil {
		return err
	}
	if p.ArchivedAt.Valid {
		return &ConflictError{Reason: ReasonArchived}
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		n, err := db.New(tx).DeleteMapping(ctx, productID)
		if err != nil {
			return fmt.Errorf("jira: removing the mapping of product %d: %w", productID, err)
		}
		if n == 0 {
			return nil
		}
		return s.record(ctx, tx, audit.ActionJiraMappingDelete, audit.TargetTypeProduct, productID, nil)
	})
}
