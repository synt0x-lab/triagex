package access

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/config"
)

// systemActor names changes made without a logged-in user (CLI).
const systemActor = "system"

// Service implements access administration. Every method authorizes the caller
// identified by ctx.
type Service struct {
	db               *sql.DB
	auth             *auth.Service
	authz            authz.Authorizer
	audit            *audit.Recorder
	now              func() time.Time
	tokenMaxLifetime time.Duration
}

// Options configure a Service.
type Options struct {
	DB *sql.DB
	// Auth creates accounts and resets passwords (hashing, password policy).
	Auth       *auth.Service
	Authorizer authz.Authorizer
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// TokenMaxLifetime bounds the expiry of new API tokens; zero means the default
	// (config.Default).
	TokenMaxLifetime time.Duration
}

// NewService returns an access administration service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	maxLifetime := opts.TokenMaxLifetime
	if maxLifetime <= 0 {
		maxLifetime = config.Default().Auth.APITokenMaxLifetime
	}
	return &Service{
		db:               opts.DB,
		auth:             opts.Auth,
		authz:            opts.Authorizer,
		audit:            audit.NewRecorder(now),
		now:              func() time.Time { return now().UTC() },
		tokenMaxLifetime: maxLifetime,
	}
}

// Grants returns the permissions of the caller, for clients that offer only the
// actions the caller may perform. The server checks every action regardless.
func (s *Service) Grants(ctx context.Context) ([]authz.Grant, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return nil, authz.ErrUnauthenticated
	}
	as, err := NewAssignmentSource(s.db).AssignmentsOf(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	return authz.Grants(as), nil
}

// canManageUsers checks user.manage in the global scope for a change of a person,
// hiding the person (ErrNotFound) if the caller may not see people (user.view).
func (s *Service) canManageUsers(ctx context.Context) error {
	err := s.authz.Authorize(ctx, authz.UserView, authz.Global)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return s.authz.Authorize(ctx, authz.UserManage, authz.Global)
}

// allowed reports whether the caller has perm on res; other errors are returned.
func (s *Service) allowed(ctx context.Context, perm authz.Permission, res authz.Resource) (bool, error) {
	err := s.authz.Authorize(ctx, perm, res)
	if errors.Is(err, authz.ErrForbidden) {
		return false, nil
	}
	return err == nil, err
}

// caller returns the ID and name of the acting user, or the system for the CLI.
func caller(ctx context.Context) (int64, string) {
	if p, ok := auth.PrincipalFrom(ctx); ok {
		return p.UserID, p.Username
	}
	return 0, systemActor
}

// record writes an audit event in tx on behalf of the caller; a zero targetID
// (instance events) is recorded as none.
func (s *Service) record(ctx context.Context, tx *sql.Tx, action, targetType string, targetID int64, details map[string]any) error {
	actorID, actorName := caller(ctx)
	target := ""
	if targetID != 0 { // instance events have no target ID
		target = strconv.FormatInt(targetID, 10)
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action:      action,
		Outcome:     audit.OutcomeSuccess,
		ActorUserID: actorID,
		ActorName:   actorName,
		TargetType:  targetType,
		TargetID:    target,
		Details:     details,
	})
}

// lockActiveAdmins locks the instance_admin assignments of active users (see
// LockActiveAdmins in queries.sql) and returns the IDs of those users.
func lockActiveAdmins(ctx context.Context, q *db.Queries) ([]int64, error) {
	ids, err := q.LockActiveAdmins(ctx)
	if err != nil {
		return nil, fmt.Errorf("access: locking instance administrators: %w", err)
	}
	return ids, nil
}

// lastActiveAdmin reports whether userID is the only active instance administrator.
func lastActiveAdmin(admins []int64, userID int64) bool {
	return len(admins) == 1 && slices.Contains(admins, userID)
}
