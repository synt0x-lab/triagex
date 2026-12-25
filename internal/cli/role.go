package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

func newRoleCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "role",
		Short: "Grant, revoke and list role assignments",
		Long: "Manage role assignments directly in the database, e.g. to make the first user of a\n" +
			"new installation an instance administrator. The command runs with the database\n" +
			"credentials of the server and is therefore not subject to role checks; every change\n" +
			"is recorded in the audit log with the actor \"system\".\n\n" +
			"Roles: " + joinRoles() + ".\n" +
			"Without --team or --product a role is granted in the global scope.",
	}
	cmd.AddCommand(newRoleGrantCommand(flags), newRoleRevokeCommand(flags), newRoleListCommand(flags))
	return cmd
}

// roleTarget is the user, role and scope given on the command line.
type roleTarget struct {
	username string
	role     string
	team     string
	product  string
}

func (t *roleTarget) addFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&t.username, "username", "", "login name of the user (required)")
	cmd.Flags().StringVar(&t.role, "role", "", "role name, e.g. instance_admin (required)")
	cmd.Flags().StringVar(&t.team, "team", "", "slug of the team to grant the role in")
	cmd.Flags().StringVar(&t.product, "product", "", "slug of the product to grant the role in")
	cmd.MarkFlagsMutuallyExclusive("team", "product")
	_ = cmd.MarkFlagRequired("username")
	_ = cmd.MarkFlagRequired("role")
}

// resolve looks up the user ID and the scope.
func (t *roleTarget) resolve(ctx context.Context, svc *access.Service) (access.AssignmentInput, error) {
	role := authz.Role(strings.TrimSpace(t.role))
	if !role.Valid() {
		return access.AssignmentInput{}, fmt.Errorf("unknown role %q; roles: %s", t.role, joinRoles())
	}
	userID, err := svc.LookupUser(ctx, t.username)
	if errors.Is(err, access.ErrNotFound) {
		return access.AssignmentInput{}, errors.New("no such user")
	}
	if err != nil {
		return access.AssignmentInput{}, err
	}

	scope := authz.GlobalScope
	switch {
	case t.team != "":
		scope, err = svc.LookupScope(ctx, authz.ScopeTeam, t.team)
	case t.product != "":
		scope, err = svc.LookupScope(ctx, authz.ScopeProduct, t.product)
	}
	if errors.Is(err, access.ErrNotFound) {
		return access.AssignmentInput{}, errors.New("no such team or product")
	}
	if err != nil {
		return access.AssignmentInput{}, err
	}
	return access.AssignmentInput{UserID: userID, Role: role, Scope: scope}, nil
}

// describe names the scope for messages.
func (t *roleTarget) describe() string {
	switch {
	case t.team != "":
		return "in team " + t.team
	case t.product != "":
		return "in product " + t.product
	default:
		return "globally"
	}
}

func newRoleGrantCommand(flags *globalFlags) *cobra.Command {
	var target roleTarget
	cmd := &cobra.Command{
		Use:     "grant",
		Short:   "Grant a role to a user",
		Example: "  triagex role grant --username alice --role instance_admin\n  triagex role grant --username bob --role team_owner --team payments",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAccessService(cmd, flags, func(ctx context.Context, svc *access.Service) error {
				in, err := target.resolve(ctx, svc)
				if err != nil {
					return err
				}
				if _, err := svc.Grant(ctx, in); err != nil {
					return describeAccessError(err)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Granted %s to %q %s.\n", in.Role, target.username, target.describe())
				return err
			})
		},
	}
	target.addFlags(cmd)
	return cmd
}

func newRoleRevokeCommand(flags *globalFlags) *cobra.Command {
	var target roleTarget
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke a role from a user",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAccessService(cmd, flags, func(ctx context.Context, svc *access.Service) error {
				in, err := target.resolve(ctx, svc)
				if err != nil {
					return err
				}
				id, err := findAssignment(ctx, svc, in)
				if err != nil {
					return err
				}
				if err := svc.Revoke(ctx, id); err != nil {
					return describeAccessError(err)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Revoked %s from %q %s.\n", in.Role, target.username, target.describe())
				return err
			})
		},
	}
	target.addFlags(cmd)
	return cmd
}

// findAssignment returns the ID of the assignment matching in.
func findAssignment(ctx context.Context, svc *access.Service, in access.AssignmentInput) (int64, error) {
	var cursor string
	for {
		page, err := svc.ListAssignments(ctx, access.AssignmentListOptions{UserID: in.UserID, Limit: pagination.MaxLimit, Cursor: cursor})
		if err != nil {
			return 0, err
		}
		for i := range page.Items {
			if a := &page.Items[i]; a.Role == in.Role && a.Scope == in.Scope {
				return a.ID, nil
			}
		}
		if page.NextCursor == "" {
			return 0, errors.New("the user does not have this role in this scope")
		}
		cursor = page.NextCursor
	}
}

func newRoleListCommand(flags *globalFlags) *cobra.Command {
	var username string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List role assignments",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAccessService(cmd, flags, func(ctx context.Context, svc *access.Service) error {
				var opts access.AssignmentListOptions
				if username != "" {
					id, err := svc.LookupUser(ctx, username)
					if err != nil {
						return describeAccessError(err)
					}
					opts.UserID = id
				}
				tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tUSERNAME\tROLE\tSCOPE")
				for {
					opts.Limit = pagination.MaxLimit
					page, err := svc.ListAssignments(ctx, opts)
					if err != nil {
						return err
					}
					for i := range page.Items {
						a := &page.Items[i]
						fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", a.ID, a.User.Username, a.Role, scopeLabel(a))
					}
					if page.NextCursor == "" {
						break
					}
					opts.Cursor = page.NextCursor
				}
				return tw.Flush()
			})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "only assignments of this user")
	return cmd
}

func scopeLabel(a *access.Assignment) string {
	switch {
	case a.Team != nil:
		return "team " + a.Team.Slug
	case a.Product != nil:
		return "product " + a.Product.Slug
	default:
		return "global"
	}
}

// withAccessService opens the database and runs fn with an access service that is
// not subject to role checks (see the role command).
func withAccessService(cmd *cobra.Command, flags *globalFlags, fn func(context.Context, *access.Service) error) error {
	cfg, logger, err := loadConfig(flags, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	// The commands record audit events, sealed with the key ring.
	if err := installKeyRing(cfg.Audit); err != nil {
		return err
	}
	db, err := database.Open(cmd.Context(), cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	svc := access.NewService(access.Options{
		DB:         db,
		Auth:       auth.NewService(auth.Options{DB: db, Config: cfg.Auth, Logger: logger}),
		Authorizer: authz.System{},
	})
	return fn(cmd.Context(), svc)
}

// describeAccessError turns domain errors into messages suitable for a terminal.
func describeAccessError(err error) error {
	var ve *access.ValidationError
	var ce *access.ConflictError
	switch {
	case errors.As(err, &ve):
		return fmt.Errorf("invalid %s: %s", strings.ReplaceAll(ve.Field, "_", "-"), ve.Reason)
	case errors.As(err, &ce):
		switch ce.Reason {
		case access.ReasonAssignmentExists:
			return errors.New("the user already has this role in this scope")
		case access.ReasonLastAdmin:
			return errors.New("this is the last active instance administrator; grant the role to another user first")
		case access.ReasonScopeArchived:
			return errors.New("the team or product is archived")
		case access.ReasonManagedBySSO:
			return errors.New("the role comes from a group mapping of single sign-on; remove the person from the group, delete the mapping or disable the account")
		case access.ReasonSSODisabled:
			return errors.New("single sign-on is not configured (auth.oidc)")
		case access.ReasonIdentityExists:
			return errors.New("the user is already linked to an identity; unlink it first")
		case access.ReasonIdentityTaken:
			return errors.New("another user is linked to this identity")
		}
		return err
	case errors.Is(err, access.ErrNotFound):
		return errors.New("no such user")
	}
	return err
}

func joinRoles() string {
	names := make([]string, len(authz.Roles))
	for i, r := range authz.Roles {
		names[i] = string(r)
	}
	return strings.Join(names, ", ")
}
