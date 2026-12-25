package cli

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/user"
)

func newUserCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Manage local user accounts",
		Long: "Manage local user accounts directly in the database, e.g. to create the first\n" +
			"user of a new installation or to reset a forgotten password.\n\n" +
			"Passwords are never accepted as command-line arguments (they would end up in the\n" +
			"shell history and the process list): they are prompted for on a terminal, or read\n" +
			"from standard input with --password-stdin.",
	}
	cmd.AddCommand(
		newUserCreateCommand(flags),
		newUserSetPasswordCommand(flags),
		newUserResetMFACommand(flags),
		newUserListCommand(flags),
		newUserLinkIdentityCommand(flags),
		newUserUnlinkIdentityCommand(flags),
	)
	return cmd
}

func newUserCreateCommand(flags *globalFlags) *cobra.Command {
	var in auth.NewUser
	var passwordStdin bool

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a local user with a password",
		Example: "  triagex user create --username alice --display-name \"Alice Smith\" --email alice@example.com\n" +
			"  printf '%s\\n' \"$PASSWORD\" | triagex user create --username ci-admin --display-name \"CI admin\" --password-stdin",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			password, err := readNewPassword(cmd, passwordStdin)
			if err != nil {
				return err
			}
			in.Password = password

			return withAuthService(cmd, flags, func(ctx context.Context, svc *auth.Service, _ *sql.DB) error {
				u, err := svc.CreateUser(ctx, in)
				if err != nil {
					return describeUserError(err)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created user %q (ID %d).\n", u.Username, u.ID)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&in.Username, "username", "", "login name: lowercase letters, digits, '.', '_', '-' (required)")
	cmd.Flags().StringVar(&in.DisplayName, "display-name", "", "full name shown in the UI (required)")
	cmd.Flags().StringVar(&in.Email, "email", "", "e-mail address")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from the first line of standard input")
	cmd.Flags().BoolVar(&in.Temporary, "temporary", false, "the user must change the password before doing anything else")
	_ = cmd.MarkFlagRequired("username")
	_ = cmd.MarkFlagRequired("display-name")
	return cmd
}

func newUserSetPasswordCommand(flags *globalFlags) *cobra.Command {
	var username string
	var passwordStdin, temporary bool

	cmd := &cobra.Command{
		Use:   "set-password",
		Short: "Set a user's password, lift a login lockout and end all of the user's sessions",
		Long: "Sets a user's password, lifts a login lockout and ends all of the user's sessions.\n" +
			"With --temporary the user must change the password before doing anything else: use it\n" +
			"when you hand the password to somebody else. The second factor is kept; reset it\n" +
			"with `triagex user reset-mfa`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			password, err := readNewPassword(cmd, passwordStdin)
			if err != nil {
				return err
			}
			return withAuthService(cmd, flags, func(ctx context.Context, svc *auth.Service, _ *sql.DB) error {
				if err := svc.SetPassword(ctx, username, password, temporary); err != nil {
					return describeUserError(err)
				}
				note := ""
				if temporary {
					note = " The user must change it at the next login."
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "Password of %q changed; all of the user's sessions were ended.%s\n",
					user.NormalizeUsername(username), note)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "login name (required)")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "read the password from the first line of standard input")
	cmd.Flags().BoolVar(&temporary, "temporary", false, "the user must change the password before doing anything else")
	_ = cmd.MarkFlagRequired("username")
	return cmd
}

func newUserResetMFACommand(flags *globalFlags) *cobra.Command {
	var username string
	cmd := &cobra.Command{
		Use:   "reset-mfa",
		Short: "Delete a user's second factor and recovery codes and end all of the user's sessions",
		Long: "Deletes the second factor, the recovery codes and the pending logins of a user and ends\n" +
			"all of the user's sessions (audited). For a user who lost the device and the recovery\n" +
			"codes, e.g. the last instance administrator: at the next login they set up a new\n" +
			"factor if the instance setting requires one.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAuthService(cmd, flags, func(ctx context.Context, svc *auth.Service, _ *sql.DB) error {
				r, err := svc.ResetMFAByUsername(ctx, username)
				if err != nil {
					return describeUserError(err)
				}
				what := "had no second factor"
				if r.HadFactor {
					what = "second factor and recovery codes deleted"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%q: %s; %d sessions ended.\n", r.Username, what, r.SessionsEnded)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "login name (required)")
	_ = cmd.MarkFlagRequired("username")
	return cmd
}

func newUserListCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all users and service accounts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAuthService(cmd, flags, func(ctx context.Context, _ *auth.Service, db *sql.DB) error {
				users, err := user.NewMySQLStore(db).List(ctx)
				if err != nil {
					return err
				}
				tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tKIND\tUSERNAME\tDISPLAY NAME\tE-MAIL\tSTATUS\tMFA\tLAST LOGIN")
				for i := range users {
					u := &users[i]
					status := "active"
					if u.Disabled {
						status = "disabled"
					}
					lastLogin := "never"
					switch {
					case u.IsService():
						lastLogin = "-" // service accounts use API tokens
					case !u.LastLoginAt.IsZero():
						lastLogin = u.LastLoginAt.Format(time.RFC3339)
					}
					kind := "user"
					if u.IsService() {
						kind = "service"
					}
					mfa := "no"
					switch {
					case u.IsService():
						mfa = "-"
					case u.MFAEnrolled:
						mfa = "yes"
					}
					if u.PasswordMustChange {
						status += ", must change password"
					}
					fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", u.ID, kind, u.Username, u.DisplayName, u.Email, status, mfa, lastLogin)
				}
				return tw.Flush()
			})
		},
	}
}

// withAuthService opens the database and runs fn with an authentication service.
func newUserLinkIdentityCommand(flags *globalFlags) *cobra.Command {
	var username, subject string
	cmd := &cobra.Command{
		Use:   "link-identity",
		Short: "Link a user to their identity at the single sign-on identity provider",
		Long: "Links an existing account to the person's subject (the sub claim) at the identity\n" +
			"provider of auth.oidc, so that their first single sign-on login uses the account and\n" +
			"keeps its roles, e.g. when an instance moves to single sign-on. Audited.",
		Example: "  triagex user link-identity --username alice --subject 5c1e2f0a-8d3b-4a7e-9f21-3b6c0d9e4a17",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAccessService(cmd, flags, func(ctx context.Context, svc *access.Service) error {
				id, err := lookupPerson(ctx, svc, username)
				if err != nil {
					return err
				}
				if _, err := svc.LinkIdentity(ctx, id, subject); err != nil {
					return describeAccessError(err)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Linked %q to subject %q.\n", username, subject)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "login name (required)")
	cmd.Flags().StringVar(&subject, "subject", "", "the identity provider's ID of the person, the sub claim (required)")
	_ = cmd.MarkFlagRequired("username")
	_ = cmd.MarkFlagRequired("subject")
	return cmd
}

func newUserUnlinkIdentityCommand(flags *globalFlags) *cobra.Command {
	var username string
	cmd := &cobra.Command{
		Use:   "unlink-identity",
		Short: "Unlink a user from their single sign-on identity",
		Long: "Removes the link to the identity provider of auth.oidc. The user's sessions and their\n" +
			"roles from group mappings end with it (audited); the next single sign-on login with\n" +
			"the identity follows the rules of a first login.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withAccessService(cmd, flags, func(ctx context.Context, svc *access.Service) error {
				id, err := lookupPerson(ctx, svc, username)
				if err != nil {
					return err
				}
				if _, err := svc.UnlinkIdentity(ctx, id); err != nil {
					if errors.Is(err, access.ErrNotFound) {
						return errors.New("the user is not linked to an identity of the configured identity provider")
					}
					return describeAccessError(err)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Unlinked %q; their sessions ended.\n", username)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&username, "username", "", "login name (required)")
	_ = cmd.MarkFlagRequired("username")
	return cmd
}

// lookupPerson returns the ID of the user with the username.
func lookupPerson(ctx context.Context, svc *access.Service, username string) (int64, error) {
	id, err := svc.LookupUser(ctx, username)
	if errors.Is(err, access.ErrNotFound) {
		return 0, errors.New("no such user")
	}
	return id, err
}

func withAuthService(cmd *cobra.Command, flags *globalFlags, fn func(context.Context, *auth.Service, *sql.DB) error) error {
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
	return fn(cmd.Context(), auth.NewService(auth.Options{DB: db, Config: cfg.Auth, Logger: logger, PublicURL: cfg.Server.PublicURL}), db)
}

// readNewPassword reads a new password from standard input (--password-stdin) or
// prompts for it twice on a terminal without echoing it.
func readNewPassword(cmd *cobra.Command, fromStdin bool) (string, error) {
	if fromStdin {
		return readPasswordLine(cmd.InOrStdin())
	}

	fd, ok := terminalFD(cmd.InOrStdin())
	if !ok {
		return "", errors.New("standard input is not a terminal; use --password-stdin")
	}
	first, err := promptPassword(cmd.ErrOrStderr(), fd, "New password: ")
	if err != nil {
		return "", err
	}
	second, err := promptPassword(cmd.ErrOrStderr(), fd, "Repeat password: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the passwords do not match")
	}
	return first, nil
}

func readPasswordLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading password from standard input: %w", err)
	}
	// Windows PowerShell may prepend a UTF-8 byte order mark when piping text to a
	// program ($OutputEncoding). Left in place, it silently becomes part of the
	// password, which then cannot be typed at the login form.
	password := strings.TrimPrefix(line, "\xef\xbb\xbf")
	password = strings.TrimRight(password, "\r\n")
	if password == "" {
		return "", errors.New("no password on standard input")
	}
	return password, nil
}

func terminalFD(r io.Reader) (int, bool) {
	f, ok := r.(*os.File)
	if !ok {
		return 0, false
	}
	fd := int(f.Fd())
	return fd, term.IsTerminal(fd)
}

func promptPassword(w io.Writer, fd int, prompt string) (string, error) {
	if _, err := fmt.Fprint(w, prompt); err != nil {
		return "", err
	}
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(w)
	if err != nil {
		return "", fmt.Errorf("reading password: %w", err)
	}
	return string(b), nil
}

// describeUserError turns domain errors into messages suitable for a terminal.
func describeUserError(err error) error {
	var ve *user.ValidationError
	var pe *auth.PasswordPolicyError
	switch {
	case errors.As(err, &ve):
		return fmt.Errorf("invalid %s: %s", strings.ReplaceAll(ve.Field, "_", "-"), ve.Reason)
	case errors.As(err, &pe):
		return fmt.Errorf("password rejected: %s", pe.Error())
	case errors.Is(err, user.ErrNotFound):
		return errors.New("no such user")
	case errors.Is(err, auth.ErrServiceAccount):
		return errors.New("this is a service account; service accounts have no password and use API tokens")
	case errors.Is(err, user.ErrUsernameTaken):
		return errors.New("a user with this username already exists")
	case errors.Is(err, user.ErrEmailTaken):
		return errors.New("a user with this e-mail address already exists")
	}
	return err
}
