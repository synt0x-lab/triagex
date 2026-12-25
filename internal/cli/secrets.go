package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

func newSecretsCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "secrets",
		Short: "Manage the key ring that encrypts stored secrets (secrets.keys_file)",
		Long: "The secrets key ring encrypts the secrets TriageX must read back, such as the keys of\n" +
			"two-factor authentication. It is a file outside the database, separate from\n" +
			"the audit key ring. Back it up: without it, every user must set up two-factor\n" +
			"authentication again after an administrator reset.",
	}
	cmd.AddCommand(newSecretsKeygenCommand(flags), newSecretsRotateCommand(flags))
	return cmd
}

func newSecretsKeygenCommand(flags *globalFlags) *cobra.Command {
	var file string
	var ifMissing bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Add a new key to the secrets key ring (secrets.keys_file)",
		Long: "Appends a new random 32-byte key to the key ring file, creating it (readable by the\n" +
			"owner only) if needed. Restart the server to encrypt new secrets with it, then run\n" +
			"`triagex secrets rotate` to re-encrypt the stored ones; only then remove older keys.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				file = cfg.Secrets.KeysFile
			}
			if file == "" {
				return errors.New("no key ring file: set secrets.keys_file or use --file")
			}
			if ifMissing {
				if _, err := os.Stat(file); err == nil {
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s exists; no key added.\n", file)
					return err
				}
			}
			id, err := secrets.GenerateKey(file)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Added key %s to %s.\n", id, file)
			return err
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "key ring file (default: secrets.keys_file)")
	cmd.Flags().BoolVar(&ifMissing, "if-missing", false, "do nothing if the file exists (for first-time setup)")
	return cmd
}

func newSecretsRotateCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "rotate",
		Short: "Re-encrypt every stored secret with the newest key of the key ring",
		Long: "Re-encrypts every stored secret that was encrypted with an older key, using the last\n" +
			"key of secrets.keys_file. Safe on a running instance. Afterwards the older keys can be\n" +
			"removed from the file (restart the servers first, so that none of them still\n" +
			"encrypts with an old key).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			ring, err := loadSecrets(cfg.Secrets)
			if err != nil {
				return err
			}
			db, err := database.Open(cmd.Context(), cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()
			rotated, checked, err := auth.RotateSecrets(cmd.Context(), db, ring)
			if err != nil {
				return err
			}
			// Jira connection tokens.
			r, c, err := jira.RotateSecrets(cmd.Context(), db, ring)
			rotated, checked = rotated+r, checked+c
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Re-encrypted %d of %d stored secrets with key %s.\n",
				rotated, checked, ring.CurrentKeyID())
			return err
		},
	}
}

// loadSecrets reads the secrets key ring of the configuration.
func loadSecrets(cfg config.SecretsConfig) (*secrets.Ring, error) {
	if cfg.KeysFile == "" {
		return nil, secrets.ErrNoKeyRing
	}
	return secrets.Load(cfg.KeysFile)
}

func newAuthCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Manage the authentication settings of the instance",
	}
	cmd.AddCommand(newAuthMFAPolicyCommand(flags), newAuthSSOInactiveDaysCommand(flags))
	return cmd
}

func newAuthSSOInactiveDaysCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "sso-inactive-days [days]",
		Short: "Show or set after how many days of SSO inactivity people are disabled",
		Long: "Without an argument, shows the setting. A daily job disables the people with a single\n" +
			"sign-on identity who are not instance administrators and have not logged in through\n" +
			"single sign-on for that many days (90 by default); their next single sign-on login\n" +
			"enables them again. 0 switches it off. Without single sign-on configured, it has no\n" +
			"effect. The change is audited.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withAuthService(cmd, flags, func(ctx context.Context, svc *auth.Service, _ *sql.DB) error {
				if len(args) == 0 {
					d, err := svc.SSOInactiveDays(ctx)
					if err != nil {
						return err
					}
					_, err = fmt.Fprintln(cmd.OutOrStdout(), d)
					return err
				}
				days, err := strconv.Atoi(args[0])
				if err != nil {
					return auth.ErrSSOInactiveDays
				}
				changed, err := svc.SetSSOInactiveDays(ctx, days)
				if err != nil {
					return err
				}
				msg := "SSO inactivity setting is %d days (unchanged).\n"
				if changed {
					msg = "SSO inactivity setting changed to %d days.\n"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), msg, days)
				return err
			})
		},
	}
}

func newAuthMFAPolicyCommand(flags *globalFlags) *cobra.Command {
	values := make([]string, 0, len(auth.MFAPolicies))
	for _, p := range auth.MFAPolicies {
		values = append(values, string(p))
	}
	return &cobra.Command{
		Use:       "mfa-policy [" + strings.Join(values, "|") + "]",
		Short:     "Show or set who must use two-factor authentication",
		ValidArgs: values,
		Long: "Without an argument, shows the setting. optional: nobody must; required_for_privileged\n" +
			"(the default): instance administrators and the security lead, analyst and auditor roles;\n" +
			"required_for_all: every person. Service accounts never. The change is audited and\n" +
			"applies to the next request of every user. For recovery; administrators use the\n" +
			"instance settings page.",
		Args: cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withAuthService(cmd, flags, func(ctx context.Context, svc *auth.Service, _ *sql.DB) error {
				if len(args) == 0 {
					p, err := svc.MFAPolicy(ctx)
					if err != nil {
						return err
					}
					_, err = fmt.Fprintln(cmd.OutOrStdout(), p)
					return err
				}
				changed, err := svc.SetMFAPolicy(ctx, auth.MFAPolicy(args[0]))
				if err != nil {
					return err
				}
				msg := "MFA setting is %s (unchanged).\n"
				if changed {
					msg = "MFA setting changed to %s.\n"
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), msg, args[0])
				return err
			})
		},
	}
}
