package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/app"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

func newJiraCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "jira",
		Short: "Operate the Jira integration",
	}
	cmd.AddCommand(newJiraSyncCommand(flags))
	return cmd
}

func newJiraSyncCommand(flags *globalFlags) *cobra.Command {
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Synchronize every enabled Jira connection now",
		Long: "Does what the synchronization job does every 5 minutes, at once: reads the status of\n" +
			"the linked issues and queues the comments on issues whose findings were mitigated or\n" +
			"reported again; the server's job runner sends them. For an operator who fixed a\n" +
			"connection and does not want to wait, and for the end-to-end tests. A connection\n" +
			"that the server is synchronizing is waited for. Exits with an error when a\n" +
			"connection failed; the failure is also shown on the connection.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			ring, err := loadSecrets(cfg.Secrets)
			if err != nil {
				return err
			}
			client, err := app.IntegrationsClient(ctx, cfg.Integrations, logger)
			if err != nil {
				return err
			}
			db, err := database.Open(ctx, cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()
			svc := jira.NewService(jira.Options{
				DB: db, Authorizer: authz.System{}, Secrets: ring, HTTP: client, Queue: jobs.NewQueue(db),
				Logger: logger, PublicURL: cfg.Server.PublicURL,
			})
			results, err := svc.SyncWaiting(ctx, wait)
			if err != nil {
				return err
			}
			var failed error
			for _, r := range results {
				switch {
				case r.Skipped:
					failed = errors.Join(failed, fmt.Errorf("connection %d: still synchronized by another run", r.ConnectionID))
				case r.Err != nil:
					failed = errors.Join(failed, fmt.Errorf("connection %d: %w", r.ConnectionID, r.Err))
				default:
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Connection %d synchronized.\n", r.ConnectionID); err != nil {
						return err
					}
				}
			}
			if len(results) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No enabled Jira connection.")
				return err
			}
			return failed
		},
	}
	cmd.Flags().DurationVar(&wait, "wait", 2*time.Minute, "how long to wait for a connection that another run is synchronizing")
	return cmd
}
