package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/metrics"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

func newMetricsCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "metrics",
		Short: "Maintain the dashboard metrics",
	}
	cmd.AddCommand(newMetricsBackfillCommand(flags))
	return cmd
}

func newMetricsBackfillCommand(flags *globalFlags) *cobra.Command {
	var since, until string
	cmd := &cobra.Command{
		Use:   "backfill",
		Short: "Reconstruct trend days from the findings' history",
		Long: "Reconstructs the daily trend snapshots of the days from --since to\n" +
			"--until (UTC, inclusive; --until defaults to yesterday) from the times on the\n" +
			"findings and the mitigation history of their occurrences. Days captured live by\n" +
			"the metrics.snapshot job are never overwritten; earlier reconstructions are\n" +
			"replaced. Reconstructed days use today's severities, triage states and version\n" +
			"states and are marked as approximate. Goes back at most two years. Safe to run\n" +
			"on a live instance; waits up to a minute for a running snapshot.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			from, err := time.Parse(time.DateOnly, since)
			if err != nil {
				return fmt.Errorf("--since: want a date (YYYY-MM-DD): %w", err)
			}
			to := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
			if until != "" {
				if to, err = time.Parse(time.DateOnly, until); err != nil {
					return fmt.Errorf("--until: want a date (YYYY-MM-DD): %w", err)
				}
			}
			cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			db, err := database.Open(cmd.Context(), cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()

			svc := metrics.NewService(metrics.Options{DB: db, Authorizer: authz.System{}})
			start := time.Now()
			n, err := svc.Backfill(cmd.Context(), from, to)
			var be *metrics.BackfillError
			if errors.As(err, &be) {
				return fmt.Errorf("%s", be.Reason)
			}
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Reconstructed %d days from %s to %s in %s.\n",
				n, from.Format(time.DateOnly), to.Format(time.DateOnly), time.Since(start).Round(time.Millisecond))
			return err
		},
	}
	cmd.Flags().StringVar(&since, "since", "", "first day to reconstruct (YYYY-MM-DD, UTC)")
	cmd.Flags().StringVar(&until, "until", "", "last day to reconstruct (YYYY-MM-DD, UTC; default yesterday)")
	_ = cmd.MarkFlagRequired("since")
	return cmd
}
