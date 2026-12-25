// Package cli implements the `triagex` command-line interface.
package cli

import (
	"context"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/logging"
)

// globalFlags are shared by all subcommands.
type globalFlags struct {
	configFile string
}

// Execute runs the CLI with the given arguments.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cmd := newRootCommand(stdout, stderr)
	cmd.SetArgs(args)
	return cmd.ExecuteContext(ctx)
}

func newRootCommand(stdout, stderr io.Writer) *cobra.Command {
	flags := &globalFlags{}

	root := &cobra.Command{
		Use:           "triagex",
		Short:         "TriageX – open-source vulnerability management and triage platform",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	root.PersistentFlags().StringVarP(&flags.configFile, "config", "c", os.Getenv(config.EnvPrefix+"CONFIG"),
		"path to a YAML configuration file (env: TRIAGEX_CONFIG)")

	root.AddCommand(
		newServeCommand(flags),
		newMigrateCommand(flags),
		newUserCommand(flags),
		newRoleCommand(flags),
		newFindingsCommand(flags),
		newMetricsCommand(flags),
		newAuditCommand(flags),
		newSecretsCommand(flags),
		newEmailCommand(flags),
		newAuthCommand(flags),
		newJiraCommand(flags),
		newIntelCommand(flags),
		newOpenAPICommand(),
		newHealthcheckCommand(flags),
		newVersionCommand(),
	)
	return root
}

// loadConfig loads configuration and builds the logger. Logs go to stderr so
// that command output on stdout stays machine-readable.
func loadConfig(flags *globalFlags, stderr io.Writer) (config.Config, *slog.Logger, error) {
	cfg, err := config.Load(config.LoadOptions{File: flags.configFile})
	if err != nil {
		return config.Config{}, nil, err
	}
	logger := logging.New(cfg.Log, stderr)
	slog.SetDefault(logger)
	return cfg, logger, nil
}
