package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/app"
	"github.com/synt0x-lab/triagex/internal/buildinfo"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/logging"
)

func newServeCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the TriageX server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, logger, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			return app.Serve(cmd.Context(), cfg, logger)
		},
	}
}

func newMigrateCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Manage the database schema",
	}

	cmd.AddCommand(
		&cobra.Command{
			Use:   "up",
			Short: "Apply all pending migrations (as database.migrate_user)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, logger, err := loadConfig(flags, cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				// The schema belongs to the migration account; the application account
				// cannot change it.
				if cfg.Database.MigrateUser == "" {
					return errors.New("database.migrate_user is not set: migrations run as the account that owns the schema, " +
						"not as the application account (docs/guides/operations.md)")
				}
				db, err := database.Open(cmd.Context(), cfg.Database.Migration())
				if err != nil {
					return err
				}
				defer db.Close()
				return database.Migrate(cmd.Context(), db, logger)
			},
		},
		&cobra.Command{
			Use:   "status",
			Short: "Show the state of all migrations",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				db, err := database.Open(cmd.Context(), cfg.Database)
				if err != nil {
					return err
				}
				defer db.Close()

				statuses, err := database.Status(cmd.Context(), db)
				if err != nil {
					return err
				}
				tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
				fmt.Fprintln(tw, "VERSION\tSTATE\tFILE")
				for _, s := range statuses {
					state := "pending"
					if s.Applied {
						state = "applied"
					}
					fmt.Fprintf(tw, "%d\t%s\t%s\n", s.Version, state, s.File)
				}
				return tw.Flush()
			},
		},
	)
	return cmd
}

func newOpenAPICommand() *cobra.Command {
	var format, output string

	cmd := &cobra.Command{
		Use:   "openapi",
		Short: "Print the OpenAPI description of the REST API",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defaults := config.Default()
			_, api, err := httpapi.NewRouter(httpapi.Options{
				Logger: logging.New(defaults.Log, cmd.ErrOrStderr()),
				// The description documents the production cookie name.
				Cookie: v1.SessionCookie{Secure: defaults.Auth.SecureCookie},
			})
			if err != nil {
				return err
			}

			var b []byte
			switch format {
			case "yaml":
				b, err = api.OpenAPI().YAML()
			case "json":
				b, err = json.MarshalIndent(api.OpenAPI(), "", "  ")
			default:
				return fmt.Errorf("unsupported format %q (use yaml or json)", format)
			}
			if err != nil {
				return fmt.Errorf("rendering OpenAPI: %w", err)
			}

			if output == "" || output == "-" {
				_, err = cmd.OutOrStdout().Write(b)
				return err
			}
			if err := os.MkdirAll(filepath.Dir(output), 0o750); err != nil {
				return fmt.Errorf("creating output directory: %w", err)
			}
			return os.WriteFile(output, b, 0o644) //nolint:gosec // G306: public API description, not sensitive.
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "yaml", "output format: yaml or json")
	cmd.Flags().StringVarP(&output, "output", "o", "", "output file (default: stdout)")
	return cmd
}

func newHealthcheckCommand(flags *globalFlags) *cobra.Command {
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Probe the local server's liveness endpoint (for container health checks)",
		Long: "Probe the local server's liveness endpoint. Exits non-zero if the server is unhealthy.\n" +
			"Intended for container images without a shell or curl (e.g. distroless).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			url, err := localURL(cfg.Server.Addr, "/healthz")
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
			if err != nil {
				return err
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return fmt.Errorf("healthcheck: %w", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("healthcheck: unexpected status %d", resp.StatusCode)
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "request timeout")
	return cmd
}

// localURL turns a listen address such as ":8080" or "0.0.0.0:8080" into a
// loopback URL that can be used to reach the server from the same host.
func localURL(addr, path string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid server address %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + path, nil
}

func newVersionCommand() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := buildinfo.Get()
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), info.String())
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output as JSON")
	return cmd
}
