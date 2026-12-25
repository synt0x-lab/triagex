package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/intel"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

func newIntelCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "intel",
		Short: "Manage the vulnerability intelligence (CISA KEV, FIRST EPSS)",
	}
	cmd.AddCommand(newIntelLoadCommand(flags))
	return cmd
}

func newIntelLoadCommand(flags *globalFlags) *cobra.Command {
	var kevFile, epssFile string
	var force bool
	cmd := &cobra.Command{
		Use:   "load",
		Short: "Load a KEV catalog or EPSS scores file",
		Long: "Validates the files and stages them, like an upload on the settings page; the\n" +
			"server's job runner makes them current and updates the findings within minutes.\n" +
			"For instances without internet access: download the files elsewhere and bring them\n" +
			"in. --kev takes known_exploited_vulnerabilities.json of CISA, --epss the\n" +
			"epss_scores-YYYY-MM-DD.csv.gz file of FIRST (gzip-compressed or not).\n\n" +
			"A file with less than half the entries of the current data, or an older date, is\n" +
			"refused unless --force. Each load is recorded in the audit log with the actor\n" +
			"\"system\" and the file's SHA-256.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if kevFile == "" && epssFile == "" {
				return errors.New("give --kev, --epss or both")
			}
			files := map[intel.Kind]string{intel.KindKEV: kevFile, intel.KindEPSS: epssFile}
			data := map[intel.Kind][]byte{}
			for _, k := range intel.Kinds {
				if files[k] == "" {
					continue
				}
				b, err := readLimited(files[k], intel.MaxFileSize)
				if err != nil {
					return err
				}
				data[k] = b
			}
			cfg, logger, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			// Loads are audited, sealed with the key ring.
			if err := installKeyRing(cfg.Audit); err != nil {
				return err
			}
			ctx := cmd.Context()
			db, err := database.Open(ctx, cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()
			svc := intel.NewService(intel.Options{DB: db, Authorizer: authz.System{}, Queue: jobs.NewQueue(db), Logger: logger})
			for _, k := range intel.Kinds {
				if data[k] == nil {
					continue
				}
				res, err := svc.Load(ctx, intel.LoadRequest{Kind: k, Data: data[k], Source: intel.SourceCLI, Force: force})
				if err != nil {
					return fmt.Errorf("%s: %w", files[k], describeIntelError(err))
				}
				l := res.Load
				msg := fmt.Sprintf("%s: %d entries of %s (%s), staged as load %d; the server applies it within minutes.\n",
					k, l.Entries, l.FileDate.Format("2006-01-02"), l.FileVersion, l.ID)
				if res.Unchanged {
					msg = fmt.Sprintf("%s: unchanged, the file is load %d.\n", k, l.ID)
				}
				if _, err := fmt.Fprint(cmd.OutOrStdout(), msg); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&kevFile, "kev", "", "CISA KEV catalog (JSON)")
	cmd.Flags().StringVar(&epssFile, "epss", "", "FIRST EPSS scores (CSV, gzip-compressed or not)")
	cmd.Flags().BoolVar(&force, "force", false, "load a file with far fewer entries than the current data, or an older one")
	return cmd
}

// readLimited reads a file of at most limit bytes.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator's file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, limit>>20)
	}
	return b, nil
}

func describeIntelError(err error) error {
	var ie *intel.ImplausibleError
	if errors.As(err, &ie) {
		return fmt.Errorf("%s; load it with --force if it is right", ie.Reason)
	}
	return err
}
