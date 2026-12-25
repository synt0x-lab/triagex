package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// ExitBroken is the exit status of `audit verify` when the log was tampered with;
// other errors exit with 1.
const ExitBroken = 3

// ExitError is an error with a specific exit status.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode returns the exit status for an error of Execute: 0 for nil, the code of
// an ExitError, 1 otherwise.
func ExitCode(err error) int {
	var ee *ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.Code
	}
	return 1
}

func newAuditCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Manage the audit key ring and verify the audit log",
	}
	cmd.AddCommand(newAuditKeygenCommand(flags), newAuditVerifyCommand(flags))
	return cmd
}

func newAuditKeygenCommand(flags *globalFlags) *cobra.Command {
	var file string
	var ifMissing bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Add a new key to the audit key ring (audit.keys_file)",
		Long: "Appends a new random 32-byte key to the key ring file, creating it (readable by the\n" +
			"owner only) if needed. New audit events are sealed with the last key of the file;\n" +
			"older keys stay to verify the events they sealed, so never remove a key. Restart\n" +
			"the server to use a new key. Keep a copy of the file off the database host: whoever\n" +
			"has the keys can forge a consistent chain.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
				if err != nil {
					return err
				}
				file = cfg.Audit.KeysFile
			}
			if file == "" {
				return errors.New("no key ring file: set audit.keys_file or use --file")
			}
			if ifMissing {
				if _, err := os.Stat(file); err == nil {
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s exists; no key added.\n", file)
					return err
				}
			}
			id, err := audit.GenerateKey(file)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Added key %s to %s.\n", id, file)
			return err
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "key ring file (default: audit.keys_file)")
	cmd.Flags().BoolVar(&ifMissing, "if-missing", false, "do nothing if the file exists (for first-time setup)")
	return cmd
}

func newAuditVerifyCommand(flags *globalFlags) *cobra.Command {
	var anchor string
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify the audit chain and the digests of the finding history",
		Long: "Recomputes the seal of every audit event with the key ring and the daily digests of\n" +
			"the finding history recorded in the chain. Reports changed, deleted, reordered and\n" +
			"inserted events and changed days of history. Deleting the newest events is only\n" +
			"detected against an anchor: pass a SEQ:HASH printed by an earlier run or found in\n" +
			"the forwarded log (--anchor). Read-only; safe on a running instance.\n" +
			"Exit status: 0 intact, 3 tampered with, 1 the check could not run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var opts audit.VerifyOptions
			if anchor != "" {
				h, err := audit.ParseHead(anchor)
				if err != nil {
					return err
				}
				opts.Anchor = &h
			}
			cfg, _, err := loadConfig(flags, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			ring, err := loadKeyRing(cfg.Audit)
			if err != nil {
				return err
			}
			db, err := database.Open(cmd.Context(), cfg.Database)
			if err != nil {
				return err
			}
			defer db.Close()

			out := cmd.OutOrStdout()
			opts.Problem = func(p audit.Problem) { _, _ = fmt.Fprintln(out, p) }
			rep, err := audit.Verify(cmd.Context(), db, ring, opts)
			if err != nil {
				return err
			}
			if rep.Problems > 0 {
				return &ExitError{Code: ExitBroken, Err: fmt.Errorf("the audit log was tampered with: %d problems "+
					"(%d events, %d days of finding history checked)", rep.Problems, rep.Events, rep.Digests)}
			}
			_, err = fmt.Fprintf(out, "The audit log is intact: %d events, %d days of finding history.\nHead: %s\n",
				rep.Events, rep.Digests, rep.Head)
			return err
		},
	}
	cmd.Flags().StringVar(&anchor, "anchor", "", "a SEQ:HASH recorded earlier that must still be in the chain")
	return cmd
}

// loadKeyRing reads the key ring of the configuration.
func loadKeyRing(cfg config.AuditConfig) (*audit.KeyRing, error) {
	if cfg.KeysFile == "" {
		return nil, audit.ErrNoKeyRing
	}
	return audit.LoadKeyRing(cfg.KeysFile)
}

// installKeyRing installs the key ring of the configuration, for the commands that
// write audit events.
func installKeyRing(cfg config.AuditConfig) error {
	ring, err := loadKeyRing(cfg)
	if err != nil {
		return err
	}
	audit.InstallKeyRing(ring)
	return nil
}
