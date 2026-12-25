package cli

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/risk"
)

func newFindingsCommand(flags *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "Maintain findings",
	}
	cmd.AddCommand(newFindingsVerifyCommand(flags))
	return cmd
}

// errInconsistent makes `findings verify` exit with an error status.
var errInconsistent = errors.New("inconsistent findings found")

func newFindingsVerifyCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check the summary columns of findings against their occurrences",
		Long: "Compares the product and the occurrence counts stored on each finding (used by the\n" +
			"findings list) with the assets and occurrences they are derived from, and prints\n" +
			"every finding that does not match, as well as findings whose pending triage proposal\n" +
			"does not match the proposals and findings whose risk score does not match the risk\n" +
			"policy (products waiting for the risk.recompute job are skipped), and findings with an\n" +
			"unknown source type or a source type that does not match their manual finding row.\n" +
			"Read-only; safe to run on a live instance (a\n" +
			"finding changed by a running import may be reported once; run it again).\n" +
			"Exits with an error status if a mismatch is found.",
		Args: cobra.NoArgs,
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

			svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}})
			out := cmd.OutOrStdout()
			var bad int
			checked, err := svc.Verify(cmd.Context(), func(i finding.Inconsistency) error {
				bad++
				_, err := fmt.Fprintf(out,
					"finding %d: product %d (asset's product %d), occurrences %d (actual %d), open %d (actual %d), active %d (actual %d), active on counted versions %d (actual %d), mitigated at %s%s, fix %s (actual %s), occurrences with a wrong fix state %d\n",
					i.FindingID, i.ProductID, i.AssetProductID, i.OccurrenceCount, i.Occurrence, i.OpenCount, i.Open,
					i.ActiveCount, i.Active, i.CountedActiveCount, i.CountedActive, mitigatedAt(i.MitigatedAt),
					wrongMark(i.MitigatedAtWrong), i.FixState, i.ActualFixState, i.WrongOccurrenceFixStates)
				return err
			})
			if err != nil {
				return err
			}
			// Pending proposals.
			n, err := svc.VerifyProposals(cmd.Context(), func(i finding.ProposalInconsistency) error {
				_, err := fmt.Fprintf(out, "finding %d: pending proposal %d does not match the proposals\n", i.FindingID, i.ProposalID)
				return err
			})
			if err != nil {
				return err
			}
			bad += n
			// Source types: kept by the application since the CHECK was
			// dropped.
			if _, err := svc.VerifySourceTypes(cmd.Context(), func(i finding.SourceTypeInconsistency) error {
				bad++
				_, err := fmt.Fprintf(out, "finding %d: source type %q, manual finding row %v\n", i.FindingID, i.SourceType, i.HasManualRow)
				return err
			}); err != nil {
				return err
			}
			// Risk scores, outside a pending recompute.
			if _, err := risk.Verify(cmd.Context(), db, func(i risk.Inconsistency) error {
				bad++
				_, err := fmt.Fprintf(out, "finding %d: risk score %d (actual %d), risk row of product %d (finding's product %d)\n",
					i.FindingID, i.Stored, i.Score, i.ProductID, i.FindingProductID)
				return err
			}); err != nil {
				return err
			}
			if bad > 0 {
				return fmt.Errorf("%w: %d (finding IDs up to %d checked)", errInconsistent, bad, checked)
			}
			_, err = fmt.Fprintf(out, "All findings are consistent (finding IDs up to %d checked).\n", checked)
			return err
		},
	}
}

// mitigatedAt prints a finding's stored mitigation time.
func mitigatedAt(t sql.NullTime) string {
	if !t.Valid {
		return "none"
	}
	return t.Time.UTC().Format(time.RFC3339Nano)
}

// wrongMark flags a stored value that does not match the occurrences.
func wrongMark(wrong bool) string {
	if wrong {
		return " (wrong)"
	}
	return ""
}
