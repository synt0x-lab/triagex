package importer

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// JobReportRetention is the kind of the periodic job that deletes old reports.
const JobReportRetention = "scan.report_retention"

// retentionBatch is the number of reports deleted per round.
const retentionBatch = 100

// expiredReport is a report to delete.
type expiredReport struct {
	id  int64
	key string
}

// retentionJob deletes stored reports (the scans stay and record when and why their
// report was deleted; downloads then answer 410):
//
//   - reports with secrets uploaded longer than Limits.SecretReportRetention ago,
//     including the last applied report of each scan scope;
//   - other reports of finished scans uploaded longer than Limits.ReportRetention ago,
//     except the last applied report of each scan scope.
//
// A file is deleted before its scan is marked, so a crash in between leaves a scan
// that still claims its report: the next run deletes the (missing) file again and
// marks it, and downloads already treat a missing file as deleted.
func (s *Service) retentionJob(ctx context.Context, _ jobs.Job) error {
	q := db.New(s.db)
	if s.limits.SecretReportRetention > 0 {
		cutoff := s.now().Add(-s.limits.SecretReportRetention)
		err := s.deleteReports(ctx, DeletedBySecretRetention, s.limits.SecretReportRetention, cutoff,
			func(ctx context.Context) ([]expiredReport, error) {
				rows, err := q.ListExpiredSecretReports(ctx, db.ListExpiredSecretReportsParams{Cutoff: cutoff, Limit: retentionBatch})
				out := make([]expiredReport, 0, len(rows))
				for _, r := range rows {
					out = append(out, expiredReport{r.ID, r.ReportKey})
				}
				return out, err
			})
		if err != nil {
			return err
		}
	}
	if s.limits.ReportRetention > 0 {
		cutoff := s.now().Add(-s.limits.ReportRetention)
		return s.deleteReports(ctx, DeletedByRetention, s.limits.ReportRetention, cutoff,
			func(ctx context.Context) ([]expiredReport, error) {
				rows, err := q.ListExpiredReports(ctx, db.ListExpiredReportsParams{Cutoff: cutoff, Limit: retentionBatch})
				out := make([]expiredReport, 0, len(rows))
				for _, r := range rows {
					out = append(out, expiredReport{r.ID, r.ReportKey})
				}
				return out, err
			})
	}
	return nil
}

// deleteReports deletes the reports that list returns, batch by batch, until it
// returns fewer than a full batch.
func (s *Service) deleteReports(ctx context.Context, reason DeletionReason, retention time.Duration, cutoff time.Time,
	list func(context.Context) ([]expiredReport, error),
) error {
	q := db.New(s.db)
	var deleted int
	for {
		rows, err := list(ctx)
		if err != nil {
			return fmt.Errorf("listing expired reports (%s): %w", reason, err)
		}
		for _, r := range rows {
			if err := s.store.Delete(ctx, r.key); err != nil {
				return fmt.Errorf("deleting the report of scan %d: %w", r.id, err)
			}
			if _, err := q.MarkReportDeleted(ctx, db.MarkReportDeletedParams{
				DeletedAt: nullTime(s.now()), Reason: nullString(string(reason)), ID: r.id,
			}); err != nil {
				return fmt.Errorf("marking the report of scan %d deleted: %w", r.id, err)
			}
			deleted++
		}
		if len(rows) < retentionBatch {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if deleted > 0 {
		s.log.InfoContext(ctx, "deleted expired reports", "deleted", deleted, "reason", string(reason),
			"retention", retention.String(), "cutoff", cutoff.Format(time.RFC3339))
	}
	return nil
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}
