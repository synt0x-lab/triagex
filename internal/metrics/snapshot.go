package metrics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/metrics/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// JobSnapshot is the kind of the periodic job that writes the daily snapshots of the
// trends.
const JobSnapshot = "metrics.snapshot"

const (
	// snapshotLock serializes the job and the backfill.
	snapshotLock = "metrics/snapshot"
	// backfillWait is how long the backfill waits for a running snapshot.
	backfillWait = time.Minute
	// liveWindow is how long after midnight the job captures the previous day live;
	// later, the live state has moved on and the day is reconstructed.
	liveWindow = time.Hour
	// MaxTrendDays is the longest trend and the furthest the reconstruction goes back
	// (two years, inclusive of both ends).
	MaxTrendDays = 731
	// daysPerWrite bounds the days written in one transaction.
	daysPerWrite = 100
)

// SnapshotResult reports what a snapshot run wrote.
type SnapshotResult struct {
	// Captured is the day captured live, if any.
	Captured time.Time
	// Reconstructed is the number of days reconstructed.
	Reconstructed int
	// Skipped is set when another run held the lock.
	Skipped bool
}

// Snapshot writes the previous UTC day once: live within the first hour of
// the day, reconstructed later. Days missed since the latest written day (at most two
// years back) are reconstructed first. A run that finds another one running returns
// at once.
func (s *Service) Snapshot(ctx context.Context) (SnapshotResult, error) {
	var res SnapshotResult
	err := database.WithLock(ctx, s.db, snapshotLock, 0, func() error {
		var err error
		res, err = s.snapshot(ctx)
		return err
	})
	if errors.Is(err, database.ErrLockTimeout) {
		return SnapshotResult{Skipped: true}, nil
	}
	return res, err
}

func (s *Service) snapshot(ctx context.Context) (SnapshotResult, error) {
	var res SnapshotResult
	now := s.now()
	today := dayOf(now)
	yesterday := today.Add(-day)
	latest, err := db.New(s.db).LatestDay(ctx)
	if err != nil {
		return res, fmt.Errorf("metrics: reading the latest snapshot: %w", err)
	}
	if len(latest) > 0 && !latest[0].Before(yesterday) {
		return res, nil
	}

	var missed []time.Time
	if len(latest) > 0 {
		from := latest[0].Add(day)
		if oldest := today.Add(-MaxTrendDays * day); from.Before(oldest) {
			from = oldest
		}
		for d := from; d.Before(yesterday); d = d.Add(day) {
			missed = append(missed, d)
		}
	}
	live := now.Sub(today) < liveWindow
	if !live {
		missed = append(missed, yesterday)
	}
	if len(missed) > 0 {
		if err := s.writeDays(ctx, missed, false, now); err != nil {
			return res, err
		}
		res.Reconstructed = len(missed)
	}
	if live {
		if err := s.writeDays(ctx, []time.Time{yesterday}, true, now); err != nil {
			return res, err
		}
		res.Captured = yesterday
	}
	return res, nil
}

// BackfillError reports an invalid backfill range.
type BackfillError struct {
	Reason string
}

func (e *BackfillError) Error() string { return "metrics: backfill: " + e.Reason }

// Backfill reconstructs the days from since to until (UTC days, inclusive) that were
// not captured live and returns how many it wrote. until may be at most
// yesterday and since at most two years before today. It waits up to a minute for a
// running snapshot.
func (s *Service) Backfill(ctx context.Context, since, until time.Time) (int, error) {
	now := s.now()
	today := dayOf(now)
	since, until = dayOf(since), dayOf(until)
	switch {
	case until.After(today.Add(-day)):
		return 0, &BackfillError{Reason: "the last day must be yesterday (UTC) or earlier"}
	case since.After(until):
		return 0, &BackfillError{Reason: "the first day is after the last"}
	case since.Before(today.Add(-MaxTrendDays * day)):
		return 0, &BackfillError{Reason: fmt.Sprintf("the first day must be within the last %d days", MaxTrendDays)}
	}
	n := 0
	err := database.WithLock(ctx, s.db, snapshotLock, backfillWait, func() error {
		written, err := db.New(s.db).ListDays(ctx, db.ListDaysParams{FromDay: since, ToDay: until})
		if err != nil {
			return fmt.Errorf("metrics: reading the days written: %w", err)
		}
		live := map[time.Time]bool{}
		for _, d := range written {
			if !d.Reconstructed {
				live[dayOf(d.Day)] = true
			}
		}
		var days []time.Time
		for d := since; !d.After(until); d = d.Add(day) {
			if !live[d] {
				days = append(days, d)
			}
		}
		n = len(days)
		if n == 0 {
			return nil
		}
		return s.writeDays(ctx, days, false, now)
	})
	return n, err
}

// writeDays computes and writes the given days (ascending) for every product, then the
// instance sums and the days themselves, which makes them visible. live captures the
// current state as the end of a single day; otherwise the states are reconstructed.
func (s *Service) writeDays(ctx context.Context, days []time.Time, live bool, now time.Time) error {
	if live && len(days) != 1 {
		return errors.New("metrics: a live capture writes one day")
	}
	pq, err := db.Prepare(ctx, s.db)
	if err != nil {
		return fmt.Errorf("metrics: preparing the snapshot queries: %w", err)
	}
	defer pq.Close()

	r := dayRange{From: days[0], N: int(days[len(days)-1].Sub(days[0])/day) + 1}
	for after := int64(0); ; {
		ids, err := pq.ListProductIDs(ctx, db.ListProductIDsParams{AfterID: after, Limit: productBatch})
		if err != nil {
			return fmt.Errorf("metrics: reading products: %w", err)
		}
		for _, id := range ids {
			counts, err := s.productDays(ctx, pq, id, r, live)
			if err != nil {
				return err
			}
			if err := s.writeProductDays(ctx, pq, id, r, days, counts); err != nil {
				return err
			}
		}
		if len(ids) < productBatch {
			break
		}
		after = ids[len(ids)-1]
	}

	for chunk := range slices.Chunk(days, daysPerWrite) {
		err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
			q := pq.WithTx(tx)
			if err := q.DeleteInstanceDaily(ctx, chunk); err != nil {
				return fmt.Errorf("metrics: replacing instance days: %w", err)
			}
			if err := q.DeleteInstanceTTR(ctx, chunk); err != nil {
				return fmt.Errorf("metrics: replacing instance days: %w", err)
			}
			if err := q.SumInstanceDaily(ctx, chunk); err != nil {
				return fmt.Errorf("metrics: summing instance days: %w", err)
			}
			if err := q.SumInstanceTTR(ctx, chunk); err != nil {
				return fmt.Errorf("metrics: summing instance days: %w", err)
			}
			if err := q.DeleteDays(ctx, chunk); err != nil {
				return fmt.Errorf("metrics: recording days: %w", err)
			}
			for _, d := range chunk {
				if err := q.InsertDay(ctx, db.InsertDayParams{Day: d, Reconstructed: !live, WrittenAt: now}); err != nil {
					return fmt.Errorf("metrics: recording day %s: %w", d.Format(time.DateOnly), err)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// productDays computes the days of r for a product: the states live (a single day) or
// reconstructed, the flows from the times on its findings.
func (s *Service) productDays(ctx context.Context, q *db.Queries, productID int64, r dayRange, live bool) ([]dayCounts, error) {
	out := make([]dayCounts, r.N)
	until := r.end()
	if live {
		rows, err := q.CaptureStates(ctx, db.CaptureStatesParams{ProductID: productID, DayEnd: until})
		if err != nil {
			return nil, fmt.Errorf("metrics: capturing product %d: %w", productID, err)
		}
		for _, row := range rows {
			out[0].Active.set(row.Severity, int(row.Active))
			out[0].Overdue.set(row.Severity, int(row.Overdue))
		}
	} else {
		active, overdue, err := s.reconstructStates(ctx, q, productID, r)
		if err != nil {
			return nil, err
		}
		for k := range out {
			out[k].Active, out[k].Overdue = active[k], overdue[k]
		}
	}

	news, err := q.CountNewByDay(ctx, db.CountNewByDayParams{ProductID: productID, FromTime: r.From, UntilTime: until})
	if err != nil {
		return nil, fmt.Errorf("metrics: counting new findings of product %d: %w", productID, err)
	}
	for _, row := range news {
		if k := r.index(row.Day); k >= 0 {
			out[k].New.set(row.Severity, int(row.Findings))
		}
	}
	mitigations, err := q.ListMitigations(ctx, db.ListMitigationsParams{ProductID: productID, FromTime: r.From, UntilTime: until})
	if err != nil {
		return nil, fmt.Errorf("metrics: reading mitigations of product %d: %w", productID, err)
	}
	for _, row := range mitigations {
		sev, ok := levelIndex[severity.Level(row.Severity)]
		if !ok || !row.MitigatedAt.Valid {
			continue
		}
		addMitigation(out, r, &mitigation{
			Severity: sev, FirstSeen: row.FirstSeenAt, MitigatedAt: row.MitigatedAt.Time,
			Due: row.SlaDueAt.Time, InScope: row.InScope == 1,
		})
	}
	return out, nil
}

// reconstructStates computes the active and overdue findings of a product at the end
// of every day of r from the open periods of its occurrences.
func (s *Service) reconstructStates(ctx context.Context, q *db.Queries, productID int64, r dayRange) (active, overdue []Counts, err error) {
	rows, err := q.ListCountedOccurrences(ctx, db.ListCountedOccurrencesParams{ProductID: productID, UntilTime: r.end()})
	if err != nil {
		return nil, nil, fmt.Errorf("metrics: reading occurrences of product %d: %w", productID, err)
	}
	spans := make([]occurrenceSpan, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		sev, ok := levelIndex[severity.Level(row.Severity)]
		if !ok {
			continue
		}
		spans = append(spans, occurrenceSpan{
			FindingID: row.FindingID, VersionID: row.VersionID, FirstSeen: row.FirstSeenAt,
			Mitigated: row.Status == "mitigated", MitigatedAt: row.MitigatedAt.Time,
			Severity: sev, Due: row.SlaDueAt.Time,
		})
	}
	evRows, err := q.ListOccurrenceEvents(ctx, db.ListOccurrenceEventsParams{ProductID: productID, UntilTime: r.end()})
	if err != nil {
		return nil, nil, fmt.Errorf("metrics: reading occurrence events of product %d: %w", productID, err)
	}
	events := make([]occurrenceEvent, 0, len(evRows))
	for _, e := range evRows {
		events = append(events, occurrenceEvent{
			FindingID: e.FindingID, VersionID: e.VersionID.Int64,
			Reopened: e.Type == "occurrence_reopened", At: e.CreatedAt,
		})
	}
	active, overdue = states(r, spans, events)
	return active, overdue, nil
}

// writeProductDays replaces a product's rows of the given days (a subset of r).
func (s *Service) writeProductDays(ctx context.Context, pq *db.Queries, productID int64, r dayRange, days []time.Time, counts []dayCounts) error {
	for chunk := range slices.Chunk(days, daysPerWrite) {
		err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
			q := pq.WithTx(tx)
			if err := q.DeleteDaily(ctx, db.DeleteDailyParams{ProductID: productID, Days: chunk}); err != nil {
				return fmt.Errorf("metrics: replacing days of product %d: %w", productID, err)
			}
			if err := q.DeleteDailyTTR(ctx, db.DeleteDailyTTRParams{ProductID: productID, Days: chunk}); err != nil {
				return fmt.Errorf("metrics: replacing days of product %d: %w", productID, err)
			}
			for _, d := range chunk {
				c := &counts[r.index(d)]
				for i := range c.Active {
					row := db.InsertDailyParams{
						ProductID: productID, Day: d, Severity: string(levelAt(i)),
						Active: count(c.Active[i]), Overdue: count(c.Overdue[i]), New: count(c.New[i]),
						Mitigated: count(c.Mitigated[i]), Remediated: count(c.Remediated[i]),
						RemediatedLate: count(c.RemediatedLate[i]),
					}
					if row.Active == 0 && row.Overdue == 0 && row.New == 0 && row.Mitigated == 0 && row.Remediated == 0 {
						continue
					}
					if err := q.InsertDaily(ctx, row); err != nil {
						return fmt.Errorf("metrics: writing days of product %d: %w", productID, err)
					}
					for b, n := range c.TTR[i] {
						if n == 0 {
							continue
						}
						if err := q.InsertDailyTTR(ctx, db.InsertDailyTTRParams{
							ProductID: productID, Day: d, Severity: string(levelAt(i)), Bucket: int8(b), Findings: count(n),
						}); err != nil {
							return fmt.Errorf("metrics: writing days of product %d: %w", productID, err)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
