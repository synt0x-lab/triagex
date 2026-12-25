package intel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/intel/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/risk"
)

// Job kinds.
const (
	// JobApply makes the newest staged load of each kind current and moves the
	// findings to it. Every load enqueues it; it is also periodic, to finish an
	// interrupted run.
	JobApply = "intel.apply"
	// JobDownload downloads the files when the download is enabled (periodic).
	JobDownload = "intel.download"
	// JobCheck announces stale data and a failing download, and cleans up (periodic).
	JobCheck = "intel.check"
)

// JobHandlers returns the handlers of the intelligence jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobApply:    {Run: func(ctx context.Context, _ jobs.Job) error { _, err := s.Apply(ctx); return err }},
		JobDownload: {Run: func(ctx context.Context, _ jobs.Job) error { return s.Download(ctx) }},
		JobCheck:    {Run: func(ctx context.Context, _ jobs.Job) error { return s.Check(ctx) }},
	}
}

const (
	// cveBatch is the number of CVEs per findings update.
	cveBatch = 250
	// findingBatch bounds the findings one update statement changes. With 2,000, the
	// longest transaction of the first EPSS load over 5 million findings varied between
	// 0.3 and 1.6 s (during the purge of a large delete); 1,000 keep it below 1 s.
	findingBatch = 1000
	// bulkCVEs is the number of CVEs with a changed EPSS band from which the findings
	// are walked in ID order instead of by CVE (moveEPSSBulk). By CVE, the findings
	// of a batch lie anywhere: scoring them writes the scores' indexes at
	// random places, and the first EPSS file over 5.3 million findings took 3 to 3.5
	// minutes with transactions of up to 2 s. A daily file changes about 10,000.
	bulkCVEs = 50_000
	// epssChunk is the number of EPSS rows read per comparison query.
	epssChunk = 10_000
	// switchWait bounds how long the job tries to take a kind's state from imports.
	switchWait = 2 * time.Minute
)

// ApplyStats are what an apply run did.
type ApplyStats struct {
	// Activated are the loads made current.
	Activated []int64
	// CVEs whose KEV membership or EPSS band changed; Findings the findings updated.
	CVEs     int
	Findings int
	// Busy: another run holds the lock.
	Busy bool
}

// Apply makes the newest staged load of each kind current and updates the findings
// whose CVE entered or left KEV, or whose EPSS band changed. One run at a time.
func (s *Service) Apply(ctx context.Context) (ApplyStats, error) {
	var st ApplyStats
	err := database.WithLock(ctx, s.db, "intel/apply", 0, func() error {
		for _, k := range Kinds {
			if err := s.applyKind(ctx, k, &st); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, database.ErrLockTimeout) {
		st.Busy = true
		return st, nil
	}
	return st, err
}

func (s *Service) applyKind(ctx context.Context, k Kind, st *ApplyStats) error {
	q := db.New(s.db)
	for {
		state, err := s.stateOf(ctx, q, k)
		if err != nil {
			return err
		}
		// First finish moving the findings to the current load: a switch while they
		// are half-way would compare the next load with the wrong one.
		if state.CurrentLoadID != state.FindingsLoadID {
			if err := s.moveFindings(ctx, k, state.FindingsLoadID, state.CurrentLoadID.Int64, st); err != nil {
				return err
			}
			if err := q.SetFindingsLoad(ctx, db.SetFindingsLoadParams{LoadID: state.CurrentLoadID, Kind: string(k)}); err != nil {
				return fmt.Errorf("intel: recording the applied load: %w", err)
			}
			continue
		}
		staged, err := q.LatestStaged(ctx, string(k))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("intel: reading the staged loads: %w", err)
		}
		if err := s.switchTo(ctx, k, staged.ID, state.CurrentLoadID); err != nil {
			return err
		}
		st.Activated = append(st.Activated, staged.ID)
	}
}

func (s *Service) stateOf(ctx context.Context, q *db.Queries, k Kind) (db.IntelState, error) {
	states, err := q.GetStates(ctx)
	if err != nil {
		return db.IntelState{}, fmt.Errorf("intel: reading the state: %w", err)
	}
	for i := range states {
		if states[i].Kind == string(k) {
			return states[i], nil
		}
	}
	return db.IntelState{}, fmt.Errorf("intel: no state of %s (the migrations insert it)", k)
}

// ImportLock is the statement with which imports read the current loads and hold
// them until they commit (finding.Import). It reads through PRIMARY: the columns are
// covered by the index of current_load_id, and shared locks on that index's records
// would not conflict with switchTo's FOR UPDATE NOWAIT on the rows (they would block
// its update instead, measured).
const ImportLock = "SELECT kind, current_load_id FROM intel_state FORCE INDEX (PRIMARY) FOR SHARE"

// switchTo makes a staged load current. The state row is locked without waiting:
// an import holds it FOR SHARE from its first new finding with a CVE to its commit,
// so when the lock is granted, every finding inserted with the old load's values is
// committed and the comparison that follows sees it. Imports that start later use
// the new load. A waiting exclusive lock would queue new imports behind the longest
// running one, so the job retries instead.
func (s *Service) switchTo(ctx context.Context, k Kind, id int64, old sql.NullInt64) error {
	// Wall-clock time: the service's clock is fixed in tests.
	deadline := time.Now().Add(s.switchWait)
	for {
		err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
			q := db.New(tx)
			if _, err := q.GetStateForUpdate(ctx, string(k)); err != nil {
				return err
			}
			if err := q.SetCurrentLoad(ctx, db.SetCurrentLoadParams{LoadID: sql.NullInt64{Int64: id, Valid: true}, Kind: string(k)}); err != nil {
				return err
			}
			if err := q.ActivateLoad(ctx, db.ActivateLoadParams{ActivatedAt: sql.NullTime{Time: s.now(), Valid: true}, ID: id}); err != nil {
				return err
			}
			if old.Valid {
				if err := q.SetLoadState(ctx, db.SetLoadStateParams{State: "replaced", ID: old.Int64}); err != nil {
					return err
				}
			}
			return q.DiscardStagedBefore(ctx, db.DiscardStagedBeforeParams{Kind: string(k), ID: id})
		})
		if err == nil {
			s.log.InfoContext(ctx, "intelligence load made current", "kind", k, "load", id)
			return nil
		}
		if !database.IsLockNowait(err) {
			return fmt.Errorf("intel: making load %d current: %w", id, err)
		}
		if time.Now().After(deadline) {
			// The job is retried; imports go on meanwhile.
			return fmt.Errorf("intel: imports kept the %s state locked for %s; retrying later", k, s.switchWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// moveFindings updates the findings from the values of load from (none when not
// valid) to those of load to.
func (s *Service) moveFindings(ctx context.Context, k Kind, from sql.NullInt64, to int64, st *ApplyStats) error {
	q := db.New(s.db)
	if k == KindKEV {
		added, err := q.ListKEVAdded(ctx, db.ListKEVAddedParams{NewLoad: to, OldLoad: from})
		if err != nil {
			return fmt.Errorf("intel: comparing KEV loads: %w", err)
		}
		var removed []string
		if from.Valid {
			if removed, err = q.ListKEVRemoved(ctx, db.ListKEVRemovedParams{OldLoad: from.Int64, NewLoad: sql.NullInt64{Int64: to, Valid: true}}); err != nil {
				return fmt.Errorf("intel: comparing KEV loads: %w", err)
			}
		}
		st.CVEs += len(added) + len(removed)
		for _, set := range []struct {
			cves []string
			kev  bool
		}{{added, true}, {removed, false}} {
			for b := range slices.Chunk(set.cves, cveBatch) {
				n, err := s.setKEV(ctx, b, set.kev)
				st.Findings += n
				if err != nil {
					return err
				}
			}
		}
		return nil
	}

	// EPSS: many changed bands (the first file, a new model) are applied by walking
	// the findings; few by CVE.
	changed, err := s.countChangedBands(ctx, q, from, to)
	if err != nil {
		return err
	}
	if changed >= s.bulkCVEs {
		st.CVEs += changed
		return s.moveEPSSBulk(ctx, to, st)
	}
	// The changed bands of the new load, chunk by chunk in CVE order.
	byBand := map[string][]string{}
	flush := func(force bool) error {
		for band, cves := range byBand {
			if len(cves) < cveBatch && !force {
				continue
			}
			for b := range slices.Chunk(cves, cveBatch) {
				n, err := s.setBand(ctx, b, sql.NullString{String: band, Valid: band != ""})
				st.Findings += n
				if err != nil {
					return err
				}
			}
			delete(byBand, band)
		}
		return nil
	}
	after := ""
	for {
		rows, err := q.ListEPSSChunk(ctx, db.ListEPSSChunkParams{OldLoad: from, NewLoad: to, After: after, Limit: epssChunk})
		if err != nil {
			return fmt.Errorf("intel: comparing EPSS loads: %w", err)
		}
		for _, r := range rows {
			if !r.OldBand.Valid || !sameDecimal(r.OldBand.String, r.Band) {
				byBand[r.Band] = append(byBand[r.Band], r.Cve)
				st.CVEs++
			}
		}
		if err := flush(false); err != nil {
			return err
		}
		if len(rows) < epssChunk {
			break
		}
		after = rows[len(rows)-1].Cve
	}
	// CVEs the new load no longer scores lose their band.
	if from.Valid {
		after = ""
		for {
			rows, err := q.ListEPSSRemovedChunk(ctx, db.ListEPSSRemovedChunkParams{
				NewLoad: sql.NullInt64{Int64: to, Valid: true}, OldLoad: from.Int64, After: after, Limit: epssChunk,
			})
			if err != nil {
				return fmt.Errorf("intel: comparing EPSS loads: %w", err)
			}
			for _, r := range rows {
				if !r.Kept {
					byBand[""] = append(byBand[""], r.Cve)
					st.CVEs++
				}
			}
			if err := flush(false); err != nil {
				return err
			}
			if len(rows) < epssChunk {
				break
			}
			after = rows[len(rows)-1].Cve
		}
	}
	return flush(true)
}

// countChangedBands counts the CVEs whose EPSS band differs between the loads, or
// that only one of them scores.
func (s *Service) countChangedBands(ctx context.Context, q *db.Queries, from sql.NullInt64, to int64) (int, error) {
	n := 0
	for after := ""; ; {
		rows, err := q.ListEPSSChunk(ctx, db.ListEPSSChunkParams{OldLoad: from, NewLoad: to, After: after, Limit: epssChunk})
		if err != nil {
			return 0, fmt.Errorf("intel: comparing EPSS loads: %w", err)
		}
		for _, r := range rows {
			if !r.OldBand.Valid || !sameDecimal(r.OldBand.String, r.Band) {
				n++
			}
		}
		if len(rows) < epssChunk {
			break
		}
		after = rows[len(rows)-1].Cve
	}
	if !from.Valid {
		return n, nil
	}
	for after := ""; ; {
		rows, err := q.ListEPSSRemovedChunk(ctx, db.ListEPSSRemovedChunkParams{
			NewLoad: sql.NullInt64{Int64: to, Valid: true}, OldLoad: from.Int64, After: after, Limit: epssChunk,
		})
		if err != nil {
			return 0, fmt.Errorf("intel: comparing EPSS loads: %w", err)
		}
		for _, r := range rows {
			if !r.Kept {
				n++
			}
		}
		if len(rows) < epssChunk {
			break
		}
		after = rows[len(rows)-1].Cve
	}
	return n, nil
}

// moveEPSSBulk gives every finding with a vulnerability ID the EPSS band of load to,
// walking the findings in ID order, findingBatch at a time, each batch in its own
// READ COMMITTED transaction that compares the findings' bands with the load,
// writes the changed ones and scores them again. Neighboring findings share pages,
// so this writes far fewer places than the same changes by CVE. It compares with
// what the findings hold, not with the previous load, so it also repairs rows that
// were out of step.
//
// authz: unscoped: job: the intel.apply job changes every finding whose EPSS band
// changed; the statements are built from constants.
func (s *Service) moveEPSSBulk(ctx context.Context, to int64, st *ApplyStats) error {
	for after := int64(0); ; {
		var last int64
		var n int
		err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			// The end of the next batch of findings with a vulnerability ID.
			var end sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT MAX(id) FROM (SELECT id FROM findings
WHERE id > ? AND vulnerability_id <> '' ORDER BY id LIMIT ?) b`, after, findingBatch).Scan(&end); err != nil {
				return err
			}
			if !end.Valid {
				return nil
			}
			last, n = end.Int64, 0
			c, err := bandChanges(ctx, tx, to, after, last)
			if err != nil {
				return err
			}
			set, clear, ids, products := c.set, c.clear, c.ids, c.products
			if len(ids) == 0 {
				return nil
			}
			if n := len(set) / 4; n > 0 {
				values := strings.TrimSuffix(strings.Repeat("(?,?,?,?),", n), ",")
				//nolint:gosec // G202: only placeholders are concatenated; values are bound.
				if _, err := tx.ExecContext(ctx, "INSERT INTO finding_intel (finding_id, product_id, vulnerability_id, epss_band) VALUES "+
					values+" AS new ON DUPLICATE KEY UPDATE epss_band = new.epss_band", set...); err != nil {
					return err
				}
			}
			if len(clear) > 0 {
				byID := placeholders(len(clear))
				for _, stmt := range []string{
					"DELETE FROM finding_intel WHERE finding_id IN " + byID + " AND NOT kev",
					"UPDATE finding_intel SET epss_band = NULL WHERE finding_id IN " + byID,
				} {
					if _, err := tx.ExecContext(ctx, stmt, clear...); err != nil {
						return err
					}
				}
			}
			n = len(ids)
			return rescored(ctx, tx, ids, products)
		})
		if err != nil {
			return fmt.Errorf("intel: updating the EPSS band of findings: %w", err)
		}
		st.Findings += n
		if last == 0 {
			return nil
		}
		after = last
	}
}

// bandBatch is what a batch of moveEPSSBulk changes: rows to set (finding, product,
// CVE and band, flat), findings whose band is cleared, all changed findings and their
// products.
type bandBatch struct {
	set, clear, ids []any
	products        map[int64]bool
}

// bandChanges returns the findings with IDs in (after, last] whose EPSS band differs
// from load to's (a consistent read, like setBand's: imports give new findings the
// current load's values).
func bandChanges(ctx context.Context, tx *sql.Tx, to, after, last int64) (bandBatch, error) {
	out := bandBatch{products: map[int64]bool{}}
	rows, err := tx.QueryContext(ctx, `SELECT f.id, f.product_id, f.vulnerability_id, e.band
FROM findings f
         LEFT JOIN epss_scores e ON e.load_id = ? AND e.cve = f.vulnerability_id
         LEFT JOIN finding_intel fi ON fi.finding_id = f.id
WHERE f.id > ? AND f.id <= ? AND f.vulnerability_id <> ''
  AND NOT (fi.epss_band <=> e.band)
ORDER BY f.id`, to, after, last)
	if err != nil {
		return out, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, product int64
		var cve string
		var band sql.NullString
		if err := rows.Scan(&id, &product, &cve, &band); err != nil {
			return out, err
		}
		if band.Valid {
			out.set = append(out.set, id, product, cve, band)
		} else {
			out.clear = append(out.clear, id)
		}
		out.ids = append(out.ids, id)
		out.products[product] = true
	}
	return out, rows.Err()
}

// sameDecimal compares two DECIMAL texts ("0.25" and "0.250").
func sameDecimal(a, b string) bool {
	trim := func(s string) string {
		if strings.Contains(s, ".") {
			s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
		}
		return s
	}
	return trim(a) == trim(b)
}

// placeholders returns "(?,?,...)" for n values.
func placeholders(n int) string {
	return "(" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + ")"
}

// setKEV sets the KEV flag of the findings of some CVEs in finding_intel, a bounded
// number per transaction, and records the products for the dashboards (open KEV
// findings). Rows with neither KEV nor a band are deleted.
//
// authz: unscoped: job: the intel.apply job changes every finding of a CVE that
// entered or left KEV; the statements are built from constants.
func (s *Service) setKEV(ctx context.Context, cves []string, kev bool) (int, error) {
	in := placeholders(len(cves))
	cveArgs := make([]any, 0, len(cves)+1)
	for _, c := range cves {
		cveArgs = append(cveArgs, c)
	}
	cveArgs = append(cveArgs, findingBatch)
	// Findings that lack the flag (a consistent read: findings are not locked), or
	// rows that have it.
	pick := "SELECT f.id, f.product_id FROM findings f LEFT JOIN finding_intel fi ON fi.finding_id = f.id " +
		"WHERE f.vulnerability_id IN " + in + " AND NOT COALESCE(fi.kev, FALSE) LIMIT ?"
	if !kev {
		pick = "SELECT finding_id, product_id FROM finding_intel WHERE vulnerability_id IN " + in + " AND kev LIMIT ? FOR UPDATE"
	}
	total := 0
	for {
		var n int
		err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			ids, products, err := lockFindings(ctx, tx, pick, cveArgs)
			if err != nil {
				return err
			}
			if n = len(ids); n == 0 {
				return nil
			}
			byID := placeholders(n)
			stmts := []string{
				"INSERT INTO finding_intel (finding_id, product_id, vulnerability_id, kev) " +
					"SELECT id, product_id, vulnerability_id, TRUE FROM findings WHERE id IN " + byID +
					" ON DUPLICATE KEY UPDATE kev = TRUE",
			}
			if !kev {
				stmts = []string{
					"DELETE FROM finding_intel WHERE finding_id IN " + byID + " AND epss_band IS NULL",
					"UPDATE finding_intel SET kev = FALSE WHERE finding_id IN " + byID,
				}
			}
			for _, stmt := range stmts {
				if _, err := tx.ExecContext(ctx, stmt, ids...); err != nil {
					return err
				}
			}
			return rescored(ctx, tx, ids, products)
		})
		if err != nil {
			return total, fmt.Errorf("intel: updating the KEV flag of findings: %w", err)
		}
		total += n
		if n < findingBatch {
			return total, nil
		}
	}
}

// setBand sets the EPSS band of the findings of some CVEs in finding_intel (NULL:
// no score), a bounded number per transaction, and scores them again. Rows with
// neither KEV nor a band are deleted.
//
// authz: unscoped: job: the intel.apply job changes every finding of a CVE whose EPSS
// band changed; the statements are built from constants.
func (s *Service) setBand(ctx context.Context, cves []string, band sql.NullString) (int, error) {
	in := placeholders(len(cves))
	cveArgs := make([]any, 0, len(cves)+2)
	if band.Valid {
		cveArgs = append(cveArgs, band)
	}
	for _, c := range cves {
		cveArgs = append(cveArgs, c)
	}
	cveArgs = append(cveArgs, findingBatch)
	// Findings without the band (a consistent read: findings are not locked), or rows
	// with a band.
	pick := "SELECT f.id, f.product_id FROM findings f LEFT JOIN finding_intel fi ON fi.finding_id = f.id " +
		"WHERE NOT (fi.epss_band <=> ?) AND f.vulnerability_id IN " + in + " LIMIT ?"
	if !band.Valid {
		pick = "SELECT finding_id, product_id FROM finding_intel WHERE vulnerability_id IN " + in +
			" AND epss_band IS NOT NULL LIMIT ? FOR UPDATE"
	}
	total := 0
	for {
		var n int
		err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			ids, products, err := lockFindings(ctx, tx, pick, cveArgs)
			if err != nil {
				return err
			}
			if n = len(ids); n == 0 {
				return nil
			}
			byID := placeholders(n)
			if band.Valid {
				args := slices.Concat([]any{band}, ids, []any{band})
				//nolint:gosec // G202: only placeholders are concatenated; values are bound.
				if _, err := tx.ExecContext(ctx, "INSERT INTO finding_intel (finding_id, product_id, vulnerability_id, epss_band) "+
					"SELECT id, product_id, vulnerability_id, ? FROM findings WHERE id IN "+byID+
					" ON DUPLICATE KEY UPDATE epss_band = ?", args...); err != nil {
					return err
				}
			} else {
				for _, stmt := range []string{
					"DELETE FROM finding_intel WHERE finding_id IN " + byID + " AND NOT kev",
					"UPDATE finding_intel SET epss_band = NULL WHERE finding_id IN " + byID,
				} {
					if _, err := tx.ExecContext(ctx, stmt, ids...); err != nil {
						return err
					}
				}
			}
			return rescored(ctx, tx, ids, products)
		})
		if err != nil {
			return total, fmt.Errorf("intel: updating the EPSS band of findings: %w", err)
		}
		total += n
		if n < findingBatch {
			return total, nil
		}
	}
}

// rescored scores findings whose intelligence changed again and records
// their products for the dashboards (KEV counts and priority bands).
func rescored(ctx context.Context, tx *sql.Tx, ids []any, products map[int64]bool) error {
	findings := make([]int64, len(ids))
	for i, id := range ids {
		findings[i] = id.(int64) //nolint:forcetypeassert // lockFindings appends int64s
	}
	if err := risk.Rescore(ctx, tx, findings); err != nil {
		return err
	}
	if len(products) == 0 {
		return nil
	}
	// One statement: the findings of a batch belong to hundreds of products.
	args := make([]any, 0, len(products))
	for _, p := range slices.Sorted(maps.Keys(products)) {
		args = append(args, p)
	}
	values := strings.TrimSuffix(strings.Repeat("(?),", len(args)), ",")
	//nolint:gosec // G202: only placeholders are concatenated; values are bound.
	_, err := tx.ExecContext(ctx, "INSERT INTO metrics_changes (product_id) VALUES "+values, args...)
	return err
}

// lockFindings runs a SELECT ... FOR UPDATE of finding IDs and their products.
func lockFindings(ctx context.Context, tx *sql.Tx, query string, args []any) ([]any, map[int64]bool, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var ids []any
	products := map[int64]bool{}
	for rows.Next() {
		var id, product int64
		if err := rows.Scan(&id, &product); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		products[product] = true
	}
	return ids, products, rows.Err()
}
