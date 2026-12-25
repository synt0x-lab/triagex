package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"sync"
	"time"
)

// innodbSample is a reading of InnoDB's counters that explain stalled commits: redo
// log waits and fill (the checkpoint age against the redo capacity), waits for a free
// buffer page, row lock waits and dirty pages.
type innodbSample struct {
	at                                   time.Time
	logWaits, waitFree, rowLockWaits     int64
	currentLSN, checkpointLSN, dirtyPage int64
}

// checkpointAge is how much redo the checkpoint is behind, in bytes.
func (s innodbSample) checkpointAge() int64 { return s.currentLSN - s.checkpointLSN }

// innodbSampler reads the counters every interval until stopped.
type innodbSampler struct {
	mu       sync.Mutex
	samples  []innodbSample
	capacity int64
	err      error
	stop     chan struct{}
	done     chan struct{}
}

// sampleInnoDB starts sampling on db (needs no privilege beyond a connection).
func sampleInnoDB(ctx context.Context, db *sql.DB, every time.Duration) (*innodbSampler, error) {
	s := &innodbSampler{stop: make(chan struct{}), done: make(chan struct{})}
	if err := db.QueryRowContext(ctx, "SELECT @@innodb_redo_log_capacity").Scan(&s.capacity); err != nil {
		return nil, err
	}
	go func() {
		defer close(s.done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			sample, err := readInnoDB(ctx, db)
			s.mu.Lock()
			if err != nil && s.err == nil {
				s.err = err
			} else if err == nil {
				s.samples = append(s.samples, sample)
			}
			s.mu.Unlock()
			select {
			case <-s.stop:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return s, nil
}

func readInnoDB(ctx context.Context, db *sql.DB) (innodbSample, error) {
	out := innodbSample{at: time.Now()}
	rows, err := db.QueryContext(ctx, `SHOW GLOBAL STATUS WHERE Variable_name IN ('Innodb_log_waits',
		'Innodb_buffer_pool_wait_free', 'Innodb_row_lock_waits', 'Innodb_redo_log_current_lsn',
		'Innodb_redo_log_checkpoint_lsn', 'Innodb_buffer_pool_pages_dirty')`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var v int64
		if err := rows.Scan(&name, &v); err != nil {
			return out, err
		}
		switch name {
		case "Innodb_log_waits":
			out.logWaits = v
		case "Innodb_buffer_pool_wait_free":
			out.waitFree = v
		case "Innodb_row_lock_waits":
			out.rowLockWaits = v
		case "Innodb_redo_log_current_lsn":
			out.currentLSN = v
		case "Innodb_redo_log_checkpoint_lsn":
			out.checkpointLSN = v
		case "Innodb_buffer_pool_pages_dirty":
			out.dirtyPage = v
		}
	}
	return out, rows.Err()
}

// finish stops sampling and returns the samples.
func (s *innodbSampler) finish() ([]innodbSample, error) {
	close(s.stop)
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.samples, s.err
}

// innodbWindow summarizes the samples from one before from to one after to: the
// counters' increase and the largest checkpoint age.
type innodbWindow struct {
	logWaits, waitFree, rowLockWaits int64
	maxAge, maxDirty                 int64
}

func windowOf(samples []innodbSample, from, to time.Time) innodbWindow {
	first, last := -1, -1
	for i, s := range samples {
		if !s.at.After(from) {
			first = i
		}
		if last < 0 && !s.at.Before(to) {
			last = i
		}
	}
	if first < 0 {
		first = 0
	}
	if last < 0 {
		last = len(samples) - 1
	}
	var w innodbWindow
	if last < first || len(samples) == 0 {
		return w
	}
	a, b := samples[first], samples[last]
	w.logWaits, w.waitFree, w.rowLockWaits = b.logWaits-a.logWaits, b.waitFree-a.waitFree, b.rowLockWaits-a.rowLockWaits
	for _, s := range samples[first : last+1] {
		w.maxAge = max(w.maxAge, s.checkpointAge())
		w.maxDirty = max(w.maxDirty, s.dirtyPage)
	}
	return w
}

// reportSlow prints the slow transactions with their statements and what InnoDB did
// meanwhile, and the whole run's redo fill.
func reportSlow(out io.Writer, slow []slowTx, samples []innodbSample, capacity int64, from, to time.Time) {
	mib := func(b int64) string { return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20)) }
	all := windowOf(samples, from, to)
	fmt.Fprintf(out, "    InnoDB over the run: redo capacity %s, largest checkpoint age %s (%.0f %%), log waits %d, free page waits %d, row lock waits %d, dirty pages up to %d\n",
		mib(capacity), mib(all.maxAge), 100*float64(all.maxAge)/float64(max(capacity, 1)), all.logWaits, all.waitFree, all.rowLockWaits, all.maxDirty)
	for _, tx := range slow {
		w := windowOf(samples, tx.start, tx.start.Add(tx.total))
		fmt.Fprintf(out, "    slow tx at %s, %s: checkpoint age up to %s (%.0f %%), log waits +%d, free page waits +%d, row lock waits +%d\n",
			tx.start.Format("15:04:05.000"), tx.total.Round(time.Millisecond), mib(w.maxAge),
			100*float64(w.maxAge)/float64(max(capacity, 1)), w.logWaits, w.waitFree, w.rowLockWaits)
		var stepped time.Duration
		for _, st := range tx.steps {
			stepped += st.took
			if st.took >= 20*time.Millisecond {
				fmt.Fprintf(out, "      %8s  %s\n", st.took.Round(time.Millisecond), st.what)
			}
		}
		fmt.Fprintf(out, "      %8s  (%d statements in all, %s between them)\n",
			stepped.Round(time.Millisecond), len(tx.steps), (tx.total - stepped).Round(time.Millisecond))
	}
}
