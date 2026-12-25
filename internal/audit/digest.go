package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// The finding history (finding_events) is not chained: imports write one event per
// version and change, and a global chain would serialize every import. Instead, every
// UTC day is digested into the audit chain once the day is over: the first
// and last event ID, the count and the SHA-256 over the canonical encoding of the
// day's rows in ID order. A changed, deleted or inserted row of a digested day changes
// the digest; `triagex audit verify` recomputes them.

// JobDigestFindingEvents is the kind of the periodic job that digests the history.
const JobDigestFindingEvents = "audit.finding_events_digest"

// ActionFindingEventsDigest is the audit event of a day's digest.
const ActionFindingEventsDigest = "finding_events.digest"

// digestDelay is how long after the end of a UTC day its digest is made, so that
// transactions that started before midnight have committed.
const digestDelay = 2 * time.Hour

const digestDomain = "triagex/finding-events/v1"

// dayLayout formats the day of a digest.
const dayLayout = "2006-01-02"

// digestBatch is the number of history rows read per query.
const digestBatch = 5000

// Digest is the digest of one day of the finding history.
type Digest struct {
	Day     string `json:"day"`
	FirstID int64  `json:"first_id"`
	LastID  int64  `json:"last_id"`
	Count   int64  `json:"count"`
	SHA256  string `json:"sha256"`
}

// DigestDay computes the digest of the history rows created on day (UTC).
func DigestDay(ctx context.Context, conn db.DBTX, day time.Time) (Digest, error) {
	from := day.UTC().Truncate(24 * time.Hour)
	q := db.New(conn)
	d := Digest{Day: from.Format(dayLayout)}
	h := sha256.New()
	var head encoder
	head.str(digestDomain)
	head.str(d.Day)
	h.Write(head.buf.Bytes())
	after := int64(0)
	for {
		rows, err := q.ListFindingEventsOfDay(ctx, db.ListFindingEventsOfDayParams{
			FromAt: from, ToAt: from.Add(24 * time.Hour), AfterID: after, Limit: digestBatch,
		})
		if err != nil {
			return Digest{}, fmt.Errorf("audit: reading the finding history of %s: %w", d.Day, err)
		}
		for i := range rows {
			r := &rows[i]
			details, err := canonicalJSON(r.Details)
			if err != nil {
				return Digest{}, fmt.Errorf("audit: finding history event %d: %w", r.ID, err)
			}
			var b encoder
			b.int(r.ID)
			b.int(r.FindingID)
			b.nullInt(r.VersionID)
			b.nullInt(r.ActorID)
			b.str(r.Type)
			b.bytes(details)
			b.str(formatTime(r.CreatedAt))
			h.Write(b.buf.Bytes())
			if d.Count == 0 {
				d.FirstID = r.ID
			}
			d.LastID = r.ID
			d.Count++
			after = r.ID
		}
		if len(rows) < digestBatch {
			break
		}
	}
	d.SHA256 = hex.EncodeToString(h.Sum(nil))
	return d, nil
}

// DigestFindingEvents digests every finished day of the finding history that has no
// digest yet, oldest first, and returns the number of days digested. Days are
// digested from the day of the first history event (or the day after the last
// digest) up to the last day that ended at least digestDelay before now; days
// without events get a digest too, so that rows inserted into them are detected.
func DigestFindingEvents(ctx context.Context, conn *sql.DB, now time.Time) (int, error) {
	ring := installed.Load()
	if ring == nil {
		return 0, ErrNoKeyRing
	}
	next, err := nextDigestDay(ctx, conn)
	if err != nil || next.IsZero() {
		return 0, err
	}
	n := 0
	for !now.Before(next.Add(24*time.Hour + digestDelay)) {
		d, err := DigestDay(ctx, conn, next)
		if err != nil {
			return n, err
		}
		recorded, err := recordDigest(ctx, conn, ring, d, now)
		if err != nil {
			return n, err
		}
		if recorded {
			n++
		}
		next = next.Add(24 * time.Hour)
	}
	return n, nil
}

// nextDigestDay returns the first day without a digest, or the zero time when the
// history is empty and nothing was digested yet.
func nextDigestDay(ctx context.Context, conn *sql.DB) (time.Time, error) {
	q := db.New(conn)
	last, err := q.LastDigest(ctx)
	switch {
	case err == nil:
		var d Digest
		if err := json.Unmarshal(last, &d); err != nil {
			return time.Time{}, fmt.Errorf("audit: reading the last digest: %w", err)
		}
		day, err := time.Parse(dayLayout, d.Day)
		if err != nil {
			return time.Time{}, fmt.Errorf("audit: reading the last digest: %w", err)
		}
		return day.Add(24 * time.Hour), nil
	case !errors.Is(err, sql.ErrNoRows):
		return time.Time{}, fmt.Errorf("audit: reading the last digest: %w", err)
	}
	first, err := q.FirstFindingEventTime(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, fmt.Errorf("audit: reading the finding history: %w", err)
	}
	return first.UTC().Truncate(24 * time.Hour), nil
}

// recordDigest records the digest event unless another instance did already. The
// digest is computed before the chain head is locked: reading a day of history can
// take a while, and the head blocks every audited action.
func recordDigest(ctx context.Context, conn *sql.DB, ring *KeyRing, d Digest, now time.Time) (bool, error) {
	details, err := json.Marshal(d)
	if err != nil {
		return false, err
	}
	if details, err = canonicalJSON(details); err != nil {
		return false, err
	}
	recorded := false
	err = database.InTx(ctx, conn, func(tx *sql.Tx) error {
		q := db.New(tx)
		if _, err := q.LockHead(ctx); err != nil {
			return fmt.Errorf("locking the chain head: %w", err)
		}
		if n, err := q.CountDigestsOfDay(ctx, d.Day); err != nil || n > 0 {
			return err
		}
		recorded = true
		return appendSealed(ctx, tx, ring, &sealed{
			OccurredAt: storedTime(now), Action: ActionFindingEventsDigest, Outcome: string(OutcomeSuccess),
			ActorName: "system", TargetType: TargetTypeInstance, Details: details,
		})
	})
	if err != nil {
		return false, fmt.Errorf("audit: recording the digest of %s: %w", d.Day, err)
	}
	return recorded, nil
}

// JobHandlers returns the handlers of the audit package's jobs.
func JobHandlers(conn *sql.DB, now func() time.Time) map[string]jobs.Handler {
	if now == nil {
		now = time.Now
	}
	return map[string]jobs.Handler{
		JobDigestFindingEvents: {Run: func(ctx context.Context, _ jobs.Job) error {
			_, err := DigestFindingEvents(ctx, conn, now())
			return err
		}},
	}
}
