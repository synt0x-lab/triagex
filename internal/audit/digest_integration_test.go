//go:build integration

package audit_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// insertHistory inserts finding history rows created at the given times, as root
// without the findings they belong to (the digest does not read them).
func insertHistory(t *testing.T, root *sql.DB, at ...time.Time) {
	t.Helper()
	ctx := context.Background()
	conn, err := root.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "SET foreign_key_checks = 0"); err != nil {
		t.Fatal(err)
	}
	for i, ts := range at {
		if _, err := conn.ExecContext(ctx,
			`INSERT INTO finding_events (finding_id, actor_id, type, details, created_at) VALUES (?, ?, 'state_changed', ?, ?)`,
			i+1, nil, `{"from": "new", "to": "confirmed", "n": 1.5}`, ts); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFindingEventsDigest: every finished UTC day of the finding history is digested
// once, two hours after it ends, days without events included; verify recomputes the
// digests and reports the days changed afterwards.
func TestFindingEventsDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := dbtest.OpenMigrated(t)
	root := dbtest.Root(t, db)

	day1 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	day2, day3, day4 := day1.AddDate(0, 0, 1), day1.AddDate(0, 0, 2), day1.AddDate(0, 0, 3)
	insertHistory(t, root,
		day1.Add(time.Microsecond), day1.Add(12*time.Hour), day2.Add(-time.Microsecond), // day 1
		day3.Add(23*time.Hour+59*time.Minute)) // day 3; day 2 has none

	if n, err := audit.DigestFindingEvents(ctx, db, day1.Add(25*time.Hour)); err != nil || n != 0 {
		t.Fatalf("before day 1 may be digested: %d, %v", n, err)
	}
	if n, err := audit.DigestFindingEvents(ctx, db, day4.Add(2*time.Hour-time.Second)); err != nil || n != 2 {
		t.Fatalf("days 1 and 2: %d, %v", n, err)
	}
	if n, err := audit.DigestFindingEvents(ctx, db, day4.Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("day 3: %d, %v", n, err)
	}
	if n, err := audit.DigestFindingEvents(ctx, db, day4.Add(3*time.Hour)); err != nil || n != 0 {
		t.Fatalf("again: %d, %v", n, err)
	}

	d1, err := audit.DigestDay(ctx, db, day1)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Count != 3 || d1.FirstID != 1 || d1.LastID != 3 || d1.Day != "2026-11-01" {
		t.Errorf("digest of day 1 = %+v", d1)
	}
	rep, problems := verify(t, db, dbtest.KeyRing(), nil)
	if len(problems) != 0 || rep.Digests != 3 {
		t.Fatalf("Verify = %+v, problems %q; want 3 intact digests", rep, problems)
	}

	// Planted violations: root drops the triggers and rewrites the history of day 1,
	// deletes the event of day 3 and backdates one into the empty day 2.
	exec(t, root,
		"DROP TRIGGER trg_finding_events_update", "DROP TRIGGER trg_finding_events_delete",
		`UPDATE finding_events SET details = JSON_SET(details, '$.to', 'false_positive') WHERE id = 2`,
		"DELETE FROM finding_events WHERE id = 4")
	insertHistory(t, root, day2.Add(time.Hour))
	_, problems = verify(t, db, dbtest.KeyRing(), nil)
	all := strings.Join(problems, "\n")
	for _, want := range []string{
		"finding history of 2026-11-01: changed since its digest: 3 events 1–3",
		"finding history of 2026-11-02: changed since its digest: 1 events",
		"finding history of 2026-11-03: changed since its digest: 0 events",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("problems\n%s\nwant one containing %q", all, want)
		}
	}
	if len(problems) != 3 {
		t.Errorf("%d problems, want 3: %q", len(problems), problems)
	}
}

// TestForwarder: committed events are written to the log in chain order with their
// seq and hash, each once, from where the last run stopped.
func TestForwarder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := dbtest.OpenMigrated(t)

	var buf bytes.Buffer
	fwd := &audit.Forwarder{DB: db, Logger: slog.New(slog.NewJSONHandler(&buf, nil)), Interval: time.Second}
	record(t, db, 3)
	if n, err := fwd.ForwardOnce(ctx); err != nil || n != 3 {
		t.Fatalf("ForwardOnce() = %d, %v; want 3", n, err)
	}
	if n, err := fwd.ForwardOnce(ctx); err != nil || n != 0 {
		t.Fatalf("ForwardOnce() again = %d, %v; want 0", n, err)
	}
	record(t, db, 1)
	if n, err := fwd.ForwardOnce(ctx); err != nil || n != 1 {
		t.Fatalf("ForwardOnce() after one more = %d, %v; want 1", n, err)
	}

	head, err := audit.HeadOf(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	var last map[string]any
	dec := json.NewDecoder(&buf)
	for {
		var line map[string]any
		if err := dec.Decode(&line); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		seqs = append(seqs, int64(line["seq"].(float64)))
		last = line
	}
	if len(seqs) != 4 || seqs[0] != 1 || seqs[3] != 4 {
		t.Fatalf("forwarded seqs %v, want 1..4", seqs)
	}
	if last["hash"] != hex.EncodeToString(head.Hash) || last["action"] != "test.event" || last["details"] == nil {
		t.Errorf("last forwarded event %v, want the head %s with its fields", last, head)
	}
}
