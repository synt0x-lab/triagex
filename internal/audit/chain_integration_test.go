//go:build integration

package audit_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// record writes n events with details that exercise the canonical JSON encoding.
func record(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	rec := audit.NewRecorder(nil)
	for i := range n {
		err := rec.Record(context.Background(), db, audit.Event{
			Action: "test.event", Outcome: audit.OutcomeSuccess, ActorUserID: int64(i + 1), ActorName: "alice",
			TargetType: "user", TargetID: fmt.Sprint(i),
			Details: map[string]any{
				"i": i, "ratio": 0.1 * float64(i), "big": uint64(1) << 63, "text": "<é &   \"quoted\">",
				"nested": map[string]any{"z": []any{1, 2.5, nil, true}, "a": map[string]any{}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// verify runs Verify and returns the problems it reported.
func verify(t *testing.T, db *sql.DB, ring *audit.KeyRing, anchor *audit.Head) (audit.Report, []string) {
	t.Helper()
	var problems []string
	rep, err := audit.Verify(context.Background(), db, ring, audit.VerifyOptions{
		Anchor: anchor, Problem: func(p audit.Problem) { problems = append(problems, p.String()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return rep, problems
}

func exec(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := db.ExecContext(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// TestChainVerifies: events recorded concurrently, in transactions and on their own,
// with request metadata, form one intact chain.
func TestChainVerifies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := dbtest.OpenMigrated(t)

	record(t, db, 5)
	rec := audit.NewRecorder(nil)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := range 20 {
		wg.Go(func() {
			ctx := requestmeta.With(ctx, requestmeta.Meta{RequestID: fmt.Sprint("req-", i), ClientIP: "192.0.2.7", TokenID: int64(i)})
			errs <- database.InTx(ctx, db, func(tx *sql.Tx) error {
				return rec.Record(ctx, tx, audit.Event{Action: "test.concurrent", Outcome: audit.OutcomeDenied, Details: map[string]any{"i": i}})
			})
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	rep, problems := verify(t, db, dbtest.KeyRing(), nil)
	if len(problems) != 0 || rep.Events != 25 || rep.Unsealed != 0 {
		t.Fatalf("Verify = %+v, problems %q; want 25 intact events", rep, problems)
	}
	head, err := audit.HeadOf(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if head.String() != rep.Head.String() {
		t.Errorf("stored head %s, chain head %s", head, rep.Head)
	}
	// The head is an anchor for later runs.
	if _, problems := verify(t, db, dbtest.KeyRing(), &head); len(problems) != 0 {
		t.Errorf("Verify(anchor = head) problems %q", problems)
	}
}

// TestVerifyDetectsTampering plants what database root can do once the triggers are
// dropped, and checks that Verify reports each.
func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()

	dropTriggers := []string{
		"DROP TRIGGER trg_audit_events_insert", "DROP TRIGGER trg_audit_events_update", "DROP TRIGGER trg_audit_events_delete",
	}
	const nullableSeal = "ALTER TABLE audit_events MODIFY seq BIGINT NULL, MODIFY key_id VARCHAR(32) NULL, MODIFY hash BINARY(32) NULL"
	type scenario struct {
		tamper func(t *testing.T, root *sql.DB, anchor audit.Head)
		// anchor passes the head before tampering to Verify.
		anchor bool
		// ring replaces the key ring of the tests.
		ring string
		want []string
	}
	scenarios := map[string]scenario{
		"changed field": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, "UPDATE audit_events SET actor_name = 'mallory' WHERE seq = 4")
			},
			want: []string{"event 4: the seal does not match"},
		},
		"changed details": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, `UPDATE audit_events SET details = JSON_SET(details, '$.i', 99) WHERE seq = 2`)
			},
			want: []string{"event 2: the seal does not match"},
		},
		"deleted event": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, "DELETE FROM audit_events WHERE seq IN (5, 6)")
			},
			want: []string{"event 5: missing up to event 6", "event 7: the seal does not match"},
		},
		"reordered events": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root,
					"UPDATE audit_events SET seq = -3 WHERE seq = 3",
					"UPDATE audit_events SET seq = 3 WHERE seq = 4",
					"UPDATE audit_events SET seq = 4 WHERE seq = -3")
			},
			want: []string{"event 3: the seal does not match", "event 4: the seal does not match"},
		},
		"inserted event": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, `INSERT INTO audit_events (seq, key_id, hash, occurred_at, action, outcome, details)
					VALUES (11, 'test2', UNHEX(SHA2('forged', 256)), NOW(6), 'user.create', 'success', '{}')`)
			},
			want: []string{"event 11: the seal does not match", "the chain goes on to event 11 after its head 10"},
		},
		"truncated tail": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, "DELETE FROM audit_events WHERE seq > 8")
			},
			want: []string{"the chain ends at event 8, but its head says 10"},
		},
		// Root can also move the head back: only an anchor recorded earlier shows it.
		"truncated tail and head": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, "DELETE FROM audit_events WHERE seq > 8",
					"UPDATE audit_state s JOIN audit_events e ON e.seq = 8 SET s.seq = 8, s.hash = e.hash WHERE s.name = 'head'")
			},
			anchor: true,
			want:   []string{"the anchor 10:", "is not in the chain"},
		},
		"rewritten with a wrong key": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, "UPDATE audit_events SET key_id = 'stolen' WHERE seq = 1")
			},
			want: []string{`event 1: sealed with key "stolen", which is not in the key ring`},
		},
		// Without a seal: root has to make the columns nullable first.
		"unsealed event": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, nullableSeal,
					"INSERT INTO audit_events (occurred_at, action, outcome, details) VALUES (NOW(6), 'user.create', 'success', '{}')")
			},
			want: []string{"1 events are not sealed"},
		},
		// What a session without strict mode stores for an INSERT that names no seal.
		"unsealed event with implicit defaults": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				conn, err := root.Conn(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				for _, stmt := range []string{
					"SET SESSION sql_mode = ''",
					"INSERT INTO audit_events (occurred_at, action, outcome, details) VALUES (NOW(6), 'user.create', 'success', '{}')",
				} {
					if _, err := conn.ExecContext(context.Background(), stmt); err != nil {
						t.Fatalf("%s: %v", stmt, err)
					}
				}
			},
			want: []string{"1 events are not sealed"},
		},
		"event before the start of the chain": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, `INSERT INTO audit_events (seq, key_id, hash, occurred_at, action, outcome, details)
					VALUES (-1, 'test2', UNHEX(SHA2('forged', 256)), NOW(6), 'user.create', 'success', '{}')`)
			},
			want: []string{"1 events are not sealed"},
		},
		"event in the chain without key and hash": {
			tamper: func(t *testing.T, root *sql.DB, _ audit.Head) {
				exec(t, root, nullableSeal,
					"INSERT INTO audit_events (seq, occurred_at, action, outcome, details) VALUES (11, NOW(6), 'user.create', 'success', '{}')")
			},
			want: []string{`event 11: sealed with key "", which is not in the key ring`, "the chain goes on to event 11 after its head 10"},
		},
		"missing key": {
			ring: "test2:dHJpYWdleC10ZXN0LWF1ZGl0LWtleS0yLTAxMjM0NTY3ODk=\n",
			want: []string{`sealed with key "test1"`},
		},
	}
	for name, sc := range scenarios {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			db := dbtest.OpenMigrated(t)
			root := dbtest.Root(t, db)

			// Events 1-5 with the first key, 6-10 with the second (a rotation).
			ring1, err := audit.ParseKeyRing(strings.NewReader("test1:dHJpYWdleC10ZXN0LWF1ZGl0LWtleS0xLTAxMjM0NTY3ODk=\n"))
			if err != nil {
				t.Fatal(err)
			}
			recordWith(t, db, ring1, 5)
			record(t, db, 5)
			anchor, err := audit.HeadOf(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			if _, problems := verify(t, db, dbtest.KeyRing(), &anchor); len(problems) != 0 {
				t.Fatalf("before tampering: %q", problems)
			}

			exec(t, root, dropTriggers...)
			if sc.tamper != nil {
				sc.tamper(t, root, anchor)
			}
			ring := dbtest.KeyRing()
			if sc.ring != "" {
				if ring, err = audit.ParseKeyRing(strings.NewReader(sc.ring)); err != nil {
					t.Fatal(err)
				}
			}
			var a *audit.Head
			if sc.anchor {
				a = &anchor
				if _, problems := verify(t, db, ring, nil); len(problems) != 0 {
					t.Errorf("without the anchor: %q (expected to pass: the limit an anchor covers)", problems)
				}
			}
			rep, problems := verify(t, db, ring, a)
			if rep.Problems != len(problems) || len(problems) == 0 {
				t.Fatalf("Verify reported %d problems: %q", rep.Problems, problems)
			}
			all := strings.Join(problems, "\n")
			for _, w := range sc.want {
				if !strings.Contains(all, w) {
					t.Errorf("problems\n%s\nwant one containing %q", all, w)
				}
			}
		})
	}
}

// recordWith records n events sealed with ring, then restores the test key ring.
// Tests that use it must not run in parallel with tests recording at the same time
// on the same database; the ring is process-wide, so it is swapped under a lock.
func recordWith(t *testing.T, db *sql.DB, ring *audit.KeyRing, n int) {
	t.Helper()
	ringMu.Lock()
	defer ringMu.Unlock()
	audit.InstallKeyRing(ring)
	defer audit.InstallKeyRing(dbtest.KeyRing())
	record(t, db, n)
}

var ringMu sync.Mutex
