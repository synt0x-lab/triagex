package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit/db"
)

// Problem is something Verify found: the chain or the finding history was changed
// outside the application.
type Problem struct {
	// Seq is the event concerned, 0 for problems of the whole chain.
	Seq int64
	// Day is the day of the finding history concerned, for digest problems.
	Day     string
	Message string
}

func (p Problem) String() string {
	switch {
	case p.Day != "":
		return "finding history of " + p.Day + ": " + p.Message
	case p.Seq != 0:
		return fmt.Sprintf("event %d: %s", p.Seq, p.Message)
	}
	return p.Message
}

// VerifyOptions configure Verify.
type VerifyOptions struct {
	// Anchor is a position recorded earlier (printed by Verify, or forwarded to the
	// log): the chain must still contain it unchanged, which detects a truncated tail.
	Anchor *Head
	// Problem is called for every problem found.
	Problem func(Problem)
}

// Report summarizes a verification.
type Report struct {
	// Events is the number of sealed events; Head the last of them.
	Events int64
	Head   Head
	// Unsealed is the number of events outside the chain (no seq, or one below 1).
	Unsealed int64
	// Digests is the number of days of finding history whose digest was checked.
	Digests int
	// Problems is the number of problems reported.
	Problems int
}

// Verify recomputes the audit chain with ring and the digests of the finding history
// recorded in it. It reports changed, deleted, reordered and inserted events by
// sequence number, events outside the chain, a stored head that does not match
// the chain, an anchor that is missing or changed, and digested days whose history
// changed. Verify only reads; it is safe on a running instance.
func Verify(ctx context.Context, conn *sql.DB, ring *KeyRing, opts VerifyOptions) (Report, error) {
	var rep Report
	problem := func(p Problem) {
		rep.Problems++
		if opts.Problem != nil {
			opts.Problem(p)
		}
	}
	q := db.New(conn)
	// The head is read before and after the walk: events appended meanwhile by the
	// running instance are after the first and up to the second.
	before, err := q.GetState(ctx, "head")
	if err != nil {
		return rep, fmt.Errorf("audit: reading the chain head: %w", err)
	}

	var prev []byte
	expected := int64(1)
	anchorSeen := false
	var digests []Digest
	err = walkChain(ctx, conn, 0, func(r *db.AuditEvent) error {
		seq := r.Seq
		switch {
		case seq > expected && expected == seq-1:
			problem(Problem{Seq: expected, Message: "missing (deleted)"})
		case seq > expected:
			problem(Problem{Seq: expected, Message: fmt.Sprintf("missing up to event %d (deleted)", seq-1)})
		}
		expected = seq + 1
		hash := r.Hash
		secret, ok := ring.Secret(r.KeyID)
		switch {
		case !ok:
			problem(Problem{Seq: seq, Message: fmt.Sprintf("sealed with key %q, which is not in the key ring", r.KeyID)})
		default:
			want, err := seal(secret, prev, sealedOf(r))
			if err != nil {
				problem(Problem{Seq: seq, Message: err.Error()})
				break
			}
			if !bytes.Equal(want, hash) {
				problem(Problem{Seq: seq, Message: "the seal does not match: the event was changed, inserted or moved, " +
					"or the event before it was changed or deleted"})
				break
			}
			if r.Action == ActionFindingEventsDigest {
				var d Digest
				if err := json.Unmarshal(r.Details, &d); err != nil {
					problem(Problem{Seq: seq, Message: "unreadable digest: " + err.Error()})
				} else {
					digests = append(digests, d)
				}
			}
		}
		if opts.Anchor != nil && seq == opts.Anchor.Seq {
			anchorSeen = true
			if !bytes.Equal(hash, opts.Anchor.Hash) {
				problem(Problem{Seq: seq, Message: "does not match the anchor " + opts.Anchor.String()})
			}
		}
		// The next seal is checked against what is stored, so that one changed event
		// is reported once and the rest of the chain is still verified.
		prev = hash
		rep.Events++
		rep.Head = Head{Seq: seq, Hash: hash}
		return nil
	})
	if err != nil {
		return rep, err
	}
	after, err := q.GetState(ctx, "head")
	if err != nil {
		return rep, fmt.Errorf("audit: reading the chain head: %w", err)
	}
	switch {
	case rep.Head.Seq < before.Seq:
		problem(Problem{Message: fmt.Sprintf("the chain ends at event %d, but its head says %d: events at the end were deleted",
			rep.Head.Seq, before.Seq)})
	case rep.Head.Seq > after.Seq:
		problem(Problem{Message: fmt.Sprintf("the chain goes on to event %d after its head %d: events were inserted",
			rep.Head.Seq, after.Seq)})
	case rep.Head.Seq == after.Seq && !bytes.Equal(rep.Head.Hash, nullBytes(after.Hash)):
		problem(Problem{Message: "the stored chain head does not match the last event"})
	}
	if opts.Anchor != nil && !anchorSeen {
		problem(Problem{Message: fmt.Sprintf("the anchor %s is not in the chain: events at the end were deleted", opts.Anchor)})
	}
	if rep.Unsealed, err = q.CountUnsealedEvents(ctx); err != nil {
		return rep, fmt.Errorf("audit: counting unsealed events: %w", err)
	}
	if rep.Unsealed > 0 {
		problem(Problem{Message: fmt.Sprintf("%d events are not sealed: they were inserted with the schema changed "+
			"or the triggers removed", rep.Unsealed)})
	}

	for _, d := range digests {
		day, err := time.Parse(dayLayout, d.Day)
		if err != nil {
			problem(Problem{Day: d.Day, Message: "unreadable day"})
			continue
		}
		got, err := DigestDay(ctx, conn, day)
		if err != nil {
			return rep, err
		}
		rep.Digests++
		if got != d {
			problem(Problem{Day: d.Day, Message: fmt.Sprintf("changed since its digest: %d events %d–%d (digest: %d events %d–%d), sha256 %s (digest: %s)",
				got.Count, got.FirstID, got.LastID, d.Count, d.FirstID, d.LastID, short(got.SHA256), short(d.SHA256))})
		}
	}
	return rep, nil
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// HeadOf returns the current chain head as stored.
func HeadOf(ctx context.Context, conn db.DBTX) (Head, error) {
	s, err := db.New(conn).GetState(ctx, "head")
	if err != nil {
		return Head{}, fmt.Errorf("audit: reading the chain head: %w", err)
	}
	return Head{Seq: s.Seq, Hash: nullBytes(s.Hash)}, nil
}
