package audit

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/audit/db"
)

// Head is a position in the chain, as `triagex audit verify` prints it and takes it
// as an anchor: "SEQ:HASH" with the hash in hex.
type Head struct {
	Seq  int64
	Hash []byte
}

func (h Head) String() string { return strconv.FormatInt(h.Seq, 10) + ":" + hex.EncodeToString(h.Hash) }

// ParseHead parses "SEQ:HASH".
func ParseHead(s string) (Head, error) {
	seqText, hashText, ok := strings.Cut(strings.TrimSpace(s), ":")
	seq, err := strconv.ParseInt(seqText, 10, 64)
	if !ok || err != nil || seq < 1 {
		return Head{}, fmt.Errorf("audit: anchor %q: want SEQ:HASH with SEQ at least 1", s)
	}
	hash, err := hex.DecodeString(hashText)
	if err != nil || len(hash) != 32 {
		return Head{}, fmt.Errorf("audit: anchor %q: the hash must be 64 hex characters", s)
	}
	return Head{Seq: seq, Hash: hash}, nil
}

// chainBatch is the number of events read per query when the chain is walked.
const chainBatch = 1000

// walkChain calls fn for every sealed event in seq order.
func walkChain(ctx context.Context, conn db.DBTX, after int64, fn func(*db.AuditEvent) error) error {
	q := db.New(conn)
	for {
		rows, err := q.ListChain(ctx, db.ListChainParams{AfterSeq: after, Limit: chainBatch})
		if err != nil {
			return fmt.Errorf("audit: reading the chain: %w", err)
		}
		for i := range rows {
			if err := fn(&rows[i]); err != nil {
				return err
			}
			after = rows[i].Seq
		}
		if len(rows) < chainBatch {
			return nil
		}
	}
}

// sealedOf returns the sealed columns of a stored event.
func sealedOf(r *db.AuditEvent) *sealed {
	return &sealed{
		Seq: r.Seq, KeyID: r.KeyID, OccurredAt: r.OccurredAt, Action: r.Action, Outcome: r.Outcome,
		ActorUserID: r.ActorUserID, ActorName: r.ActorName, TokenID: r.TokenID,
		TargetType: r.TargetType, TargetID: r.TargetID, ClientIP: r.ClientIp, RequestID: r.RequestID,
		Details: r.Details,
	}
}
