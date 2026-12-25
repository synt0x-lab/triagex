package risk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/risk/db"
)

// ErrStaleRevision means that the policy changed since the revision a change is
// based on.
var ErrStaleRevision = errors.New("risk: the policy changed meanwhile")

// JobRecompute is the kind of the job that scores the findings of products again
// after a change of the policy or of their context. Changes enqueue it; it
// is also periodic, to finish an interrupted run.
const JobRecompute = "risk.recompute"

const (
	// recomputeBatch is the number of findings scored per transaction.
	recomputeBatch = 1000
	// recomputeRequests is the number of pending products read per round.
	recomputeRequests = 50
)

// UserRef identifies the person who last changed the policy.
type UserRef struct {
	ID          int64
	Username    string
	DisplayName string
	Disabled    bool
}

// Stored is the instance risk policy as stored.
type Stored struct {
	Policy
	// Revision changes with every edit (optimistic concurrency); 0 for the default
	// policy, which nobody changed yet.
	Revision  int
	UpdatedBy *UserRef
	UpdatedAt *time.Time
	// Pending is the number of products whose findings wait to be scored again.
	Pending int
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// Queue, if set, gets a JobRecompute for every change.
	Queue *jobs.Queue
	Now   func() time.Time
}

// Service reads and changes the instance risk policy and recomputes scores.
type Service struct {
	db    *sql.DB
	authz authz.Authorizer
	audit *audit.Recorder
	queue *jobs.Queue
	now   func() time.Time
}

// NewService returns a Service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{db: opts.DB, authz: opts.Authorizer, audit: audit.NewRecorder(now), queue: opts.Queue, now: now}
}

// JobHandlers returns the handler of the recompute job.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobRecompute: {Run: func(ctx context.Context, _ jobs.Job) error { _, err := s.Recompute(ctx); return err }},
	}
}

// Policy returns the instance risk policy. Everybody who views findings somewhere may
// read it, so that teams know how their scores come about.
func (s *Service) Policy(ctx context.Context) (Stored, error) {
	if err := s.canRead(ctx); err != nil {
		return Stored{}, err
	}
	return Load(ctx, s.db)
}

// canRead checks that the caller may read the policy: finding.view anywhere, or
// risk_policy.manage.
func (s *Service) canRead(ctx context.Context) error {
	scope, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil || !scope.Empty() {
		return err
	}
	return s.authz.Authorize(ctx, authz.RiskPolicyManage, authz.Global)
}

// Load reads the instance risk policy, with the number of products waiting for the
// recompute job.
func Load(ctx context.Context, conn db.DBTX) (Stored, error) {
	q := db.New(conn)
	row, err := q.GetPolicy(ctx)
	if err != nil {
		// The migration inserts the row.
		return Stored{}, fmt.Errorf("risk: reading the policy: %w", err)
	}
	st := Stored{Revision: int(row.Revision)}
	if st.Policy, err = decodeStored(text(row.Document)); err != nil {
		return Stored{}, err
	}
	if row.UpdatedBy.Valid {
		st.UpdatedBy = &UserRef{
			ID: row.UpdatedBy.Int64, Username: row.UpdatedByUsername, DisplayName: row.UpdatedByDisplayName,
			Disabled: row.UpdatedByDisabledAt.Valid,
		}
	}
	if row.UpdatedAt.Valid {
		t := row.UpdatedAt.Time
		st.UpdatedAt = &t
	}
	n, err := q.CountRecompute(ctx)
	if err != nil {
		return Stored{}, fmt.Errorf("risk: counting recompute requests: %w", err)
	}
	st.Pending = int(n)
	return st, nil
}

// Current reads the policy in force without a lock, for reads: priority bands of
// lists, gate rules and the breakdown of a finding.
func Current(ctx context.Context, conn db.DBTX) (Policy, error) {
	row, err := db.New(conn).GetPolicy(ctx)
	if err != nil {
		return Policy{}, fmt.Errorf("risk: reading the policy: %w", err)
	}
	return decodeStored(text(row.Document))
}

// ProductPending reports whether a product's findings wait for the recompute job: until
// it ran, some of them may carry the scores of an earlier policy or context.
func ProductPending(ctx context.Context, conn db.DBTX, productID int64) (bool, error) {
	pending, err := db.New(conn).ProductPending(ctx, productID)
	if err != nil {
		return false, fmt.Errorf("risk: reading the recompute requests: %w", err)
	}
	return pending, nil
}

// SetPolicy replaces the instance risk policy (risk_policy.manage, global); revision is
// the revision the change is based on (0 for the default policy). Tags must exist.
// Every product's findings are scored again by the recompute job, enqueued with the
// change.
func (s *Service) SetPolicy(ctx context.Context, p Policy, revision int) (Stored, error) {
	if err := s.authz.Authorize(ctx, authz.RiskPolicyManage, authz.Global); err != nil {
		return Stored{}, err
	}
	pr, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return Stored{}, authz.ErrUnauthenticated
	}
	if p.Tags == nil {
		p.Tags = map[string]int{}
	}
	if err := p.Validate(); err != nil {
		return Stored{}, err
	}
	doc, err := json.Marshal(p)
	if err != nil {
		return Stored{}, fmt.Errorf("risk: encoding the policy: %w", err)
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, err := q.GetPolicyForUpdate(ctx)
		if err != nil {
			return fmt.Errorf("risk: reading the policy: %w", err)
		}
		if int(cur.Revision) != revision {
			return ErrStaleRevision
		}
		if len(p.Tags) > 0 {
			names := slices.Sorted(keys(p.Tags))
			found, err := q.ExistingTags(ctx, names)
			if err != nil {
				return fmt.Errorf("risk: reading tags: %w", err)
			}
			for _, n := range names {
				if !slices.Contains(found, n) {
					return &ValidationError{Field: "tags." + n, Reason: "no such tag"}
				}
			}
		}
		from := text(cur.Document)
		if len(from) == 0 {
			def := DefaultPolicy()
			if from, err = json.Marshal(def); err != nil {
				return fmt.Errorf("risk: encoding the default policy: %w", err)
			}
		}
		now := s.now()
		if err := q.UpdatePolicy(ctx, db.UpdatePolicyParams{
			SchemaVersion: sql.NullInt32{Int32: SchemaVersion, Valid: true}, Document: doc,
			UpdatedBy: sql.NullInt64{Int64: pr.UserID, Valid: true}, UpdatedAt: sql.NullTime{Time: now, Valid: true},
		}); err != nil {
			return fmt.Errorf("risk: storing the policy: %w", err)
		}
		if err := q.RequestRecomputeAll(ctx, db.RequestRecomputeAllParams{RequestedAt: now}); err != nil {
			return fmt.Errorf("risk: requesting the recompute: %w", err)
		}
		if err := s.enqueue(ctx, tx, revision+1); err != nil {
			return err
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionRiskPolicyUpdate, Outcome: audit.OutcomeSuccess,
			ActorUserID: pr.UserID, ActorName: pr.Username, TargetType: audit.TargetTypeInstance,
			Details: map[string]any{"from": json.RawMessage(from), "to": json.RawMessage(doc), "revision": revision + 1},
		})
	})
	if err != nil {
		return Stored{}, err
	}
	if s.queue != nil {
		s.queue.Notify()
	}
	return Load(ctx, s.db)
}

func (s *Service) enqueue(ctx context.Context, tx *sql.Tx, revision int) error {
	if s.queue == nil {
		return nil
	}
	// One job per revision: a unique key stays taken after its job ran (until the job
	// is pruned), so a fixed key would leave later changes to the periodic run.
	_, err := s.queue.Enqueue(ctx, tx, JobRecompute, struct{}{}, jobs.EnqueueOptions{
		UniqueKey: fmt.Sprintf("%s@revision:%d", JobRecompute, revision),
	})
	if err != nil && !errors.Is(err, jobs.ErrDuplicate) {
		return fmt.Errorf("risk: queuing the recompute: %w", err)
	}
	return nil
}

// RequestRecompute asks the recompute job to score the findings of products again,
// in the transaction of an authorized change of their context (criticality,
// exposure, environment, tags). The periodic job picks it up within a minute.
func RequestRecompute(ctx context.Context, tx db.DBTX, now time.Time, productIDs ...int64) error {
	q := db.New(tx)
	for _, id := range productIDs {
		if err := q.RequestRecompute(ctx, db.RequestRecomputeParams{ProductID: id, RequestedAt: now}); err != nil {
			return fmt.Errorf("risk: requesting the recompute of product %d: %w", id, err)
		}
	}
	return nil
}

// Rescore stores the scores of findings with the policy in force, in the caller's
// transaction. It share-locks the policy, the findings, their assets and products
// first: changes of these wait for the transaction, and request their recompute
// after it.
func Rescore(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	q := db.New(tx)
	doc, err := q.GetPolicyForShare(ctx)
	if err != nil {
		return fmt.Errorf("risk: reading the policy: %w", err)
	}
	p, err := decodeStored(text(doc))
	if err != nil {
		return err
	}
	tagIDs, err := tagIDsOf(ctx, q, &p)
	if err != nil {
		return err
	}
	sorted := slices.Sorted(slices.Values(ids))
	if _, err := q.LockContext(ctx, sorted); err != nil {
		return fmt.Errorf("risk: locking the findings' context: %w", err)
	}
	args := make([]any, len(sorted))
	for i, id := range sorted {
		args[i] = id
	}
	if _, err := tx.ExecContext(ctx, p.upsertSQL(tagIDs, "f.id IN ("+placeholders(len(sorted))+")"), args...); err != nil {
		return fmt.Errorf("risk: scoring findings: %w", err)
	}
	return nil
}

// tagIDsOf resolves the policy's tags to their IDs; deleted tags drop out.
func tagIDsOf(ctx context.Context, q *db.Queries, p *Policy) (map[int64]int, error) {
	if len(p.Tags) == 0 {
		return nil, nil
	}
	rows, err := q.TagIDs(ctx, slices.Sorted(keys(p.Tags)))
	if err != nil {
		return nil, fmt.Errorf("risk: reading tags: %w", err)
	}
	out := make(map[int64]int, len(rows))
	for _, r := range rows {
		out[r.ID] = p.Tags[r.Name]
	}
	return out, nil
}

// Recompute works off the pending requests: for each product, all its findings are
// scored again in batches, each in its own short transaction that reads the policy
// in force, so that a newer change wins. A request is removed only if no newer one
// arrived meanwhile. It returns the number of products recomputed.
func (s *Service) Recompute(ctx context.Context) (int, error) {
	q := db.New(s.db)
	n := 0
	for {
		reqs, err := q.ListRecompute(ctx, recomputeRequests)
		if err != nil {
			return n, fmt.Errorf("risk: reading recompute requests: %w", err)
		}
		for _, r := range reqs {
			if err := s.recomputeProduct(ctx, r.ProductID); err != nil {
				return n, err
			}
			if err := q.FinishRecompute(ctx, db.FinishRecomputeParams(r)); err != nil {
				return n, fmt.Errorf("risk: finishing the recompute of product %d: %w", r.ProductID, err)
			}
			n++
		}
		if len(reqs) < recomputeRequests {
			return n, nil
		}
	}
}

func (s *Service) recomputeProduct(ctx context.Context, productID int64) error {
	q := db.New(s.db)
	for after := int64(0); ; {
		ids, err := q.ListProductFindingIDs(ctx, db.ListProductFindingIDsParams{ProductID: productID, AfterID: after, Limit: recomputeBatch})
		if err != nil {
			return fmt.Errorf("risk: reading findings of product %d: %w", productID, err)
		}
		if len(ids) > 0 {
			if err := s.recomputeBatch(ctx, productID, ids); err != nil {
				return err
			}
		}
		if len(ids) < recomputeBatch {
			// The bands may have moved without a score changing (new thresholds).
			if err := q.RecordChange(ctx, productID); err != nil {
				return fmt.Errorf("risk: recording a dashboard change of product %d: %w", productID, err)
			}
			return nil
		}
		after = ids[len(ids)-1]
	}
}

// deadlockAttempts bounds the retries of a batch that lost a deadlock.
const deadlockAttempts = 3

// recomputeBatch scores findings of a product. They are locked first, in ID order
// like imports and triage, so that the score follows every change committed before.
func (s *Service) recomputeBatch(ctx context.Context, productID int64, ids []int64) error {
	var err error
	for range deadlockAttempts {
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			if _, err := db.New(tx).LockFindings(ctx, ids); err != nil {
				return fmt.Errorf("risk: locking findings of product %d: %w", productID, err)
			}
			return Rescore(ctx, tx, ids)
		})
		if !database.IsDeadlock(err) {
			return err
		}
	}
	return err
}

// text returns a document read as text: nil when it is not set.
func text(doc string) []byte {
	if doc == "" {
		return nil
	}
	return []byte(doc)
}

// decodeStored decodes and validates a stored document; NULL is the default policy.
func decodeStored(doc []byte) (Policy, error) {
	p, err := Decode(doc)
	if err != nil {
		return Policy{}, err
	}
	if err := p.Validate(); err != nil {
		return Policy{}, fmt.Errorf("risk: the stored policy is invalid: %w", err)
	}
	return p, nil
}

func placeholders(n int) string {
	b := make([]byte, 0, 2*n)
	for i := range n {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '?')
	}
	return string(b)
}

// LockPolicy reads the policy in force with a share lock, in the caller's
// transaction: a tag is not deleted while the policy weighs it, and a policy edit
// that adds the tag waits for the deletion.
func LockPolicy(ctx context.Context, tx db.DBTX) (Policy, error) {
	doc, err := db.New(tx).GetPolicyForShare(ctx)
	if err != nil {
		return Policy{}, fmt.Errorf("risk: reading the policy: %w", err)
	}
	return decodeStored(text(doc))
}
