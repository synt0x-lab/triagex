package license

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/license/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// ErrStaleRevision means that the policy changed since the revision a change is
// based on.
var ErrStaleRevision = errors.New("license: the policy changed meanwhile")

// UserRef identifies the person who last changed the policy.
type UserRef struct {
	ID          int64
	Username    string
	DisplayName string
	Disabled    bool
}

// Stored is the instance license policy as stored.
type Stored struct {
	Policy
	// Revision changes with every edit (optimistic concurrency); 0 for the default
	// policy, which nobody changed yet.
	Revision  int
	UpdatedBy *UserRef
	UpdatedAt *time.Time
	// Evaluated is what the license.reevaluate job last applied to the stored
	// components; nil before its first run.
	Evaluated *Evaluated
}

// Evaluated is a policy the license.reevaluate job applied.
type Evaluated struct {
	Policy
	Revision   int
	Normalizer int
	At         time.Time
}

// Pending reports whether the findings of stored components do not follow the
// current policy yet: the job has not applied it.
func (s *Stored) Pending() bool {
	return s.Evaluated == nil || s.Evaluated.Revision != s.Revision || s.Evaluated.Normalizer != NormalizerVersion
}

// JobReevaluate is the kind of the job that applies a changed license policy to the
// stored components. The importer runs it; SetPolicy enqueues it, and it
// is also periodic, for changes no request made (a new normalizer after an upgrade).
const JobReevaluate = "license.reevaluate"

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// Queue, if set, gets a JobReevaluate for every change.
	Queue *jobs.Queue
	Now   func() time.Time
}

// Service reads and changes the instance license policy.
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

// Policy returns the instance license policy. Everybody who views findings somewhere
// may read it, so that teams know why a license finding exists.
func (s *Service) Policy(ctx context.Context) (Stored, error) {
	if err := s.canRead(ctx); err != nil {
		return Stored{}, err
	}
	return Load(ctx, db.New(s.db))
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

// Catalog returns the SPDX license list for the policy editor, to the same readers
// as Policy.
func (s *Service) Catalog(ctx context.Context) ([]Info, error) {
	if err := s.canRead(ctx); err != nil {
		return nil, err
	}
	return Licenses(), nil
}

// SetPolicy replaces the instance license policy (risk_policy.manage, global);
// revision is the revision the change is based on (0 for the default policy). A
// JobReevaluate, enqueued with the change, applies it to the stored components.
func (s *Service) SetPolicy(ctx context.Context, p Policy, revision int) (Stored, error) {
	if err := s.authz.Authorize(ctx, authz.RiskPolicyManage, authz.Global); err != nil {
		return Stored{}, err
	}
	pr, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return Stored{}, authz.ErrUnauthenticated
	}
	if p.Licenses == nil {
		p.Licenses = map[string]Category{}
	}
	if err := p.Validate(); err != nil {
		return Stored{}, err
	}
	doc, err := json.Marshal(p)
	if err != nil {
		return Stored{}, fmt.Errorf("license: encoding the policy: %w", err)
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		cur, err := q.GetPolicyForUpdate(ctx)
		if err != nil {
			return fmt.Errorf("license: reading the policy: %w", err)
		}
		if int(cur.Revision) != revision {
			return ErrStaleRevision
		}
		from := text(cur.Document)
		if len(from) == 0 {
			def := DefaultPolicy()
			if from, err = json.Marshal(def); err != nil {
				return fmt.Errorf("license: encoding the default policy: %w", err)
			}
		}
		if err := q.UpdatePolicy(ctx, db.UpdatePolicyParams{
			SchemaVersion: sql.NullInt32{Int32: SchemaVersion, Valid: true}, Document: doc,
			UpdatedBy: sql.NullInt64{Int64: pr.UserID, Valid: true}, UpdatedAt: sql.NullTime{Time: s.now(), Valid: true},
		}); err != nil {
			return fmt.Errorf("license: storing the policy: %w", err)
		}
		if s.queue != nil {
			_, err := s.queue.Enqueue(ctx, tx, JobReevaluate, struct{}{}, jobs.EnqueueOptions{
				UniqueKey: fmt.Sprintf("%s@revision:%d", JobReevaluate, revision+1),
			})
			if err != nil && !errors.Is(err, jobs.ErrDuplicate) {
				return fmt.Errorf("license: queuing the re-evaluation: %w", err)
			}
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionLicensePolicyUpdate, Outcome: audit.OutcomeSuccess,
			ActorUserID: pr.UserID, ActorName: pr.Username, TargetType: audit.TargetTypeInstance,
			Details: map[string]any{"from": from, "to": json.RawMessage(doc), "revision": revision + 1},
		})
	})
	if err != nil {
		return Stored{}, err
	}
	if s.queue != nil {
		s.queue.Notify()
	}
	return Load(ctx, db.New(s.db))
}

// Load reads the instance license policy with q, which may be a transaction: imports
// evaluate the components they write with the policy in force.
func Load(ctx context.Context, q *db.Queries) (Stored, error) {
	row, err := q.GetPolicy(ctx)
	if err != nil {
		// The migration inserts the row.
		return Stored{}, fmt.Errorf("license: reading the policy: %w", err)
	}
	st := Stored{Policy: DefaultPolicy(), Revision: int(row.Revision)}
	if doc := text(row.Document); len(doc) > 0 {
		if st.Policy, err = decode(doc); err != nil {
			return Stored{}, err
		}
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
	if doc := text(row.EvaluatedDocument); row.EvaluatedRevision.Valid && len(doc) > 0 && row.EvaluatedNormalizer.Valid {
		p, err := decode(doc)
		if err != nil {
			return Stored{}, err
		}
		st.Evaluated = &Evaluated{
			Policy: p, Revision: int(row.EvaluatedRevision.Int32), Normalizer: int(row.EvaluatedNormalizer.Int32),
			At: row.EvaluatedAt.Time,
		}
	}
	return st, nil
}

// MarkEvaluated records that the license.reevaluate job applied a policy.
func MarkEvaluated(ctx context.Context, q *db.Queries, p *Policy, revision int, at time.Time) error {
	doc, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("license: encoding the policy: %w", err)
	}
	if err := q.SetEvaluated(ctx, db.SetEvaluatedParams{
		EvaluatedRevision:   sql.NullInt32{Int32: int32(revision), Valid: true}, //nolint:gosec // G115: a revision counter
		EvaluatedDocument:   doc,
		EvaluatedNormalizer: sql.NullInt32{Int32: NormalizerVersion, Valid: true},
		EvaluatedAt:         sql.NullTime{Time: at, Valid: true},
	}); err != nil {
		return fmt.Errorf("license: recording the evaluation: %w", err)
	}
	return nil
}

// text returns a document read as text: nil when it is not set.
func text(doc string) json.RawMessage {
	if doc == "" {
		return nil
	}
	return json.RawMessage(doc)
}

func decode(b []byte) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return Policy{}, fmt.Errorf("license: decoding the policy: %w", err)
	}
	if p.Licenses == nil {
		p.Licenses = map[string]Category{}
	}
	if err := p.Validate(); err != nil {
		return Policy{}, fmt.Errorf("license: the stored policy is invalid: %w", err)
	}
	return p, nil
}
