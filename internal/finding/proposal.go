package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// ProposalKind is what a proposal changes.
type ProposalKind string

// Proposal kinds.
const (
	// ProposalDecision proposes a triage decision.
	ProposalDecision ProposalKind = "decision"
	// ProposalSeverity proposes setting or removing the severity override.
	ProposalSeverity ProposalKind = "severity"
)

// ProposalKinds lists all kinds.
var ProposalKinds = []ProposalKind{ProposalDecision, ProposalSeverity}

// ProposalStatus is where a proposal stands.
type ProposalStatus string

// Proposal statuses. Only pending proposals change.
const (
	ProposalPending  ProposalStatus = "pending"
	ProposalApproved ProposalStatus = "approved"
	ProposalRejected ProposalStatus = "rejected"
	// ProposalWithdrawn: withdrawn by the proposer.
	ProposalWithdrawn ProposalStatus = "withdrawn"
	// ProposalSuperseded: a person changed the finding's triage directly meanwhile.
	ProposalSuperseded ProposalStatus = "superseded"
)

// ProposalStatuses lists all statuses.
var ProposalStatuses = []ProposalStatus{ProposalPending, ProposalApproved, ProposalRejected, ProposalWithdrawn, ProposalSuperseded}

// Valid reports whether s is a known status.
func (s ProposalStatus) Valid() bool { return slices.Contains(ProposalStatuses, s) }

// ProposalInput is a triage change to propose.
type ProposalInput struct {
	Kind ProposalKind
	// Decision is the content of a decision proposal; its Revision is not used.
	Decision DecisionInput
	// Severity is the override a severity proposal sets; empty removes the override.
	// Justification is the severity proposal's justification (required to set one).
	Severity      severity.Level
	Justification string
	// Revision is the finding's triage revision the proposal is based on.
	Revision int
	// AttachmentIDs are pending files of the caller on the finding that the proposal
	// keeps as its evidence; the approved decision shows them.
	AttachmentIDs []int64
}

func (in *ProposalInput) normalize(now time.Time) error {
	ids, err := attachment.NormalizeIDs(in.AttachmentIDs)
	if err != nil {
		return attachmentError(err)
	}
	in.AttachmentIDs = ids
	if len(in.Decision.AttachmentIDs) > 0 {
		return &ValidationError{Field: "attachment_ids", Reason: "belong to the proposal"}
	}
	switch in.Kind {
	case ProposalDecision:
		if in.Severity != "" {
			return &ValidationError{Field: "severity", Reason: "only severity proposals have a severity"}
		}
		return in.Decision.normalize(now)
	case ProposalSeverity:
		d := &in.Decision
		if d.State != "" || !d.ExpiresAt.IsZero() || d.DuplicateOf != 0 || d.Scope != "" || len(d.VersionIDs) > 0 {
			return &ValidationError{Field: "state", Reason: "severity proposals have no decision"}
		}
		c := severityChange{Level: in.Severity, Justification: in.Justification}
		if err := c.normalize(); err != nil {
			return err
		}
		in.Justification = c.Justification
		return nil
	default:
		return &ValidationError{Field: "kind", Reason: "must be decision or severity"}
	}
}

// Proposal is a triage change waiting for (or resolved by) a second person.
type Proposal struct {
	ID      int64
	Finding ProposalFinding
	Kind    ProposalKind
	// The content of a decision proposal (as in Decision).
	State         TriageState
	Justification string
	ExpiresAt     time.Time
	DuplicateOf   *Ref
	Scope         VersionScope
	VersionIDs    []int64
	// Severity is the override a severity proposal sets; empty removes it.
	Severity   severity.Level
	ProposedBy UserRef
	CreatedAt  time.Time
	Status     ProposalStatus
	// ResolvedBy approved, rejected or withdrew it (nil while pending and when
	// superseded); Reason is the reason of a rejection.
	ResolvedBy *UserRef
	ResolvedAt time.Time
	Reason     string
	// DecisionID is the decision an approved decision proposal created.
	DecisionID int64
	// What the caller may do with a pending proposal.
	CanApprove, CanReject, CanWithdraw bool
}

// ProposalFinding is the finding of a proposal, as it is now.
type ProposalFinding struct {
	ID      int64
	Title   string
	Product ProductRef
	// Severity is the effective severity.
	Severity severity.Level
	resolved severity.Level
}

// change returns the policy change of the proposal and the severity it is
// evaluated at, for the finding as it is now.
func (p *Proposal) change() (PolicyChange, severity.Level) {
	if p.Kind == ProposalSeverity {
		return ChangeSeverity, severityChangeLevel(p.Finding.Severity, p.Finding.resolved, p.Severity)
	}
	return decisionChange(p.State), p.Finding.Severity
}

// setPermissions sets what the caller (userID, with caps on the finding's product)
// may do with the proposal under policy p.
func (p *Proposal) setPermissions(policy *Policy, caps capabilities, userID int64) {
	p.CanApprove, p.CanReject, p.CanWithdraw = false, false, false
	if p.Status != ProposalPending {
		return
	}
	if p.ProposedBy.ID == userID {
		p.CanWithdraw = true
		return
	}
	change, level := p.change()
	p.CanApprove = policy.approves(caps, change, level)
	p.CanReject = p.CanApprove
}

// Propose records a triage change for approval by a second person. The
// caller must be allowed to apply or propose it under the product's policy; the
// finding must not have a pending proposal (409 proposal_pending). It returns the
// updated finding.
func (s *Service) Propose(ctx context.Context, id int64, in ProposalInput) (Detail, error) {
	userID, err := actor(ctx)
	if err != nil {
		return Detail{}, err
	}
	if err := in.normalize(s.now()); err != nil {
		return Detail{}, err
	}
	err = s.triage(ctx, id, triagePerms, &in.Revision, func(tx *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error) {
		g, err := s.governance(ctx, q, f)
		if err != nil {
			return false, err
		}
		return true, proposeLocked(ctx, tx, q, f, g, &in, userID, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// proposeLocked records a normalized proposal of the caller (userID, with g) for a
// locked finding without a pending proposal, if the policy lets the caller propose
// or apply it.
func proposeLocked(ctx context.Context, tx *sql.Tx, q *db.Queries, f *lockedFinding, g governance, in *ProposalInput, userID int64, now time.Time) error {
	if f.PendingProposalID.Valid {
		return &ConflictError{Reason: ReasonProposalPending, Revision: int(f.TriageRevision)}
	}
	id := f.ID
	params := db.InsertProposalParams{
		FindingID: id, ProductID: f.ProductID, Kind: string(in.Kind), ProposedBy: userID, CreatedAt: now,
	}
	details := map[string]any{"kind": in.Kind}
	var change PolicyChange
	var level severity.Level
	if in.Kind == ProposalDecision {
		change, level = decisionChange(in.Decision.State), f.level()
	} else {
		change, level = ChangeSeverity, severityChangeLevel(f.level(), severity.Level(f.Severity), in.Severity)
	}
	if g.policy.evaluate(g.caps, change, level) == OutcomeForbidden {
		return authz.ErrForbidden
	}
	var versions []int64
	if in.Kind == ProposalDecision {
		d := &in.Decision
		if err := g.checkRiskAcceptance(d, f.level(), now); err != nil {
			return err
		}
		if err := checkDecisionTargets(ctx, q, f, d); err != nil {
			return err
		}
		params.State = sql.NullString{String: string(d.State), Valid: true}
		params.Justification = d.Justification
		params.ExpiresAt = sql.NullTime{Time: d.ExpiresAt, Valid: !d.ExpiresAt.IsZero()}
		params.DuplicateOfID = sql.NullInt64{Int64: d.DuplicateOf, Valid: d.DuplicateOf != 0}
		params.VersionScope = sql.NullString{String: string(d.Scope), Valid: true}
		maps.Copy(details, decisionDetails(d))
		if d.Scope == ScopeVersions {
			versions = d.VersionIDs
		}
	} else {
		if in.Severity == "" && !f.SeverityOverride.Valid {
			return &ValidationError{Field: "severity", Reason: "the finding has no severity override to remove"}
		}
		params.Severity = sql.NullString{String: string(in.Severity), Valid: in.Severity != ""}
		params.Justification = in.Justification
		details["severity"] = nullableLevel(in.Severity)
		details["justification"] = in.Justification
	}
	pid, err := q.InsertProposal(ctx, params)
	if err != nil {
		return fmt.Errorf("finding: recording proposal: %w", err)
	}
	if len(versions) > 0 {
		args := make([]any, 0, 2*len(versions))
		for _, v := range versions {
			args = append(args, pid, v)
		}
		if err := insertRows(ctx, tx, "triage_proposal_versions", []string{"proposal_id", "version_id"}, args, ""); err != nil {
			return err
		}
	}
	if err := q.SetPendingProposal(ctx, db.SetPendingProposalParams{
		PendingProposalID: sql.NullInt64{Int64: pid, Valid: true}, ID: id,
	}); err != nil {
		return fmt.Errorf("finding: updating finding %d: %w", id, err)
	}
	f.PendingProposalID = sql.NullInt64{Int64: pid, Valid: true}
	if err := bindAttachments(ctx, tx, id, userID, attachment.Parent{Type: attachment.ParentProposal, ID: pid}, in.AttachmentIDs, now); err != nil {
		return err
	}
	details["proposal_id"] = pid
	if len(in.AttachmentIDs) > 0 {
		details["attachment_ids"] = in.AttachmentIDs
	}
	return insertEvent(ctx, q, id, userID, EventProposalCreated, details, now)
}

// nullableLevel returns nil for no level, so that JSON shows null for "remove".
func nullableLevel(l severity.Level) any {
	if l == "" {
		return nil
	}
	return l
}

// Approve applies a pending proposal: the caller must not be the
// proposer and must be allowed to apply the change as an approver under the policy
// in force now. The content is validated again; validation errors name the
// proposal's fields. It returns the updated finding.
func (s *Service) Approve(ctx context.Context, proposalID int64) (Detail, error) {
	userID, err := actor(ctx)
	if err != nil {
		return Detail{}, err
	}
	id, err := s.resolveProposal(ctx, proposalID, approverPerms, func(tx *sql.Tx, q *db.Queries, f *lockedFinding, p *db.LockProposalRow, now time.Time) error {
		if p.ProposedBy == userID {
			return authz.ErrForbidden // four-eyes
		}
		g, err := s.governance(ctx, q, f)
		if err != nil {
			return err
		}
		m := changeMeta{decidedBy: p.ProposedBy, approvedBy: userID, proposalID: p.ID}
		var decisionID int64
		if ProposalKind(p.Kind) == ProposalSeverity {
			c := severityChange{Level: severity.Level(p.Severity.String), Justification: p.Justification}
			if !g.policy.approves(g.caps, ChangeSeverity, severityChangeLevel(f.level(), severity.Level(f.Severity), c.Level)) {
				return authz.ErrForbidden
			}
			if _, err := applySeverity(ctx, tx, q, f, &c, m, now); err != nil {
				return err
			}
		} else {
			in, err := proposedDecision(ctx, q, p)
			if err != nil {
				return err
			}
			if !g.policy.approves(g.caps, decisionChange(in.State), f.level()) {
				return authz.ErrForbidden
			}
			if err := in.normalize(now); err != nil {
				return err
			}
			if err := g.checkRiskAcceptance(&in, f.level(), now); err != nil {
				return err
			}
			if err := checkDecisionTargets(ctx, q, f, &in); err != nil {
				return err
			}
			if decisionID, err = applyDecision(ctx, tx, q, f, &in, m, now); err != nil {
				return err
			}
		}
		return finishProposal(ctx, q, f, p.ID, db.ResolveProposalParams{
			Status: string(ProposalApproved), ResolvedBy: sql.NullInt64{Int64: userID, Valid: true},
			DecisionID: sql.NullInt64{Int64: decisionID, Valid: decisionID != 0},
		}, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// proposedDecision returns the decision a decision proposal proposes.
func proposedDecision(ctx context.Context, q *db.Queries, p *db.LockProposalRow) (DecisionInput, error) {
	in := DecisionInput{
		State: TriageState(p.State.String), Justification: p.Justification, ExpiresAt: p.ExpiresAt.Time,
		DuplicateOf: p.DuplicateOfID.Int64, Scope: VersionScope(p.VersionScope.String),
	}
	if in.Scope != ScopeVersions {
		return in, nil
	}
	rows, err := q.ListProposalVersions(ctx, []int64{p.ID})
	if err != nil {
		return in, fmt.Errorf("finding: reading versions of proposal %d: %w", p.ID, err)
	}
	for _, r := range rows {
		in.VersionIDs = append(in.VersionIDs, r.VersionID)
	}
	return in, nil
}

// Reject rejects a pending proposal with a reason; the finding stays as it is. The
// caller needs the same rights as for approving it. It returns the updated finding.
func (s *Service) Reject(ctx context.Context, proposalID int64, reason string) (Detail, error) {
	userID, err := actor(ctx)
	if err != nil {
		return Detail{}, err
	}
	reason = strings.TrimSpace(reason)
	switch {
	case reason == "":
		return Detail{}, &ValidationError{Field: "reason", Reason: "is required"}
	case utf8.RuneCountInString(reason) > maxJustification:
		return Detail{}, &ValidationError{Field: "reason", Reason: fmt.Sprintf("must have at most %d characters", maxJustification)}
	}
	id, err := s.resolveProposal(ctx, proposalID, approverPerms, func(_ *sql.Tx, q *db.Queries, f *lockedFinding, p *db.LockProposalRow, now time.Time) error {
		if p.ProposedBy == userID {
			return authz.ErrForbidden
		}
		g, err := s.governance(ctx, q, f)
		if err != nil {
			return err
		}
		change, level := decisionChange(TriageState(p.State.String)), f.level()
		if ProposalKind(p.Kind) == ProposalSeverity {
			change, level = ChangeSeverity, severityChangeLevel(f.level(), severity.Level(f.Severity), severity.Level(p.Severity.String))
		}
		if !g.policy.approves(g.caps, change, level) {
			return authz.ErrForbidden
		}
		if err := finishProposal(ctx, q, f, p.ID, db.ResolveProposalParams{
			Status: string(ProposalRejected), ResolvedBy: sql.NullInt64{Int64: userID, Valid: true}, ResolutionReason: reason,
		}, now); err != nil {
			return err
		}
		return insertEvent(ctx, q, f.ID, userID, EventProposalRejected, map[string]any{"proposal_id": p.ID, "reason": reason}, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// Withdraw withdraws one of the caller's pending proposals. It returns the updated
// finding.
func (s *Service) Withdraw(ctx context.Context, proposalID int64) (Detail, error) {
	userID, err := actor(ctx)
	if err != nil {
		return Detail{}, err
	}
	id, err := s.resolveProposal(ctx, proposalID, nil, func(_ *sql.Tx, q *db.Queries, f *lockedFinding, p *db.LockProposalRow, now time.Time) error {
		if p.ProposedBy != userID {
			return authz.ErrForbidden
		}
		if err := finishProposal(ctx, q, f, p.ID, db.ResolveProposalParams{
			Status: string(ProposalWithdrawn), ResolvedBy: sql.NullInt64{Int64: userID, Valid: true},
		}, now); err != nil {
			return err
		}
		return insertEvent(ctx, q, f.ID, userID, EventProposalWithdrawn, map[string]any{"proposal_id": p.ID}, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// resolveProposal runs fn for a pending proposal in the triage transaction of its
// finding (finding row lock first, then the proposal's), after checking that the
// caller sees the finding and holds one of perms. It returns the finding's ID.
func (s *Service) resolveProposal(ctx context.Context, proposalID int64, perms []authz.Permission,
	fn func(tx *sql.Tx, q *db.Queries, f *lockedFinding, p *db.LockProposalRow, now time.Time) error,
) (int64, error) {
	id, err := db.New(s.db).GetProposalFinding(ctx, proposalID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("finding: reading proposal %d: %w", proposalID, err)
	}
	return id, s.triage(ctx, id, perms, nil, func(tx *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error) {
		p, err := q.LockProposal(ctx, proposalID)
		if err != nil {
			return false, fmt.Errorf("finding: locking proposal %d: %w", proposalID, err)
		}
		if ProposalStatus(p.Status) != ProposalPending || p.FindingID != f.ID {
			return false, &ConflictError{Reason: ReasonProposalResolved, Revision: int(f.TriageRevision)}
		}
		return true, fn(tx, q, f, &p, now)
	})
}

// finishProposal resolves a pending proposal with r (its ID and time are set here)
// and clears it from the finding.
func finishProposal(ctx context.Context, q *db.Queries, f *lockedFinding, proposalID int64, r db.ResolveProposalParams, now time.Time) error {
	r.ID, r.ResolvedAt = proposalID, sql.NullTime{Time: now, Valid: true}
	if err := q.ResolveProposal(ctx, r); err != nil {
		return fmt.Errorf("finding: resolving proposal %d: %w", proposalID, err)
	}
	if err := q.SetPendingProposal(ctx, db.SetPendingProposalParams{ID: f.ID}); err != nil {
		return fmt.Errorf("finding: updating finding %d: %w", f.ID, err)
	}
	f.PendingProposalID = sql.NullInt64{}
	return nil
}

// proposalsByID reads proposals with their findings, newest first. The caller has
// checked access; the permission flags are not set.
func (s *Service) proposalsByID(ctx context.Context, q *db.Queries, ids []int64) ([]Proposal, error) {
	if len(ids) == 0 {
		return []Proposal{}, nil
	}
	rows, err := q.ListProposalsByID(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("finding: reading proposals: %w", err)
	}
	out := make([]Proposal, 0, len(rows))
	var scoped []int64
	for i := range rows {
		r := &rows[i]
		p := Proposal{
			ID: r.ID,
			Finding: ProposalFinding{
				ID: r.FindingID, Title: r.FindingTitle,
				Product:  ProductRef{ID: r.ProductID, TeamID: r.TeamID, Slug: r.ProductSlug, Name: r.ProductName},
				Severity: severity.Level(r.FindingSeverity), resolved: severity.Level(r.FindingResolvedSeverity),
			},
			Kind: ProposalKind(r.Kind), State: TriageState(r.State.String), Justification: r.Justification,
			ExpiresAt: r.ExpiresAt.Time, Scope: VersionScope(r.VersionScope.String), Severity: severity.Level(r.Severity.String),
			ProposedBy: UserRef{
				ID: r.ProposedBy, Username: r.ProposerUsername, DisplayName: r.ProposerDisplayName,
				Disabled: r.ProposerDisabledAt.Valid,
			},
			CreatedAt: r.CreatedAt, Status: ProposalStatus(r.Status), ResolvedAt: r.ResolvedAt.Time,
			Reason: r.ResolutionReason, DecisionID: r.DecisionID.Int64,
		}
		if r.DuplicateOfID.Valid {
			p.DuplicateOf = &Ref{ID: r.DuplicateOfID.Int64, Title: r.DuplicateOfTitle}
		}
		if r.ResolvedBy.Valid {
			p.ResolvedBy = &UserRef{
				ID: r.ResolvedBy.Int64, Username: r.ResolverUsername, DisplayName: r.ResolverDisplayName,
				Disabled: r.ResolverDisabledAt.Valid,
			}
		}
		if p.Scope == ScopeVersions {
			scoped = append(scoped, p.ID)
		}
		out = append(out, p)
	}
	if len(scoped) == 0 {
		return out, nil
	}
	versions, err := q.ListProposalVersions(ctx, scoped)
	if err != nil {
		return nil, fmt.Errorf("finding: reading versions of proposals: %w", err)
	}
	for i := range out {
		for _, v := range versions {
			if v.ProposalID == out[i].ID {
				out[i].VersionIDs = append(out[i].VersionIDs, v.VersionID)
			}
		}
	}
	return out, nil
}

// ProposalView selects the proposals of the inbox.
type ProposalView string

// Proposal views.
const (
	// ProposalViewReview: proposals of others on findings the caller approves
	// (finding.triage or finding.triage.approve), pending ones unless a status is given.
	ProposalViewReview ProposalView = "review"
	// ProposalViewMine: the caller's own proposals on findings they still see.
	ProposalViewMine ProposalView = "mine"
)

// ProposalListOptions filter the proposal inbox.
type ProposalListOptions struct {
	View ProposalView
	// Status filters by status; empty means pending for the review view and any for
	// the caller's own proposals.
	Status     ProposalStatus
	ProductIDs []int64
	Limit      int
	Cursor     string
}

// ListProposals returns the caller's proposal inbox, newest first, with keyset
// pagination. Each proposal says whether the caller may approve, reject or withdraw
// it; a champion's review list also shows proposals above their limit, which they
// cannot approve.
func (s *Service) ListProposals(ctx context.Context, opts ProposalListOptions) (pagination.Page[Proposal], error) {
	empty := pagination.Page[Proposal]{Items: []Proposal{}}
	userID, err := actor(ctx)
	if err != nil {
		return empty, err
	}
	switch {
	case opts.View != ProposalViewReview && opts.View != ProposalViewMine:
		return empty, &ValidationError{Field: "view", Reason: "must be review or mine"}
	case opts.Status != "" && !opts.Status.Valid():
		return empty, &ValidationError{Field: "status", Reason: "unknown status"}
	case len(opts.ProductIDs) > maxFilterValues:
		return empty, &ValidationError{Field: "product_id", Reason: fmt.Sprintf("at most %d values", maxFilterValues)}
	}
	var before struct {
		I int64 `json:"i"`
	}
	has, err := pagination.Decode(opts.Cursor, &before)
	if err != nil || (has && before.I <= 0) {
		return empty, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	if !has {
		before.I = math.MaxInt64
	}

	var scope authz.Filter
	if opts.View == ProposalViewReview {
		if opts.Status == "" {
			opts.Status = ProposalPending
		}
		for _, perm := range approverPerms {
			f, err := s.authz.Scope(ctx, perm)
			if err != nil {
				return empty, err
			}
			scope = unionFilter(scope, f)
		}
	} else if scope, err = s.authz.Scope(ctx, authz.FindingView); err != nil {
		return empty, err
	}
	if scope.Empty() {
		return empty, nil
	}
	all, products, err := s.listProducts(ctx, scope, nil, opts.ProductIDs)
	if err != nil || (!all && len(products) == 0) {
		return empty, err
	}

	limit := pagination.Limit(opts.Limit)
	// authz: scoped by products, the caller's scope for the view resolved by
	// listProducts; without a global scope the product_id predicate is always
	// added.
	var b strings.Builder
	args := make([]any, 0, len(products)+4)
	b.WriteString("SELECT id FROM triage_proposals WHERE id < ?")
	args = append(args, before.I)
	if opts.View == ProposalViewReview {
		b.WriteString(" AND proposed_by <> ?")
	} else {
		b.WriteString(" AND proposed_by = ?")
	}
	args = append(args, userID)
	if opts.Status != "" {
		b.WriteString(" AND status = ?")
		args = append(args, string(opts.Status))
	}
	if !all {
		b.WriteString(" AND product_id IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(products)), ", ") + ")")
		for _, p := range products {
			args = append(args, p)
		}
	}
	b.WriteString(" ORDER BY id DESC LIMIT ?")
	args = append(args, limit+1)
	ids, err := s.queryIDs(ctx, b.String(), args)
	if err != nil {
		return empty, err
	}
	items, err := s.proposalsByID(ctx, db.New(s.db), ids)
	if err != nil {
		return empty, err
	}
	if err := s.setProposalPermissions(ctx, items, userID); err != nil {
		return empty, err
	}
	return pagination.Build(items, limit, func(p Proposal) Proposal { return p }, func(p Proposal) any {
		return struct {
			I int64 `json:"i"`
		}{p.ID}
	}), nil
}

// queryIDs runs a built query that selects IDs.
func (s *Service) queryIDs(ctx context.Context, query string, args []any) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("finding: listing proposals: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("finding: reading proposals: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("finding: reading proposals: %w", err)
	}
	return ids, nil
}

// setProposalPermissions sets the permission flags of proposals for the caller,
// reading each product's policy and the caller's permissions on it once.
func (s *Service) setProposalPermissions(ctx context.Context, items []Proposal, userID int64) error {
	type governed struct {
		policy Policy
		caps   capabilities
	}
	q := db.New(s.db)
	products := map[int64]*governed{}
	for i := range items {
		pr := items[i].Finding.Product
		g := products[pr.ID]
		if g == nil {
			p, err := s.policyOf(ctx, q, pr.ID)
			if err != nil {
				return err
			}
			c, err := s.capabilities(ctx, authz.Product(pr.TeamID, pr.ID))
			if err != nil {
				return err
			}
			g = &governed{policy: p, caps: c}
			products[pr.ID] = g
		}
		items[i].setPermissions(&g.policy, g.caps, userID)
	}
	return nil
}

// unionFilter returns the objects visible under a or b.
func unionFilter(a, b authz.Filter) authz.Filter {
	if a.All || b.All {
		return authz.Filter{All: true}
	}
	return authz.Filter{
		TeamIDs:    sortedUnique(append(slices.Clone(a.TeamIDs), b.TeamIDs...)),
		ProductIDs: sortedUnique(append(slices.Clone(a.ProductIDs), b.ProductIDs...)),
	}
}

// ProposalInconsistency is a finding whose pending proposal does not match the
// proposals: it references one that is not pending, or a pending proposal of it is
// not referenced.
type ProposalInconsistency struct {
	FindingID  int64
	ProposalID int64
}

// VerifyProposals checks the pending proposal of every finding against the proposals
// and calls report for every mismatch. It returns the number of mismatches.
func (s *Service) VerifyProposals(ctx context.Context, report func(ProposalInconsistency) error) (int, error) {
	rows, err := db.New(s.db).ListInconsistentProposals(ctx)
	if err != nil {
		return 0, fmt.Errorf("finding: checking proposals: %w", err)
	}
	for _, r := range rows {
		if err := report(ProposalInconsistency{FindingID: r.FindingID, ProposalID: r.ProposalID}); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}
