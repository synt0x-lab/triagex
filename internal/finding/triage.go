package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// TriageState is what people decided a finding is. It is independent of
// the detection status, which only imports change.
type TriageState string

// Triage states.
const (
	// TriageNew: nobody decided anything yet (the initial state only).
	TriageNew           TriageState = "new"
	TriageConfirmed     TriageState = "confirmed"
	TriageFalsePositive TriageState = "false_positive"
	TriageRiskAccepted  TriageState = "risk_accepted"
	TriageNotApplicable TriageState = "not_applicable"
	TriageDuplicate     TriageState = "duplicate"
)

// TriageStates lists all triage states.
var TriageStates = []TriageState{
	TriageNew, TriageConfirmed, TriageFalsePositive, TriageRiskAccepted, TriageNotApplicable, TriageDuplicate,
}

// Valid reports whether s is a known triage state.
func (s TriageState) Valid() bool { return slices.Contains(TriageStates, s) }

// Active reports whether an open finding in state s still needs work.
func (s TriageState) Active() bool { return s == TriageNew || s == TriageConfirmed }

// VersionScope is where a decision applies.
type VersionScope string

// Version scopes.
const (
	// ScopeAll: every version of the finding, including versions scanned later.
	ScopeAll VersionScope = "all"
	// ScopeVersions: only the listed versions.
	ScopeVersions VersionScope = "versions"
)

// VersionScopes lists all version scopes.
var VersionScopes = []VersionScope{ScopeAll, ScopeVersions}

const (
	// maxJustification bounds justifications (characters).
	maxJustification = 4000
	// maxRiskAcceptance bounds the expiry of risk acceptances for everyone;
	// the approval policy sets lower limits per severity.
	maxRiskAcceptance = maxRiskAcceptanceDays * 24 * time.Hour
	// maxDecisionVersions bounds the versions of one decision.
	maxDecisionVersions = 100
	// deadlockAttempts is how often a triage transaction runs before a deadlock is
	// reported.
	deadlockAttempts = 3
)

// DecisionInput is a triage decision to apply.
type DecisionInput struct {
	State         TriageState
	Justification string
	// ExpiresAt is required for risk acceptances and must be zero otherwise.
	ExpiresAt time.Time
	// DuplicateOf is the original finding of a duplicate.
	DuplicateOf int64
	// Scope defaults to ScopeAll; VersionIDs are the versions of ScopeVersions.
	Scope      VersionScope
	VersionIDs []int64
	// Revision is the finding's triage revision the decision is based on.
	Revision int
	// AttachmentIDs are pending files of the caller on the finding that the decision
	// keeps as its evidence. Not used by approvals: an approved decision
	// shows the files of its proposal.
	AttachmentIDs []int64
}

// Decision is a triage decision in effect.
type Decision struct {
	ID            int64
	State         TriageState
	Justification string
	ExpiresAt     time.Time
	// DuplicateOf is set for duplicates.
	DuplicateOf *Ref
	Scope       VersionScope
	// VersionIDs are the versions a ScopeVersions decision was applied to.
	VersionIDs []int64
	// DecidedBy decided it: the proposer of an approved proposal.
	DecidedBy UserRef
	// ApprovedBy and ProposalID are set for decisions of approved proposals.
	ApprovedBy *UserRef
	ProposalID int64
	CreatedAt  time.Time
}

// Ref identifies another finding.
type Ref struct {
	ID    int64
	Title string
}

// People finds the people findings can be assigned to. The access package owns
// users and role assignments; the finding package only asks.
type People interface {
	// Assignable reports whether the user is an active person (not a service
	// account) with finding.view on res.
	Assignable(ctx context.Context, userID int64, res authz.Resource) (bool, error)
	// ListAssignable returns up to limit such people whose username or display name
	// contains q, ordered by display name.
	ListAssignable(ctx context.Context, res authz.Resource, q string, limit int) ([]UserRef, error)
}

// lockedFinding is a finding locked for a triage change.
type lockedFinding struct {
	db.LockFindingForTriageRow
	TeamID int64
}

func (f *lockedFinding) resource() authz.Resource { return authz.Product(f.TeamID, f.ProductID) }

// level is the finding's effective severity.
func (f *lockedFinding) level() severity.Level { return severity.Level(f.EffectiveSeverity) }

// severityChangeLevel is the severity the policy evaluates a severity change of f at:
// the higher of the current and the new effective severity. Removing the
// override (to "") makes the resolved severity effective.
func severityChangeLevel(current, resolved, to severity.Level) severity.Level {
	if to == "" {
		to = resolved
	}
	return higher(current, to)
}

// Permissions that let a caller attempt a triage change; the policy decides the rest.
var (
	triagePerms   = []authz.Permission{authz.FindingTriage, authz.FindingTriageApprove, authz.FindingTriagePropose}
	approverPerms = []authz.Permission{authz.FindingTriage, authz.FindingTriageApprove}
)

// changeMeta records who made a triage change: the person who decided it and, for
// an approved proposal, the approver and the proposal.
type changeMeta struct {
	decidedBy  int64
	approvedBy int64
	proposalID int64
}

// actor is the person who made the change happen: the approver of a proposal, else
// the person who decided.
func (m changeMeta) actor() int64 {
	if m.approvedBy != 0 {
		return m.approvedBy
	}
	return m.decidedBy
}

// annotate adds the proposal of an approved change to its event details.
func (m changeMeta) annotate(details map[string]any) map[string]any {
	if m.proposalID != 0 {
		details["proposal_id"] = m.proposalID
		details["proposed_by"] = m.decidedBy
	}
	return details
}

// actor returns the caller's user ID.
func actor(ctx context.Context) (int64, error) {
	pr, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return 0, authz.ErrUnauthenticated
	}
	return pr.UserID, nil
}

// triage runs a triage change of a finding in a transaction that holds the
// finding's row lock: it checks that the caller sees the finding (else ErrNotFound)
// and has one of perms on it (else authz.ErrForbidden; no perms: seeing it is
// enough), and, unless revision is nil, that the change is based on the current
// triage revision. fn returns whether it changed anything; a change increments the
// revision. Deadlocks are retried.
//
// The finding's row lock serializes all changes of its triage, also against
// imports (which lock their findings before changing occurrences), so the
// transaction runs at READ COMMITTED: at REPEATABLE READ, the searches of locking
// statements (such as ending replaced decisions) take gap locks on shared indexes
// that block imports of other findings and deadlock with them.
func (s *Service) triage(ctx context.Context, id int64, perms []authz.Permission, revision *int,
	fn func(tx *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error),
) error {
	var err error
	for range deadlockAttempts {
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			q := db.New(tx)
			row, err := q.LockFindingForTriage(ctx, id)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return fmt.Errorf("finding: locking finding %d: %w", id, err)
			}
			team, err := q.GetProductTeam(ctx, row.ProductID)
			if err != nil {
				return fmt.Errorf("finding: reading the team of finding %d: %w", id, err)
			}
			f := &lockedFinding{LockFindingForTriageRow: row, TeamID: team}
			if err := s.authorizeAny(ctx, f.resource(), perms...); err != nil {
				return err
			}
			if revision != nil && *revision != int(f.TriageRevision) {
				return &ConflictError{Reason: ReasonStaleRevision, Revision: int(f.TriageRevision)}
			}
			changed, err := fn(tx, q, f, s.now())
			if err != nil || !changed {
				return err
			}
			if err := q.BumpTriageRevision(ctx, id); err != nil {
				return fmt.Errorf("finding: updating finding %d: %w", id, err)
			}
			return recordChange(ctx, q, f.ProductID)
		})
		if !database.IsDeadlock(err) {
			return err
		}
	}
	return err
}

// authorize checks perm on a finding of res: findings the caller does not see are
// ErrNotFound, actions the caller may not take authz.ErrForbidden.
func (s *Service) authorize(ctx context.Context, perm authz.Permission, res authz.Resource) error {
	err := s.authz.Authorize(ctx, authz.FindingView, res)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	if err != nil || perm == authz.FindingView {
		return err
	}
	return s.authz.Authorize(ctx, perm, res)
}

// authorizeAny checks that the caller sees a finding of res (else ErrNotFound) and
// holds at least one of perms on it (else authz.ErrForbidden); without perms, seeing
// it is enough.
func (s *Service) authorizeAny(ctx context.Context, res authz.Resource, perms ...authz.Permission) error {
	if err := s.authorize(ctx, authz.FindingView, res); err != nil || len(perms) == 0 {
		return err
	}
	for _, p := range perms {
		err := s.authz.Authorize(ctx, p, res)
		if !errors.Is(err, authz.ErrForbidden) {
			return err
		}
	}
	return authz.ErrForbidden
}

// capabilities returns the caller's triage permissions on a finding of res.
func (s *Service) capabilities(ctx context.Context, res authz.Resource) (capabilities, error) {
	var c capabilities
	for perm, dst := range map[authz.Permission]*bool{
		authz.FindingTriage: &c.triage, authz.FindingTriageApprove: &c.approve,
		authz.FindingTriagePropose: &c.propose, authz.TriagePolicyManage: &c.exceed,
	} {
		err := s.authz.Authorize(ctx, perm, res)
		switch {
		case err == nil:
			*dst = true
		case !errors.Is(err, authz.ErrForbidden):
			return capabilities{}, err
		}
	}
	return c, nil
}

// governance is the policy of a finding's product and the caller's permissions on
// it, read once per change.
type governance struct {
	policy Policy
	caps   capabilities
}

// governance reads the policy and the caller's permissions for a locked finding.
func (s *Service) governance(ctx context.Context, q *db.Queries, f *lockedFinding) (governance, error) {
	p, err := s.policyOf(ctx, q, f.ProductID)
	if err != nil {
		return governance{}, err
	}
	c, err := s.capabilities(ctx, f.resource())
	if err != nil {
		return governance{}, err
	}
	return governance{policy: p, caps: c}, nil
}

// checkRiskAcceptance checks the expiry of a risk acceptance against the policy's
// limit for the finding's severity; holders of triage_policy.manage may exceed it.
func (g governance) checkRiskAcceptance(in *DecisionInput, level severity.Level, now time.Time) error {
	if in.State != TriageRiskAccepted || g.caps.exceed {
		return nil
	}
	limit := g.policy.RiskAcceptanceLimit(level)
	if in.ExpiresAt.After(now.Add(limit)) {
		return &ValidationError{Field: "expires_at", Reason: fmt.Sprintf(
			"must be at most %d days ahead for a finding of severity %s (approval policy)",
			int(limit/(24*time.Hour)), policyLevel(level))}
	}
	return nil
}

// Decide applies a triage decision directly, as far as the product's approval
// policy allows the caller (otherwise authz.ErrForbidden, and the caller
// may propose it instead), and returns the updated finding. A pending proposal of
// the finding is superseded.
func (s *Service) Decide(ctx context.Context, id int64, in DecisionInput) (Detail, error) {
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
		return true, decideLocked(ctx, tx, q, f, g, &in, userID, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// decideLocked applies a normalized decision to a locked finding if the policy lets
// the caller (userID, with g) apply it directly, and supersedes a pending proposal.
func decideLocked(ctx context.Context, tx *sql.Tx, q *db.Queries, f *lockedFinding, g governance, in *DecisionInput, userID int64, now time.Time) error {
	if g.policy.evaluate(g.caps, decisionChange(in.State), f.level()) != OutcomeApply {
		return authz.ErrForbidden
	}
	if err := g.checkRiskAcceptance(in, f.level(), now); err != nil {
		return err
	}
	if err := checkDecisionTargets(ctx, q, f, in); err != nil {
		return err
	}
	decisionID, err := applyDecision(ctx, tx, q, f, in, changeMeta{decidedBy: userID}, now)
	if err != nil {
		return err
	}
	if err := bindAttachments(ctx, tx, f.ID, userID, attachment.Parent{Type: attachment.ParentDecision, ID: decisionID}, in.AttachmentIDs, now); err != nil {
		return err
	}
	return supersede(ctx, q, f, userID, EventDecisionApplied, now)
}

// checkDecisionTargets checks what a decision refers to: the original of a
// duplicate and the versions of a version-scoped decision.
func checkDecisionTargets(ctx context.Context, q *db.Queries, f *lockedFinding, in *DecisionInput) error {
	if in.State == TriageDuplicate {
		if err := checkDuplicateTarget(ctx, q, f, in.DuplicateOf); err != nil {
			return err
		}
	}
	if in.Scope == ScopeVersions {
		have, err := q.ListOccurrenceVersionIDs(ctx, f.ID)
		if err != nil {
			return fmt.Errorf("finding: reading versions of finding %d: %w", f.ID, err)
		}
		for _, v := range in.VersionIDs {
			if _, ok := slices.BinarySearch(have, v); !ok {
				return &ValidationError{Field: "version_ids", Reason: "the finding was not found in every listed version"}
			}
		}
	}
	return nil
}

// applyDecision records a checked decision, puts it into effect on the finding and
// its occurrences and writes the decision_applied event. It returns the
// decision's ID.
func applyDecision(ctx context.Context, tx *sql.Tx, q *db.Queries, f *lockedFinding, in *DecisionInput, m changeMeta, now time.Time) (int64, error) {
	id := f.ID
	decisionID, err := q.InsertDecision(ctx, db.InsertDecisionParams{
		FindingID: id, State: string(in.State), Justification: in.Justification,
		ExpiresAt:     sql.NullTime{Time: in.ExpiresAt, Valid: !in.ExpiresAt.IsZero()},
		DuplicateOfID: sql.NullInt64{Int64: in.DuplicateOf, Valid: in.DuplicateOf != 0},
		VersionScope:  string(in.Scope), DecidedBy: m.decidedBy,
		ApprovedBy: sql.NullInt64{Int64: m.approvedBy, Valid: m.approvedBy != 0},
		ProposalID: sql.NullInt64{Int64: m.proposalID, Valid: m.proposalID != 0},
		CreatedAt:  now,
	})
	if err != nil {
		return 0, fmt.Errorf("finding: recording decision: %w", err)
	}
	decision := sql.NullInt64{Int64: decisionID, Valid: true}
	keep := f.DecisionID.Int64 // the finding's default stays unless replaced
	if in.Scope == ScopeAll {
		if err := q.SetFindingTriageDefault(ctx, db.SetFindingTriageDefaultParams{
			TriageState: string(in.State), DecisionID: decision, ID: id,
		}); err != nil {
			return 0, fmt.Errorf("finding: updating finding %d: %w", id, err)
		}
		if err := q.SetTriageOfAllOccurrences(ctx, db.SetTriageOfAllOccurrencesParams{
			TriageState: string(in.State), DecisionID: decision, FindingID: id,
		}); err != nil {
			return 0, fmt.Errorf("finding: updating occurrences of finding %d: %w", id, err)
		}
		keep = decisionID
	} else {
		args := make([]any, 0, 2*len(in.VersionIDs))
		for _, v := range in.VersionIDs {
			args = append(args, decisionID, v)
		}
		if err := insertRows(ctx, tx, "triage_decision_versions", []string{"decision_id", "version_id"}, args, ""); err != nil {
			return 0, err
		}
		if _, err := q.SetTriageOfVersions(ctx, db.SetTriageOfVersionsParams{
			TriageState: string(in.State), DecisionID: decision, FindingID: id, VersionIds: in.VersionIDs,
		}); err != nil {
			return 0, fmt.Errorf("finding: updating occurrences of finding %d: %w", id, err)
		}
	}
	if _, err := q.EndReplacedDecisions(ctx, db.EndReplacedDecisionsParams{
		EndedAt: sql.NullTime{Time: now, Valid: true}, FindingID: id, KeepID: keep,
	}); err != nil {
		return 0, fmt.Errorf("finding: ending replaced decisions: %w", err)
	}
	if _, err := q.RecountFindings(ctx, []int64{id}); err != nil {
		return 0, fmt.Errorf("finding: counting occurrences: %w", err)
	}
	// A risk acceptance replaced by this decision gives a grace period.
	if err := extendSLAGrace(ctx, q, f.ProductID, id, now); err != nil {
		return 0, err
	}
	details := decisionDetails(in)
	details["decision_id"] = decisionID
	details["previous_state"] = f.TriageState
	return decisionID, insertEvent(ctx, q, id, m.actor(), EventDecisionApplied, m.annotate(details), now)
}

// decisionDetails describes the content of a decision in event details.
func decisionDetails(in *DecisionInput) map[string]any {
	details := map[string]any{"state": in.State, "version_scope": in.Scope, "justification": in.Justification}
	if in.Scope == ScopeVersions {
		details["version_ids"] = in.VersionIDs
	}
	if !in.ExpiresAt.IsZero() {
		details["expires_at"] = in.ExpiresAt
	}
	if in.DuplicateOf != 0 {
		details["duplicate_of"] = in.DuplicateOf
	}
	if len(in.AttachmentIDs) > 0 {
		details["attachment_ids"] = in.AttachmentIDs
	}
	return details
}

func (in *DecisionInput) normalize(now time.Time) error {
	in.Justification = strings.TrimSpace(in.Justification)
	if in.Scope == "" {
		in.Scope = ScopeAll
	}
	switch {
	case !in.State.Valid() || in.State == TriageNew:
		return &ValidationError{Field: "state", Reason: "must be confirmed, false_positive, risk_accepted, not_applicable or duplicate"}
	case utf8.RuneCountInString(in.Justification) > maxJustification:
		return &ValidationError{Field: "justification", Reason: fmt.Sprintf("must have at most %d characters", maxJustification)}
	case in.Justification == "" && in.State != TriageConfirmed && in.State != TriageDuplicate:
		return &ValidationError{Field: "justification", Reason: "is required for this state"}
	case in.State == TriageRiskAccepted && !in.ExpiresAt.After(now):
		return &ValidationError{Field: "expires_at", Reason: "a risk acceptance needs an expiry in the future"}
	case in.State == TriageRiskAccepted && in.ExpiresAt.After(now.Add(maxRiskAcceptance)):
		return &ValidationError{Field: "expires_at", Reason: "must be at most 3 years ahead"}
	case in.State != TriageRiskAccepted && !in.ExpiresAt.IsZero():
		return &ValidationError{Field: "expires_at", Reason: "only risk acceptances expire"}
	case in.State == TriageDuplicate && in.DuplicateOf <= 0:
		return &ValidationError{Field: "duplicate_of", Reason: "a duplicate needs the original finding"}
	case in.State != TriageDuplicate && in.DuplicateOf != 0:
		return &ValidationError{Field: "duplicate_of", Reason: "only duplicates have an original"}
	case !slices.Contains(VersionScopes, in.Scope):
		return &ValidationError{Field: "version_scope", Reason: "must be all or versions"}
	case in.State == TriageDuplicate && in.Scope != ScopeAll:
		return &ValidationError{Field: "version_scope", Reason: "a duplicate applies to all versions"}
	case in.Scope == ScopeAll && len(in.VersionIDs) > 0:
		return &ValidationError{Field: "version_ids", Reason: "only version-scoped decisions list versions"}
	case in.Scope == ScopeVersions && (len(in.VersionIDs) == 0 || len(in.VersionIDs) > maxDecisionVersions):
		return &ValidationError{Field: "version_ids", Reason: fmt.Sprintf("must list 1 to %d versions", maxDecisionVersions)}
	}
	if !in.ExpiresAt.IsZero() {
		in.ExpiresAt = in.ExpiresAt.UTC().Truncate(time.Microsecond)
	}
	in.VersionIDs = sortedUnique(in.VersionIDs)
	ids, err := attachment.NormalizeIDs(in.AttachmentIDs)
	if err != nil {
		return attachmentError(err)
	}
	in.AttachmentIDs = ids
	return nil
}

// bindAttachments binds pending files of the caller to a comment, decision or
// proposal in the transaction that creates it.
func bindAttachments(ctx context.Context, tx *sql.Tx, findingID, userID int64, parent attachment.Parent, ids []int64, now time.Time) error {
	return attachmentError(attachment.Bind(ctx, tx, findingID, userID, parent, ids, now))
}

// attachmentError maps the attachment package's input errors to the finding's.
func attachmentError(err error) error {
	var ve *attachment.ValidationError
	if errors.As(err, &ve) {
		return &ValidationError{Field: ve.Field, Reason: ve.Reason}
	}
	return err
}

// checkDuplicateTarget checks the original of a duplicate: another finding of the same
// product that is active in a version that counts, so that the original stands in for
// the duplicate in the lists, SLAs and dashboards. The caller may see the findings of the
// product, so the error tells what is wrong with the original; a finding of another
// product is reported like a missing one. Later changes of the original change nothing.
func checkDuplicateTarget(ctx context.Context, q *db.Queries, f *lockedFinding, target int64) error {
	invalid := &ValidationError{Field: "duplicate_of", Reason: "must be another finding of the same product"}
	if target == f.ID {
		return invalid
	}
	t, err := q.GetDuplicateTarget(ctx, target)
	if errors.Is(err, sql.ErrNoRows) {
		return invalid
	}
	if err != nil {
		return fmt.Errorf("finding: reading finding %d: %w", target, err)
	}
	reason := ""
	switch {
	case t.ProductID != f.ProductID:
		return invalid
	case t.OpenCount == 0:
		reason = "the original must be open; it is mitigated"
	case t.ActiveCount == 0:
		reason = "the original must be new or confirmed in a version where it is open"
	case t.Counts == 0:
		reason = "the original must be active in an active or maintained version; " +
			"it is only in versions that are archived or end of life, or its asset, product or team is archived"
	default:
		return nil
	}
	return &ValidationError{Field: "duplicate_of", Reason: reason}
}

// SetSeverityOverride overrides the severity of a finding directly, as far as the
// approval policy allows the caller (else authz.ErrForbidden). A pending proposal of
// the finding is superseded.
func (s *Service) SetSeverityOverride(ctx context.Context, id int64, level severity.Level, justification string, revision int) (Detail, error) {
	return s.changeSeverity(ctx, id, severityChange{Level: level, Justification: justification}, revision)
}

// RemoveSeverityOverride removes the severity override of a finding directly, as far
// as the approval policy allows the caller; without an override nothing changes.
func (s *Service) RemoveSeverityOverride(ctx context.Context, id int64, justification string, revision int) (Detail, error) {
	return s.changeSeverity(ctx, id, severityChange{Justification: justification}, revision)
}

// severityChange sets the severity override to Level, or removes it if Level is empty.
type severityChange struct {
	Level         severity.Level
	Justification string
}

func (c *severityChange) normalize() error {
	c.Justification = strings.TrimSpace(c.Justification)
	switch {
	case c.Level != "" && !c.Level.Valid():
		return &ValidationError{Field: "severity", Reason: "unknown severity"}
	case c.Level != "" && c.Justification == "":
		return &ValidationError{Field: "justification", Reason: "is required"}
	case utf8.RuneCountInString(c.Justification) > maxJustification:
		return &ValidationError{Field: "justification", Reason: fmt.Sprintf("must have at most %d characters", maxJustification)}
	}
	return nil
}

func (s *Service) changeSeverity(ctx context.Context, id int64, c severityChange, revision int) (Detail, error) {
	userID, err := actor(ctx)
	if err != nil {
		return Detail{}, err
	}
	if err := c.normalize(); err != nil {
		return Detail{}, err
	}
	err = s.triage(ctx, id, triagePerms, &revision, func(tx *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error) {
		if c.Level == "" && !f.SeverityOverride.Valid {
			return false, nil
		}
		g, err := s.governance(ctx, q, f)
		if err != nil {
			return false, err
		}
		level := severityChangeLevel(f.level(), severity.Level(f.Severity), c.Level)
		if g.policy.evaluate(g.caps, ChangeSeverity, level) != OutcomeApply {
			return false, authz.ErrForbidden
		}
		typ, err := applySeverity(ctx, tx, q, f, &c, changeMeta{decidedBy: userID}, now)
		if err != nil {
			return false, err
		}
		return true, supersede(ctx, q, f, userID, typ, now)
	})
	if err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// applySeverity sets or removes the severity override of a finding and writes the
// event, whose type it returns. Removing a missing override changes nothing but the
// event.
func applySeverity(ctx context.Context, tx *sql.Tx, q *db.Queries, f *lockedFinding, c *severityChange, m changeMeta, now time.Time) (EventType, error) {
	id := f.ID
	if c.Level == "" {
		if err := q.SetSeverityOverride(ctx, db.SetSeverityOverrideParams{ID: id}); err != nil {
			return "", fmt.Errorf("finding: removing severity override of finding %d: %w", id, err)
		}
		if err := updateSLADays(ctx, tx, q, f); err != nil {
			return "", err
		}
		details := map[string]any{"previous_severity": f.EffectiveSeverity}
		if c.Justification != "" {
			details["justification"] = c.Justification
		}
		return EventSeverityOverrideRemoved, insertEvent(ctx, q, id, m.actor(), EventSeverityOverrideRemoved, m.annotate(details), now)
	}
	if err := q.SetSeverityOverride(ctx, db.SetSeverityOverrideParams{
		SeverityOverride:           sql.NullString{String: string(c.Level), Valid: true},
		SeverityOverrideReason:     c.Justification,
		SeverityOverrideBy:         sql.NullInt64{Int64: m.decidedBy, Valid: true},
		SeverityOverrideAt:         sql.NullTime{Time: now, Valid: true},
		SeverityOverrideApprovedBy: sql.NullInt64{Int64: m.approvedBy, Valid: m.approvedBy != 0},
		ID:                         id,
	}); err != nil {
		return "", fmt.Errorf("finding: overriding severity of finding %d: %w", id, err)
	}
	if err := updateSLADays(ctx, tx, q, f); err != nil {
		return "", err
	}
	return EventSeverityOverrideSet, insertEvent(ctx, q, id, m.actor(), EventSeverityOverrideSet, m.annotate(map[string]any{
		"severity": c.Level, "previous_severity": f.EffectiveSeverity, "justification": c.Justification,
	}), now)
}

// updateSLADays recomputes the SLA days of a locked finding whose effective severity
// changed; the clock keeps running from its first-seen time. Its risk
// score follows the severity too.
func updateSLADays(ctx context.Context, tx *sql.Tx, q *db.Queries, f *lockedFinding) error {
	p, err := slaPolicyOf(ctx, q, f.ProductID)
	if err != nil {
		return err
	}
	if err := setSLADays(ctx, q, f.ProductID, &p, []int64{f.ID}); err != nil {
		return err
	}
	return risk.Rescore(ctx, tx, []int64{f.ID})
}

// supersede ends the pending proposal of a finding that a person changed directly,
// so that nobody approves it against a state that changed under it.
func supersede(ctx context.Context, q *db.Queries, f *lockedFinding, actorID int64, by EventType, now time.Time) error {
	if !f.PendingProposalID.Valid {
		return nil
	}
	pid := f.PendingProposalID.Int64
	if err := q.ResolveProposal(ctx, db.ResolveProposalParams{
		Status: string(ProposalSuperseded), ResolvedAt: sql.NullTime{Time: now, Valid: true}, ID: pid,
	}); err != nil {
		return fmt.Errorf("finding: superseding proposal %d: %w", pid, err)
	}
	if err := q.SetPendingProposal(ctx, db.SetPendingProposalParams{ID: f.ID}); err != nil {
		return fmt.Errorf("finding: updating finding %d: %w", f.ID, err)
	}
	f.PendingProposalID = sql.NullInt64{}
	return insertEvent(ctx, q, f.ID, actorID, EventProposalSuperseded, map[string]any{"proposal_id": pid, "by": by}, now)
}

// SetAssignee assigns a finding to a person, or clears the assignee with userID 0
// (finding.assign).
func (s *Service) SetAssignee(ctx context.Context, id, userID int64, revision int) (Detail, error) {
	if _, err := s.assign(ctx, id, userID, revision); err != nil {
		return Detail{}, err
	}
	return s.Get(ctx, id)
}

// assign sets the assignee of a finding and reports whether it changed.
func (s *Service) assign(ctx context.Context, id, userID int64, revision int) (bool, error) {
	actorID, err := actor(ctx)
	if err != nil {
		return false, err
	}
	if userID < 0 {
		return false, &ValidationError{Field: "user_id", Reason: "must be a user ID"}
	}
	changed := false
	err = s.triage(ctx, id, []authz.Permission{authz.FindingAssign}, &revision, func(_ *sql.Tx, q *db.Queries, f *lockedFinding, now time.Time) (bool, error) {
		changed = false
		if f.AssigneeID.Int64 == userID {
			return false, nil
		}
		if userID != 0 {
			ok, err := s.people.Assignable(ctx, userID, f.resource())
			if err != nil {
				return false, err
			}
			if !ok {
				return false, &ValidationError{Field: "user_id", Reason: "must be an active person who can see the finding"}
			}
		}
		if err := q.SetAssignee(ctx, db.SetAssigneeParams{
			AssigneeID: sql.NullInt64{Int64: userID, Valid: userID != 0}, ID: id,
		}); err != nil {
			return false, fmt.Errorf("finding: assigning finding %d: %w", id, err)
		}
		changed = true
		return true, insertEvent(ctx, q, id, actorID, EventAssigneeChanged, map[string]any{
			"from": nullableID(f.AssigneeID.Int64), "to": nullableID(userID),
		}, now)
	})
	return changed, err
}

// AssignableUsers returns the people the caller may assign the finding to
// (finding.assign), filtered by q.
func (s *Service) AssignableUsers(ctx context.Context, id int64, q string, limit int) ([]UserRef, error) {
	row, err := db.New(s.db).GetFinding(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("finding: reading finding %d: %w", id, err)
	}
	res := authz.Product(row.TeamID, row.ProductID)
	if err := s.authorize(ctx, authz.FindingAssign, res); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	return s.people.ListAssignable(ctx, res, strings.TrimSpace(q), limit)
}

// allowedActions returns the triage actions the caller may take on a finding of res,
// given their triage capabilities there.
func (s *Service) allowedActions(ctx context.Context, res authz.Resource, caps capabilities) ([]Action, error) {
	out := []Action{}
	if caps.any() {
		out = append(out, ActionTriage)
	}
	for _, a := range []struct {
		action Action
		perm   authz.Permission
	}{{ActionAssign, authz.FindingAssign}, {ActionComment, authz.FindingComment}, {ActionTicket, authz.FindingTicket}} {
		err := s.authz.Authorize(ctx, a.perm, res)
		if err == nil {
			out = append(out, a.action)
		} else if !errors.Is(err, authz.ErrForbidden) {
			return nil, err
		}
	}
	return out, nil
}

// insertEvent records a change of the whole finding in its history; actorID is 0
// for the system. Imports record the events of versions themselves.
func insertEvent(ctx context.Context, q *db.Queries, findingID, actorID int64, typ EventType, details map[string]any, at time.Time) error {
	raw, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("finding: encoding event details: %w", err)
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		FindingID: findingID,
		ActorID:   sql.NullInt64{Int64: actorID, Valid: actorID != 0},
		Type:      string(typ), Details: raw, CreatedAt: at,
	}); err != nil {
		return fmt.Errorf("finding: recording event: %w", err)
	}
	if e, ok := notification(findingID, actorID, typ, details); ok {
		return outbox.Record(ctx, q.Conn(), e, at)
	}
	return nil
}

// EventProposalApproved is the notification event of an approved
// proposal: approvals write the event of the change they apply, the outbox this one.
const EventProposalApproved = "proposal_approved"

// rawID returns an ID as written into event details before encoding (int64, or nil
// for nobody).
func rawID(v any) int64 {
	switch id := v.(type) {
	case int64:
		return id
	case int:
		return int64(id)
	default:
		return 0
	}
}

// notification returns the outbox event of a history event that people are notified
// about. Comments are handled by addComment, which knows whether they mention anyone.
func notification(findingID, actorID int64, typ EventType, details map[string]any) (outbox.Event, bool) {
	e := outbox.Event{Event: string(typ), FindingID: findingID, ActorID: actorID}
	proposal := rawID(details["proposal_id"])
	switch typ {
	case EventAssigneeChanged:
		to := rawID(details["to"])
		if to == 0 || to == actorID {
			return e, false
		}
		e.UserID = to
	case EventProposalCreated, EventProposalRejected, EventProposalSuperseded:
		e.Details = map[string]any{"proposal_id": proposal}
	case EventDecisionApplied, EventSeverityOverrideSet, EventSeverityOverrideRemoved:
		if proposal == 0 {
			return e, false
		}
		e.Event, e.Details = EventProposalApproved, map[string]any{"proposal_id": proposal}
	default:
		return e, false
	}
	return e, true
}

// nullableID returns nil for 0, so that JSON shows null for "nobody".
func nullableID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}
