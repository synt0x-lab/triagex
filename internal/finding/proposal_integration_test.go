//go:build integration

package finding_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// roleSource is a fake assignment source: role assignments per user.
type roleSource map[int64][]authz.Assignment

func (r roleSource) AssignmentsOf(_ context.Context, userID int64) ([]authz.Assignment, error) {
	return r[userID], nil
}

// policyFixture is a triage fixture whose service authorizes with the real role
// definitions: a security lead and analyst (global), a champion, two members and a
// viewer of the product's team, and a stranger.
type policyFixture struct {
	*triageFixture
	svc                                                        *finding.Service
	lead, analyst, champion, member, member2, viewer, stranger int64
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	pf := &policyFixture{triageFixture: newTriageFixture(t)}
	team := authz.TeamScope(pf.product.Team.ID)
	roles := roleSource{}
	for _, u := range []struct {
		id    *int64
		name  string
		role  authz.Role
		scope authz.Scope
	}{
		{&pf.lead, "lead", authz.RoleSecurityLead, authz.GlobalScope},
		{&pf.analyst, "analyst", authz.RoleSecurityAnalyst, authz.GlobalScope},
		{&pf.champion, "champion", authz.RoleSecurityChampion, team},
		{&pf.member, "member", authz.RoleTeamMember, team},
		{&pf.member2, "member2", authz.RoleTeamMember, team},
		{&pf.viewer, "viewer", authz.RoleTeamViewer, team},
		{&pf.stranger, "stranger", authz.RoleTeamMember, authz.TeamScope(pf.product.Team.ID + 1000)},
	} {
		*u.id = pf.user(t, u.name)
		roles[*u.id] = []authz.Assignment{{Role: u.role, Scope: u.scope}}
	}
	pf.svc = finding.NewService(finding.Options{
		DB: pf.db, Authorizer: authz.NewRBAC(roles), People: pf.people, Now: func() time.Time { return pf.now },
	})
	return pf
}

// finding imports one finding of the given severity and returns its ID.
func (pf *policyFixture) finding(t *testing.T, cve string, level severity.Level) int64 {
	t.Helper()
	pf.mustApply(t, scan{partial: true, findings: []*parser.Finding{vuln("trivy", cve, "pkg:npm/"+cve, level)}})
	page, err := pf.tsvc.List(t.Context(), finding.ListOptions{Query: cve, Limit: 10})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("finding %s: %d, %v", cve, len(page.Items), err)
	}
	return page.Items[0].ID
}

// detail reads a finding as a user.
func (pf *policyFixture) detail(t *testing.T, user, id int64) finding.Detail {
	t.Helper()
	d, err := pf.svc.Get(as(t.Context(), user), id)
	if err != nil {
		t.Fatalf("Get(%d) as %d: %v", id, user, err)
	}
	return d
}

// propose proposes as a user, based on the current revision.
func (pf *policyFixture) propose(t *testing.T, user, id int64, in finding.ProposalInput) (finding.Detail, error) {
	t.Helper()
	in.Revision = pf.get(t, id).TriageRevision
	d, err := pf.svc.Propose(as(t.Context(), user), id, in)
	if err == nil {
		pf.check(t)
	}
	return d, err
}

func (pf *policyFixture) mustPropose(t *testing.T, user, id int64, in finding.ProposalInput) *finding.Proposal {
	t.Helper()
	d, err := pf.propose(t, user, id, in)
	if err != nil {
		t.Fatalf("Propose(%+v) error = %v", in, err)
	}
	if d.PendingProposal == nil || d.PendingProposal.Status != finding.ProposalPending || !d.ProposalPending {
		t.Fatalf("pending proposal = %+v", d.PendingProposal)
	}
	return d.PendingProposal
}

// decideAs applies a decision as a user, based on the current revision.
func (pf *policyFixture) decideAs(user, id int64, t *testing.T, in finding.DecisionInput) error {
	t.Helper()
	in.Revision = pf.get(t, id).TriageRevision
	_, err := pf.svc.Decide(as(t.Context(), user), id, in)
	return err
}

func falsePositive() finding.ProposalInput {
	return finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageFalsePositive, Justification: "test fixture",
	}}
}

// setPolicy sets the product's policy as the lead.
func (pf *policyFixture) setPolicy(t *testing.T, change func(p *finding.Policy)) {
	t.Helper()
	ctx := as(t.Context(), pf.lead)
	cur, err := pf.svc.ProductPolicy(ctx, pf.product.ID)
	if err != nil {
		t.Fatal(err)
	}
	rev := cur.Revision
	if cur.Inherited {
		rev = 0
	}
	p := cur.Policy
	change(&p)
	if _, err := pf.svc.SetProductPolicy(ctx, pf.product.ID, p, rev); err != nil {
		t.Fatalf("SetProductPolicy() = %v", err)
	}
}

func TestProposalApproval(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	id := pf.finding(t, "CVE-2026-0001", severity.Medium)

	// The default policy: members propose false positives, champions apply them up to high.
	d := pf.detail(t, pf.member, id)
	if d.TriageOptions.Decisions[finding.TriageFalsePositive] != finding.OutcomePropose ||
		d.TriageOptions.Decisions[finding.TriageConfirmed] != finding.OutcomeApply ||
		d.TriageOptions.Decisions[finding.TriageDuplicate] != finding.OutcomePropose ||
		d.TriageOptions.MaxRiskAcceptanceDays != 180 || !slices.Contains(d.AllowedActions, finding.ActionTriage) {
		t.Errorf("member options = %+v, actions %v", d.TriageOptions, d.AllowedActions)
	}
	if d = pf.detail(t, pf.viewer, id); slices.Contains(d.AllowedActions, finding.ActionTriage) ||
		d.TriageOptions.Decisions[finding.TriageConfirmed] != finding.OutcomeForbidden {
		t.Errorf("viewer options = %+v, actions %v", d.TriageOptions, d.AllowedActions)
	}
	if d = pf.detail(t, pf.lead, id); d.TriageOptions.MaxRiskAcceptanceDays != 0 {
		t.Errorf("lead risk acceptance limit = %d, want none", d.TriageOptions.MaxRiskAcceptanceDays)
	}

	// A member cannot apply what they may only propose.
	if err := pf.decideAs(pf.member, id, t, falsePositive().Decision); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("member Decide(false positive) = %v, want forbidden", err)
	}
	// Confirming needs no approval.
	if err := pf.decideAs(pf.member, id, t, finding.DecisionInput{State: finding.TriageConfirmed}); err != nil {
		t.Fatalf("member Decide(confirmed) = %v", err)
	}

	p := pf.mustPropose(t, pf.member, id, falsePositive())
	if p.ProposedBy.ID != pf.member || p.State != finding.TriageFalsePositive || !p.CanWithdraw || p.CanApprove {
		t.Errorf("proposal as seen by its proposer = %+v", p)
	}
	// The finding still is what it was.
	if d := pf.get(t, id); d.TriageState != finding.TriageConfirmed {
		t.Errorf("state after proposing = %s", d.TriageState)
	}

	// One pending proposal per finding.
	var ce *finding.ConflictError
	if _, err := pf.propose(t, pf.member2, id, falsePositive()); !errors.As(err, &ce) || ce.Reason != finding.ReasonProposalPending {
		t.Fatalf("second Propose() = %v, want proposal_pending", err)
	}
	// Proposals are based on the current revision like direct changes.
	if _, err := pf.svc.Propose(as(ctx, pf.member2), id, falsePositive()); !errors.As(err, &ce) {
		t.Fatalf("stale Propose() = %v, want a conflict", err)
	}

	// Four-eyes: the proposer neither approves nor rejects.
	if _, err := pf.svc.Approve(as(ctx, pf.member), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("own Approve() = %v", err)
	}
	if _, err := pf.svc.Reject(as(ctx, pf.member), p.ID, "no"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("own Reject() = %v", err)
	}
	// Members do not approve; viewers neither; strangers do not see it.
	for user, want := range map[int64]error{pf.member2: authz.ErrForbidden, pf.viewer: authz.ErrForbidden, pf.stranger: finding.ErrNotFound} {
		if _, err := pf.svc.Approve(as(ctx, user), p.ID); !errors.Is(err, want) {
			t.Errorf("Approve() as %d = %v, want %v", user, err, want)
		}
	}
	if d := pf.detail(t, pf.champion, id); d.PendingProposal == nil || !d.PendingProposal.CanApprove || d.PendingProposal.CanWithdraw {
		t.Errorf("proposal as seen by the champion = %+v", d.PendingProposal)
	}

	d, err := pf.svc.Approve(as(ctx, pf.champion), p.ID)
	if err != nil {
		t.Fatalf("champion Approve() = %v", err)
	}
	pf.check(t)
	if d.TriageState != finding.TriageFalsePositive || d.PendingProposal != nil || d.ProposalPending || len(d.Decisions) != 1 {
		t.Fatalf("approved = %s, proposal %+v, %d decisions", d.TriageState, d.PendingProposal, len(d.Decisions))
	}
	dec := d.Decisions[0]
	if dec.DecidedBy.ID != pf.member || dec.ApprovedBy == nil || dec.ApprovedBy.ID != pf.champion || dec.ProposalID != p.ID {
		t.Errorf("decision = %+v", dec)
	}
	if _, err := pf.svc.Approve(as(ctx, pf.analyst), p.ID); !errors.As(err, &ce) || ce.Reason != finding.ReasonProposalResolved {
		t.Errorf("second Approve() = %v, want proposal_resolved", err)
	}

	// History: the approval is the decision event, by the approver, naming the proposal.
	page, err := pf.tsvc.Events(ctx, id, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	e := page.Items[0]
	if e.Type != finding.EventDecisionApplied || e.Actor == nil || e.Actor.ID != pf.champion ||
		e.Details["proposal_id"] != float64(p.ID) || e.Details["proposed_by"] != float64(pf.member) {
		t.Errorf("approval event = %+v", e)
	}
	if page.Items[1].Type != finding.EventProposalCreated || page.Items[1].Details["state"] != "false_positive" {
		t.Errorf("proposal event = %+v", page.Items[1])
	}

	// The inbox: resolved proposals are no longer to review, but in the proposer's list.
	if got := pf.inbox(t, pf.champion, finding.ProposalViewReview, ""); len(got) != 0 {
		t.Errorf("champion review inbox = %+v", got)
	}
	mine := pf.inbox(t, pf.member, finding.ProposalViewMine, "")
	if len(mine) != 1 || mine[0].Status != finding.ProposalApproved || mine[0].ResolvedBy == nil ||
		mine[0].ResolvedBy.ID != pf.champion || mine[0].DecisionID != dec.ID || mine[0].CanWithdraw {
		t.Errorf("member's proposals = %+v", mine)
	}
}

func (pf *policyFixture) inbox(t *testing.T, user int64, view finding.ProposalView, status finding.ProposalStatus) []finding.Proposal {
	t.Helper()
	page, err := pf.svc.ListProposals(as(t.Context(), user), finding.ProposalListOptions{View: view, Status: status, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return page.Items
}

func TestProposalLimitsAndFourEyes(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	critical := pf.finding(t, "CVE-2026-0002", severity.Critical)

	// Above the champion limit the champion proposes, and cannot approve.
	if d := pf.detail(t, pf.champion, critical); d.TriageOptions.Decisions[finding.TriageFalsePositive] != finding.OutcomePropose {
		t.Errorf("champion options on a critical = %+v", d.TriageOptions.Decisions)
	}
	p := pf.mustPropose(t, pf.member, critical, falsePositive())
	if _, err := pf.svc.Approve(as(ctx, pf.champion), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("champion Approve(critical) = %v", err)
	}
	if _, err := pf.svc.Reject(as(ctx, pf.champion), p.ID, "no"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("champion Reject(critical) = %v", err)
	}
	// The champion's inbox shows it without the right to approve.
	review := pf.inbox(t, pf.champion, finding.ProposalViewReview, "")
	if len(review) != 1 || review[0].CanApprove || review[0].CanReject || review[0].Finding.Severity != severity.Critical {
		t.Errorf("champion review inbox = %+v", review)
	}
	// Members have no review inbox.
	if got := pf.inbox(t, pf.member2, finding.ProposalViewReview, ""); len(got) != 0 {
		t.Errorf("member review inbox = %+v", got)
	}

	// A rejection needs a reason and leaves the finding as it is.
	var ve *finding.ValidationError
	if _, err := pf.svc.Reject(as(ctx, pf.analyst), p.ID, "  "); !errors.As(err, &ve) || ve.Field != "reason" {
		t.Fatalf("Reject(no reason) = %v", err)
	}
	d, err := pf.svc.Reject(as(ctx, pf.analyst), p.ID, "it is reachable")
	if err != nil {
		t.Fatal(err)
	}
	pf.check(t)
	if d.TriageState != finding.TriageNew || d.PendingProposal != nil || len(d.Decisions) != 0 {
		t.Errorf("rejected = %s, %+v, %d decisions", d.TriageState, d.PendingProposal, len(d.Decisions))
	}
	mine := pf.inbox(t, pf.member, finding.ProposalViewMine, finding.ProposalRejected)
	if len(mine) != 1 || mine[0].Reason != "it is reachable" || mine[0].ResolvedBy.ID != pf.analyst {
		t.Errorf("rejected proposal = %+v", mine)
	}

	// Four-eyes also for people who could apply directly.
	p = pf.mustPropose(t, pf.lead, critical, falsePositive())
	if _, err := pf.svc.Approve(as(ctx, pf.lead), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("lead approving own = %v", err)
	}
	if got := pf.inbox(t, pf.lead, finding.ProposalViewReview, ""); len(got) != 0 {
		t.Errorf("own proposal in the lead's review inbox: %+v", got)
	}
	if _, err := pf.svc.Approve(as(ctx, pf.analyst), p.ID); err != nil {
		t.Fatalf("analyst Approve() = %v", err)
	}
	pf.check(t)

	// Withdrawing: only by the proposer.
	p = pf.mustPropose(t, pf.member, critical, finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageNotApplicable, Justification: "not deployed",
	}})
	if _, err := pf.svc.Withdraw(as(ctx, pf.analyst), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("analyst Withdraw() = %v", err)
	}
	if d, err = pf.svc.Withdraw(as(ctx, pf.member), p.ID); err != nil || d.PendingProposal != nil {
		t.Fatalf("Withdraw() = %+v, %v", d.PendingProposal, err)
	}
	pf.check(t)
	types := pf.eventTypes(t, critical)
	if types[0] != finding.EventProposalWithdrawn || !slices.Contains(types, finding.EventProposalRejected) {
		t.Errorf("history = %v", types)
	}
}

func TestProposalSuperseding(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	id := pf.finding(t, "CVE-2026-0003", severity.High)

	// Assignments and comments do not supersede.
	p := pf.mustPropose(t, pf.member, id, falsePositive())
	if _, err := pf.svc.SetAssignee(as(ctx, pf.member), id, pf.bob, pf.get(t, id).TriageRevision); err != nil {
		t.Fatal(err)
	}
	if _, err := pf.svc.AddComment(as(ctx, pf.member2), id, "why?", nil); err != nil {
		t.Fatal(err)
	}
	if d := pf.get(t, id); d.PendingProposal == nil || d.PendingProposal.ID != p.ID {
		t.Fatalf("proposal after assignment = %+v", d.PendingProposal)
	}

	// A direct decision supersedes it.
	if err := pf.decideAs(pf.analyst, id, t, finding.DecisionInput{State: finding.TriageConfirmed}); err != nil {
		t.Fatal(err)
	}
	pf.check(t)
	if d := pf.get(t, id); d.PendingProposal != nil {
		t.Fatalf("proposal after a direct decision = %+v", d.PendingProposal)
	}
	if got := pf.inbox(t, pf.member, finding.ProposalViewMine, finding.ProposalSuperseded); len(got) != 1 || got[0].ResolvedBy != nil {
		t.Errorf("superseded proposals = %+v", got)
	}
	var ce *finding.ConflictError
	if _, err := pf.svc.Approve(as(ctx, pf.analyst), p.ID); !errors.As(err, &ce) || ce.Reason != finding.ReasonProposalResolved {
		t.Errorf("Approve(superseded) = %v", err)
	}

	// A direct severity change supersedes too.
	pf.mustPropose(t, pf.member, id, falsePositive())
	d, err := pf.svc.SetSeverityOverride(as(ctx, pf.analyst), id, severity.Low, "only in tests", pf.get(t, id).TriageRevision)
	if err != nil || d.PendingProposal != nil {
		t.Fatalf("SetSeverityOverride() = %+v, %v", d.PendingProposal, err)
	}
	pf.check(t)

	// The expiry of a risk acceptance does not: a renewal proposal stays valid.
	if err := pf.decideAs(pf.lead, id, t, finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "waiting for the vendor", ExpiresAt: pf.now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	renewal := pf.mustPropose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "vendor still working on it", ExpiresAt: pf.now.Add(30 * 24 * time.Hour),
	}})
	pf.now = pf.now.Add(48 * time.Hour)
	if n, err := pf.svc.ExpireRiskAcceptances(ctx); err != nil || n != 1 {
		t.Fatalf("ExpireRiskAcceptances() = %d, %v", n, err)
	}
	pf.check(t)
	if d := pf.get(t, id); d.PendingProposal == nil || d.PendingProposal.ID != renewal.ID || d.TriageState != finding.TriageConfirmed {
		t.Fatalf("after expiry: %s, proposal %+v", d.TriageState, d.PendingProposal)
	}
	if d, err := pf.svc.Approve(as(ctx, pf.champion), renewal.ID); err != nil || d.TriageState != finding.TriageRiskAccepted {
		t.Fatalf("Approve(renewal) = %v, %v", d.TriageState, err)
	}
	pf.check(t)
}

func TestSeverityProposals(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	id := pf.finding(t, "CVE-2026-0004", severity.Medium)

	// Raising to critical is evaluated at critical: above the champion limit.
	d := pf.detail(t, pf.champion, id)
	if d.TriageOptions.Severity[severity.Low] != finding.OutcomeApply || d.TriageOptions.Severity[severity.Critical] != finding.OutcomePropose ||
		d.TriageOptions.Severity[severity.Unknown] != finding.OutcomePropose || d.TriageOptions.RemoveOverride != finding.OutcomeForbidden {
		t.Errorf("champion severity options = %+v, remove %s", d.TriageOptions.Severity, d.TriageOptions.RemoveOverride)
	}
	if _, err := pf.svc.SetSeverityOverride(as(ctx, pf.member), id, severity.Low, "x", d.TriageRevision); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("member SetSeverityOverride() = %v", err)
	}
	var ve *finding.ValidationError
	if _, err := pf.propose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalSeverity}); !errors.As(err, &ve) || ve.Field != "severity" {
		t.Fatalf("Propose(remove without override) = %v", err)
	}
	if _, err := pf.propose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalSeverity, Severity: severity.Critical}); !errors.As(err, &ve) || ve.Field != "justification" {
		t.Fatalf("Propose(no justification) = %v", err)
	}
	p := pf.mustPropose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalSeverity, Severity: severity.Critical, Justification: "internet facing"})
	if _, err := pf.svc.Approve(as(ctx, pf.champion), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("champion Approve(critical override) = %v", err)
	}
	d, err := pf.svc.Approve(as(ctx, pf.analyst), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	pf.check(t)
	o := d.SeverityOverride
	if d.Severity != severity.Critical || o == nil || o.By.ID != pf.member || o.ApprovedBy == nil || o.ApprovedBy.ID != pf.analyst {
		t.Fatalf("approved override = %s, %+v", d.Severity, o)
	}

	// Removing it is evaluated at the higher of override and resolved severity.
	if d = pf.detail(t, pf.champion, id); d.TriageOptions.RemoveOverride != finding.OutcomePropose {
		t.Errorf("champion remove option = %s", d.TriageOptions.RemoveOverride)
	}
	p = pf.mustPropose(t, pf.member2, id, finding.ProposalInput{Kind: finding.ProposalSeverity})
	if p.Kind != finding.ProposalSeverity || p.Severity != "" {
		t.Errorf("removal proposal = %+v", p)
	}
	if d, err = pf.svc.Approve(as(ctx, pf.lead), p.ID); err != nil || d.SeverityOverride != nil || d.Severity != severity.Medium {
		t.Fatalf("Approve(removal) = %+v, %v", d.SeverityOverride, err)
	}
	pf.check(t)
	types := pf.eventTypes(t, id)
	if types[0] != finding.EventSeverityOverrideRemoved || types[1] != finding.EventProposalCreated {
		t.Errorf("history = %v", types)
	}
}

func TestProposalRevalidation(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	id := pf.finding(t, "CVE-2026-0005", severity.Low)
	original := pf.finding(t, "CVE-2026-0006", severity.Low)

	// The risk-acceptance limit applies to proposals (low: 365 days) ...
	var ve *finding.ValidationError
	long := finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "legacy", ExpiresAt: pf.now.Add(400 * 24 * time.Hour),
	}}
	if _, err := pf.propose(t, pf.member, id, long); !errors.As(err, &ve) || ve.Field != "expires_at" {
		t.Fatalf("Propose(beyond the limit) = %v", err)
	}
	// ... and to analysts, but not to the policy owner.
	if err := pf.decideAs(pf.analyst, id, t, long.Decision); !errors.As(err, &ve) || ve.Field != "expires_at" {
		t.Fatalf("analyst Decide(beyond the limit) = %v", err)
	}
	if err := pf.decideAs(pf.lead, id, t, long.Decision); err != nil {
		t.Fatalf("lead Decide(beyond the limit) = %v", err)
	}
	pf.check(t)

	// A risk acceptance that has expired before the approval is not applied.
	p := pf.mustPropose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "short", ExpiresAt: pf.now.Add(24 * time.Hour),
	}})
	pf.now = pf.now.Add(25 * time.Hour)
	if _, err := pf.svc.Approve(as(ctx, pf.champion), p.ID); !errors.As(err, &ve) || ve.Field != "expires_at" {
		t.Fatalf("Approve(expired) = %v", err)
	}
	if _, err := pf.svc.Reject(as(ctx, pf.champion), p.ID, "expired meanwhile"); err != nil {
		t.Fatal(err)
	}

	// A duplicate whose original became a duplicate itself is not applied.
	if err := pf.decideAs(pf.analyst, id, t, finding.DecisionInput{State: finding.TriageConfirmed}); err != nil {
		t.Fatal(err)
	}
	p = pf.mustPropose(t, pf.member, id, finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageDuplicate, DuplicateOf: original,
	}})
	if err := pf.decideAs(pf.analyst, original, t, finding.DecisionInput{State: finding.TriageDuplicate, DuplicateOf: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := pf.svc.Approve(as(ctx, pf.champion), p.ID); !errors.As(err, &ve) || ve.Field != "duplicate_of" {
		t.Fatalf("Approve(duplicate of a duplicate) = %v", err)
	}

	// A stricter policy applies to pending proposals.
	if _, err := pf.svc.Withdraw(as(ctx, pf.member), p.ID); err != nil {
		t.Fatal(err)
	}
	p = pf.mustPropose(t, pf.member, id, falsePositive())
	pf.setPolicy(t, func(pol *finding.Policy) {
		pol.Rules[finding.ChangeFalsePositive] = finding.PolicyRule{Mode: finding.ModeApprovalRequired, ChampionMax: finding.ThresholdNone}
	})
	if _, err := pf.svc.Approve(as(ctx, pf.champion), p.ID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("champion Approve() under a stricter policy = %v", err)
	}
	if _, err := pf.svc.Approve(as(ctx, pf.analyst), p.ID); err != nil {
		t.Fatal(err)
	}
	pf.check(t)
}

func TestVersionScopedProposal(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	cve := vuln("trivy", "CVE-2026-0007", "pkg:npm/x", severity.Medium)
	pf.mustApply(t, scan{findings: []*parser.Finding{cve}})
	pf.mustApply(t, scan{version: pf.dev, findings: []*parser.Finding{cve}})
	id := pf.list(t, finding.ListOptions{})[0].ID

	var ve *finding.ValidationError
	in := finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageFalsePositive, Justification: "dev only", Scope: finding.ScopeVersions, VersionIDs: []int64{pf.dev + 1000},
	}}
	if _, err := pf.propose(t, pf.member, id, in); !errors.As(err, &ve) || ve.Field != "version_ids" {
		t.Fatalf("Propose(unknown version) = %v", err)
	}
	in.Decision.VersionIDs = []int64{pf.dev}
	p := pf.mustPropose(t, pf.member, id, in)
	if p.Scope != finding.ScopeVersions || !slices.Equal(p.VersionIDs, []int64{pf.dev}) {
		t.Errorf("proposal = %+v", p)
	}
	// The list marks findings with a pending proposal.
	if items := pf.list(t, finding.ListOptions{}); !items[0].ProposalPending {
		t.Error("list row without the pending proposal")
	}
	d, err := pf.svc.Approve(as(ctx, pf.champion), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	pf.check(t)
	if got := states(&d); got[pf.main] != finding.TriageNew || got[pf.dev] != finding.TriageFalsePositive {
		t.Errorf("states = %v", got)
	}
	if items := pf.list(t, finding.ListOptions{}); items[0].ProposalPending {
		t.Error("list row still marked")
	}
}

func TestProductPolicy(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	ctx := t.Context()
	id := pf.finding(t, "CVE-2026-0008", severity.Medium)
	high := pf.finding(t, "CVE-2026-0009", severity.High)

	// Everybody who sees the findings reads the product's policy; others do not.
	sp, err := pf.svc.ProductPolicy(as(ctx, pf.viewer), pf.product.ID)
	if err != nil || !sp.Inherited || sp.ProductID != pf.product.ID || sp.UpdatedBy != nil {
		t.Fatalf("viewer ProductPolicy() = %+v, %v", sp, err)
	}
	if _, err := pf.svc.ProductPolicy(as(ctx, pf.stranger), pf.product.ID); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("stranger ProductPolicy() = %v", err)
	}
	// Only the policy owner changes it, and reads the default directly.
	if _, err := pf.svc.SetProductPolicy(as(ctx, pf.analyst), pf.product.ID, finding.DefaultPolicy(), 0); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("analyst SetProductPolicy() = %v", err)
	}
	if _, err := pf.svc.InstancePolicy(as(ctx, pf.analyst)); !errors.Is(err, authz.ErrForbidden) {
		t.Errorf("analyst InstancePolicy() = %v", err)
	}
	if _, err := pf.svc.SetProductPolicy(as(ctx, pf.lead), pf.product.ID+1000, finding.DefaultPolicy(), 0); !errors.Is(err, finding.ErrNotFound) {
		t.Errorf("SetProductPolicy(unknown product) = %v", err)
	}

	// Self-service up to medium: members apply directly, above it they propose.
	lead := as(ctx, pf.lead)
	p := finding.DefaultPolicy()
	p.Rules[finding.ChangeFalsePositive] = finding.PolicyRule{Mode: finding.ModeSelfService, SelfServiceMax: "medium", ChampionMax: "high"}
	p.Rules[finding.ChangeRiskAccepted] = finding.PolicyRule{Mode: finding.ModeSecurityOnly}
	var ce *finding.ConflictError
	if _, err := pf.svc.SetProductPolicy(lead, pf.product.ID, p, 3); !errors.As(err, &ce) || ce.Reason != finding.ReasonStaleRevision {
		t.Fatalf("SetProductPolicy(create with a revision) = %v", err)
	}
	sp, err = pf.svc.SetProductPolicy(lead, pf.product.ID, p, 0)
	if err != nil || sp.Inherited || sp.Revision != 1 || sp.UpdatedBy == nil || sp.UpdatedBy.ID != pf.lead {
		t.Fatalf("SetProductPolicy() = %+v, %v", sp, err)
	}
	var ve *finding.ValidationError
	bad := p
	bad.SchemaVersion = 9
	if _, err := pf.svc.SetProductPolicy(lead, pf.product.ID, bad, 1); !errors.As(err, &ve) || ve.Field != "document.schema_version" {
		t.Errorf("SetProductPolicy(invalid) = %v", err)
	}
	if _, err := pf.svc.SetProductPolicy(lead, pf.product.ID, p, 0); !errors.As(err, &ce) {
		t.Errorf("SetProductPolicy(create twice) = %v", err)
	}

	if err := pf.decideAs(pf.member, id, t, falsePositive().Decision); err != nil {
		t.Fatalf("member Decide() in self-service = %v", err)
	}
	pf.check(t)
	if d := pf.detail(t, pf.member, high); d.TriageOptions.Decisions[finding.TriageFalsePositive] != finding.OutcomePropose ||
		d.TriageOptions.Decisions[finding.TriageRiskAccepted] != finding.OutcomeForbidden {
		t.Errorf("member options on a high = %+v", d.TriageOptions.Decisions)
	}
	// Security only: nobody else proposes.
	if _, err := pf.propose(t, pf.member, high, finding.ProposalInput{Kind: finding.ProposalDecision, Decision: finding.DecisionInput{
		State: finding.TriageRiskAccepted, Justification: "x", ExpiresAt: pf.now.Add(24 * time.Hour),
	}}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("member Propose(security only) = %v", err)
	}

	// Back to the default.
	sp, err = pf.svc.DeleteProductPolicy(lead, pf.product.ID)
	if err != nil || !sp.Inherited {
		t.Fatalf("DeleteProductPolicy() = %+v, %v", sp, err)
	}
	if _, err := pf.svc.DeleteProductPolicy(lead, pf.product.ID); err != nil {
		t.Errorf("DeleteProductPolicy(again) = %v", err)
	}

	// The instance default, with its revision.
	def, err := pf.svc.InstancePolicy(lead)
	if err != nil || def.Revision != 1 || def.ProductID != 0 || def.Inherited {
		t.Fatalf("InstancePolicy() = %+v, %v", def, err)
	}
	def.Rules[finding.ChangeDuplicate] = finding.PolicyRule{Mode: finding.ModeSelfService, SelfServiceMax: "critical", ChampionMax: "high"}
	if _, err := pf.svc.SetInstancePolicy(lead, def.Policy, 2); !errors.As(err, &ce) || ce.Revision != 1 {
		t.Errorf("SetInstancePolicy(stale) = %v", err)
	}
	if def, err = pf.svc.SetInstancePolicy(lead, def.Policy, 1); err != nil || def.Revision != 2 {
		t.Fatalf("SetInstancePolicy() = %+v, %v", def, err)
	}
	if d := pf.detail(t, pf.member, high); d.TriageOptions.Decisions[finding.TriageDuplicate] != finding.OutcomeApply {
		t.Errorf("member duplicate option under the new default = %s", d.TriageOptions.Decisions[finding.TriageDuplicate])
	}

	// Every change is audited.
	entries, err := audit.List(ctx, pf.db, audit.Filter{Category: "triage_policy", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Action+"/"+e.TargetType)
	}
	want := []string{"triage_policy.update/instance", "triage_policy.delete/product", "triage_policy.update/product"}
	if !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}

	// A product with a policy can still be deleted once empty.
	cat := catalog.NewService(catalog.Options{DB: pf.db, Authorizer: authz.System{}})
	empty, err := cat.CreateProduct(ctx, catalog.ProductInput{TeamID: pf.product.Team.ID, Slug: "empty", Name: "Empty"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pf.svc.SetProductPolicy(lead, empty.ID, finding.DefaultPolicy(), 0); err != nil {
		t.Fatal(err)
	}
	if err := cat.DeleteProduct(ctx, empty.ID); err != nil {
		t.Fatalf("DeleteProduct(with policy) = %v", err)
	}
}

// TestConcurrentProposals expects exactly one of several simultaneous proposals on
// a finding to be recorded.
func TestConcurrentProposals(t *testing.T) {
	t.Parallel()
	pf := newPolicyFixture(t)
	id := pf.finding(t, "CVE-2026-0010", severity.Medium)
	rev := pf.get(t, id).TriageRevision

	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := range errs {
		user := pf.member
		if i%2 == 1 {
			user = pf.member2
		}
		wg.Go(func() {
			in := falsePositive()
			in.Revision = rev
			_, errs[i] = pf.svc.Propose(as(t.Context(), user), id, in)
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var ce *finding.ConflictError
		switch {
		case err == nil:
			ok++
		case !errors.As(err, &ce):
			t.Errorf("Propose() = %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d proposals recorded, want 1", ok)
	}
	pf.check(t)
}
