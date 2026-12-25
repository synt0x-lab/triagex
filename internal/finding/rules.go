package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Assignment rules set the assignee of findings without one: new
// findings of an import, and the open unassigned findings of a product when someone
// applies the rules. A rule never replaces an assignee. The finding service writes
// the assignments; package assign decides them.

// Assigner decides the assignee of a finding by rules.
type Assigner interface {
	// Assign returns the person a finding of the asset at loc gets, with the rule
	// that decided; UserID 0 means none.
	Assign(ctx context.Context, assetID int64, loc *parser.Location) (RuleAssignment, error)
}

// RuleAssignment is the decision of a rule.
type RuleAssignment struct {
	UserID int64
	// Source is RuleSourceProduct or RuleSourceCodeowners; Pattern the matching
	// pattern.
	Source  string
	Pattern string
}

// Rule sources, part of the history's event details.
const (
	RuleSourceProduct    = "product"
	RuleSourceCodeowners = "codeowners"
)

// ruleAssigned is a finding that a rule assigns.
type ruleAssigned struct {
	findingID int64
	a         RuleAssignment
}

// decideAssignee decides the assignee of a finding that the import is about to
// create, remembers the decision under its deduplication key and returns the value
// of the finding's assignee_id column: the findings are inserted with their assignee
// rather than updated afterwards.
func (imp *Import) decideAssignee(ctx context.Context, key string, loc *parser.Location, decided map[string]RuleAssignment) (sql.NullInt64, error) {
	if imp.p.Assigner == nil {
		return sql.NullInt64{}, nil
	}
	a, err := imp.p.Assigner.Assign(ctx, imp.p.AssetID, loc)
	if err != nil || a.UserID == 0 {
		return sql.NullInt64{}, err
	}
	decided[key] = a
	return sql.NullInt64{Int64: a.UserID, Valid: true}, nil
}

// recordAssigned queues the history and notifications of the findings that were
// created with an assignee by rule; writeAssignments writes them at the end of the
// batch.
func (imp *Import) recordAssigned(created map[string]int64, decided map[string]RuleAssignment) {
	if len(decided) == 0 {
		return
	}
	keys := make([]string, 0, len(decided))
	for k := range decided {
		keys = append(keys, k)
	}
	slices.Sort(keys) // a fixed order of the events
	for _, k := range keys {
		if id, ok := created[k]; ok {
			imp.assigned = append(imp.assigned, ruleAssigned{findingID: id, a: decided[k]})
		}
	}
}

// writeAssignments writes the history and notifications of the assignments that the
// batch made. The findings were created with their assignee.
func (imp *Import) writeAssignments(ctx context.Context) error {
	if len(imp.assigned) == 0 {
		return nil
	}
	list := imp.assigned
	imp.assigned = imp.assigned[:0]
	n, err := writeRuleAssignments(ctx, imp.tx, list, imp.p.VersionID, imp.now, assignRecordOnly)
	imp.counts.Assigned += n
	return err
}

// How writeRuleAssignments treats the findings' rows.
type assignMode int

const (
	// assignRecordOnly: the rows carry the assignee already (new findings).
	assignRecordOnly assignMode = iota
	// assignUpdate: set the assignee of rows that are still unassigned and increment
	// their triage revision, so that edits based on an earlier read fail as stale.
	assignUpdate
)

// writeRuleAssignments records an assignee_changed event without actor (the system)
// per finding, with the rule in its details, and notifies the assignees; with
// assignUpdate it sets the assignees first.
func writeRuleAssignments(ctx context.Context, tx *sql.Tx, list []ruleAssigned, versionID int64, now time.Time, mode assignMode) (int, error) {
	if mode == assignUpdate {
		if err := updateAssignees(ctx, tx, list); err != nil {
			return 0, err
		}
	}
	return len(list), recordRuleAssignments(ctx, tx, list, versionID, now)
}

// updateAssignees sets the assignees of findings that are still unassigned and
// increments their triage revision.
func updateAssignees(ctx context.Context, tx *sql.Tx, list []ruleAssigned) error {
	byUser := map[int64][]int64{}
	for _, r := range list {
		byUser[r.a.UserID] = append(byUser[r.a.UserID], r.findingID)
	}
	users := make([]int64, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	slices.Sort(users)
	for _, u := range users {
		ids := byUser[u]
		for len(ids) > 0 {
			chunk := ids[:min(len(ids), batchSize)]
			ids = ids[len(chunk):]
			args := make([]any, 0, len(chunk)+1)
			args = append(args, u)
			for _, id := range chunk {
				args = append(args, id)
			}
			// The guard keeps an assignee that was set meanwhile; callers lock the
			// findings, so it changes nothing in practice. Only placeholders are
			// concatenated.
			query := "UPDATE findings SET assignee_id = ?, triage_revision = triage_revision + 1" + //nolint:gosec // G202: placeholders only
				" WHERE assignee_id IS NULL AND id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",") + ")"
			if _, err := tx.ExecContext(ctx, query, args...); err != nil {
				return fmt.Errorf("finding: assigning findings by rule: %w", err)
			}
		}
	}
	return nil
}

// recordRuleAssignments writes the history and the notifications of assignments by
// rule.
func recordRuleAssignments(ctx context.Context, tx *sql.Tx, list []ruleAssigned, versionID int64, now time.Time) error {
	version := sql.NullInt64{Int64: versionID, Valid: versionID != 0}
	events := make([]any, 0, 6*len(list))
	outbox := make([]any, 0, 7*len(list))
	for _, r := range list {
		details, err := json.Marshal(map[string]any{
			"from": nil, "to": r.a.UserID,
			"rule": map[string]string{"source": r.a.Source, "pattern": r.a.Pattern},
		})
		if err != nil {
			return fmt.Errorf("finding: encoding event details: %w", err)
		}
		events = append(events, r.findingID, version, nil, string(EventAssigneeChanged), details, now)
		// As notification() records a manual assignment: no actor (the system).
		outbox = append(outbox, string(EventAssigneeChanged), r.findingID, nil, nil, r.a.UserID, "{}", now.UTC())
	}
	for len(events) > 0 {
		n := min(len(events), 6*batchSize)
		if err := insertRows(ctx, tx, "finding_events", []string{
			"finding_id", "version_id", "actor_id", "type", "details", "created_at",
		}, events[:n], ""); err != nil {
			return err
		}
		events = events[n:]
	}
	for len(outbox) > 0 {
		n := min(len(outbox), 7*batchSize)
		if err := insertRows(ctx, tx, "notification_outbox", []string{
			"event", "finding_id", "product_id", "actor_id", "user_id", "details", "created_at",
		}, outbox[:n], ""); err != nil {
			return err
		}
		outbox = outbox[n:]
	}
	return nil
}

// RuleCandidate is an open finding without an assignee, with the location of its
// first source.
type RuleCandidate struct {
	ID       int64
	AssetID  int64
	Location parser.Location
}

// RuleCandidates returns up to limit open findings of a product without an assignee
// after the finding ID after, in ID order. It is for the job that applies the rules
// (assign.apply), which the requester was authorized for; it does not authorize.
func (s *Service) RuleCandidates(ctx context.Context, productID, after int64, limit int) ([]RuleCandidate, error) {
	rows, err := db.New(s.db).ListRuleCandidates(ctx, db.ListRuleCandidatesParams{
		ProductID: productID, After: after, Limit: int32(min(limit, 10_000)), //nolint:gosec // G115: bounded
	})
	if err != nil {
		return nil, fmt.Errorf("finding: listing unassigned findings of product %d: %w", productID, err)
	}
	out := make([]RuleCandidate, 0, len(rows))
	for _, r := range rows {
		var d Details
		if err := json.Unmarshal(r.Details, &d); err != nil {
			return nil, fmt.Errorf("finding: decoding the details of finding %d: %w", r.ID, err)
		}
		out = append(out, RuleCandidate{ID: r.ID, AssetID: r.AssetID, Location: d.Location})
	}
	return out, nil
}

// RuleDecision is the assignment of one finding by a rule.
type RuleDecision struct {
	FindingID int64
	RuleAssignment
}

// AssignByRules assigns the findings of a product that are still unassigned, in one
// transaction, and returns how many it assigned. Findings that someone assigned
// meanwhile keep their assignee. Like RuleCandidates, it does not authorize.
func (s *Service) AssignByRules(ctx context.Context, productID int64, decisions []RuleDecision) (int, error) {
	if len(decisions) == 0 {
		return 0, nil
	}
	ids := make([]int64, 0, len(decisions))
	for _, d := range decisions {
		ids = append(ids, d.FindingID)
	}
	var assigned int
	var err error
	for range deadlockAttempts {
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			q := db.New(tx)
			locked, err := q.LockUnassignedFindings(ctx, db.LockUnassignedFindingsParams{ProductID: productID, Ids: sortedUnique(ids)})
			if err != nil {
				return fmt.Errorf("finding: locking unassigned findings: %w", err)
			}
			if len(locked) == 0 {
				assigned = 0
				return nil
			}
			list := make([]ruleAssigned, 0, len(locked))
			for _, d := range decisions {
				if _, ok := slices.BinarySearch(locked, d.FindingID); ok && d.UserID != 0 {
					list = append(list, ruleAssigned{findingID: d.FindingID, a: d.RuleAssignment})
				}
			}
			if assigned, err = writeRuleAssignments(ctx, tx, list, 0, s.now(), assignUpdate); err != nil {
				return err
			}
			return recordChange(ctx, q, productID)
		})
		if !database.IsDeadlock(err) {
			break
		}
	}
	if err != nil {
		return 0, err
	}
	return assigned, nil
}
