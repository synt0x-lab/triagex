package jira

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// MaxTicketFindings bounds the findings of one request: each gets its own issue,
// or one issue lists them all.
const MaxTicketFindings = 100

// createAttempts: with the runner's backoff, a few hours of a Jira outage.
const createAttempts = 10

// IssueState is the state of an issue in TriageX.
type IssueState string

// Issue states.
const (
	// IssueStatePending: the job has not created the issue in Jira yet.
	IssueStatePending IssueState = "pending"
	// IssueStateCreated: the issue exists in Jira.
	IssueStateCreated IssueState = "created"
	// IssueStateFailed: the job gave up; LastError says why. Unlink and create
	// again to retry.
	IssueStateFailed IssueState = "failed"
)

// StatusCategory is Jira's category of an issue status, as the API names it.
type StatusCategory string

// Status categories (Jira's new, indeterminate and done).
const (
	CategoryToDo       StatusCategory = "todo"
	CategoryInProgress StatusCategory = "in_progress"
	CategoryDone       StatusCategory = "done"
)

func categoryOf(jira string) StatusCategory {
	switch jira {
	case "new":
		return CategoryToDo
	case "indeterminate":
		return CategoryInProgress
	case "done":
		return CategoryDone
	default:
		return ""
	}
}

// Issue is a Jira issue linked to a finding.
type Issue struct {
	ID             int64
	ConnectionID   int64
	ConnectionName string
	State          IssueState
	Grouped        bool
	// FindingCount is the number of findings linked to the issue.
	FindingCount int
	Summary      string
	Key          string
	// URL opens the issue in Jira (empty until it is created).
	URL            string
	Status         string
	StatusCategory StatusCategory
	Assignee       string
	Resolution     string
	// Missing: Jira no longer finds the issue.
	Missing bool
	// ReportedState is what TriageX last told Jira: open or mitigated.
	ReportedState string
	SyncedAt      time.Time
	LastError     string
	LastErrorAt   time.Time
	// SyncError is why the last synchronization could not read the issue;
	// cleared by the next successful read.
	SyncError   string
	SyncErrorAt time.Time
	CreatedAt   time.Time
	CreatedBy   string
}

// authorizeFindings reads the findings of a request and checks finding.view (else
// not found) and perm on each. It returns the findings by ID and the outcome of
// those that failed.
func (s *Service) authorizeFindings(ctx context.Context, q *db.Queries, ids []int64, perm authz.Permission) (map[int64]db.GetTicketFindingsRow, map[int64]error, error) {
	rows, err := q.GetTicketFindings(ctx, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("jira: reading findings: %w", err)
	}
	found := make(map[int64]db.GetTicketFindingsRow, len(rows))
	failed := map[int64]error{}
	for i := range rows {
		r := &rows[i]
		res := authz.Product(r.TeamID, r.ProductID)
		if err := s.authz.Authorize(ctx, authz.FindingView, res); errors.Is(err, authz.ErrForbidden) {
			failed[r.ID] = ErrNotFound
			continue
		} else if err != nil {
			return nil, nil, err
		}
		if err := s.authz.Authorize(ctx, perm, res); err != nil {
			if !errors.Is(err, authz.ErrForbidden) {
				return nil, nil, err
			}
			failed[r.ID] = err
			continue
		}
		found[r.ID] = *r
	}
	for _, id := range ids {
		if _, ok := found[id]; !ok && failed[id] == nil {
			failed[id] = ErrNotFound
		}
	}
	return found, failed, nil
}

// TicketRequest asks for issues of findings.
type TicketRequest struct {
	FindingIDs []int64
	// Grouped creates one issue for all findings (of one product) with Summary;
	// otherwise each finding gets its own issue.
	Grouped bool
	Summary string
}

// TicketOutcome is what happened to one finding of a request.
type TicketOutcome string

// Outcomes.
const (
	// OutcomeQueued: the issue is requested; a job creates it.
	OutcomeQueued TicketOutcome = "queued"
	// OutcomeExists: the finding has an issue of the connection already.
	OutcomeExists    TicketOutcome = "exists"
	OutcomeForbidden TicketOutcome = "forbidden"
	OutcomeNotFound  TicketOutcome = "not_found"
	OutcomeConflict  TicketOutcome = "conflict"
	OutcomeNotMapped TicketOutcome = "not_mapped"
	// OutcomeConnectionDisabled: the product's connection is disabled.
	OutcomeConnectionDisabled TicketOutcome = "connection_disabled"
)

// TicketResult is the outcome for one finding.
type TicketResult struct {
	FindingID int64
	Outcome   TicketOutcome
	// Reason of a conflict (archived).
	Reason string
	// IssueID is the issue requested or the existing one; IssueKey is set once the
	// existing issue was created in Jira.
	IssueID  int64
	IssueKey string
}

func (s *Service) checkRequest(req *TicketRequest) error {
	if len(req.FindingIDs) == 0 || len(req.FindingIDs) > MaxTicketFindings {
		return &ValidationError{Field: "finding_ids", Reason: fmt.Sprintf("must list 1 to %d findings", MaxTicketFindings)}
	}
	seen := make(map[int64]bool, len(req.FindingIDs))
	for _, id := range req.FindingIDs {
		if id <= 0 || seen[id] {
			return &ValidationError{Field: "finding_ids", Reason: "must list distinct finding IDs"}
		}
		seen[id] = true
	}
	req.Summary = oneLine(controlFree(req.Summary, false))
	switch {
	case req.Grouped && (req.Summary == "" || utf8.RuneCountInString(req.Summary) > maxSummary):
		return &ValidationError{Field: "summary", Reason: fmt.Sprintf("must be 1-%d characters for one issue for all findings", maxSummary)}
	case !req.Grouped && req.Summary != "":
		return &ValidationError{Field: "summary", Reason: "is only used for one issue for all findings"}
	}
	return nil
}

// CreateIssues requests Jira issues for findings (finding.ticket on each; audited).
// The issues are created by jobs; the results say per finding whether its issue was
// requested. A grouped request is all or nothing: its findings must belong to one
// product, and any finding that cannot be linked fails the request.
func (s *Service) CreateIssues(ctx context.Context, req TicketRequest) ([]TicketResult, error) {
	if err := s.checkRequest(&req); err != nil {
		return nil, err
	}
	actor, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(s.db)
	found, failed, err := s.authorizeFindings(ctx, q, req.FindingIDs, authz.FindingTicket)
	if err != nil {
		return nil, err
	}
	results := make([]TicketResult, len(req.FindingIDs))
	mappings := map[int64]*db.GetMappingRow{}
	mappingOfProduct := func(productID int64) (*db.GetMappingRow, error) {
		if m, ok := mappings[productID]; ok {
			return m, nil
		}
		m, err := q.GetMapping(ctx, productID)
		if errors.Is(err, sql.ErrNoRows) {
			mappings[productID] = nil
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("jira: reading the mapping of product %d: %w", productID, err)
		}
		mappings[productID] = &m
		return &m, nil
	}
	for i, id := range req.FindingIDs {
		results[i] = TicketResult{FindingID: id}
		if err := failed[id]; err != nil {
			results[i].Outcome = OutcomeNotFound
			if errors.Is(err, authz.ErrForbidden) {
				results[i].Outcome = OutcomeForbidden
			}
			continue
		}
		f := found[id]
		m, err := mappingOfProduct(f.ProductID)
		switch {
		case err != nil:
			return nil, err
		case f.ProductArchivedAt.Valid:
			results[i].Outcome, results[i].Reason = OutcomeConflict, ReasonArchived
		case m == nil:
			results[i].Outcome = OutcomeNotMapped
		case !m.ConnectionEnabled:
			results[i].Outcome = OutcomeConnectionDisabled
		}
	}

	if req.Grouped {
		return s.createGrouped(ctx, actor.UserID, req, found, results, mappings)
	}
	queued := false
	for i := range results {
		r := &results[i]
		if r.Outcome != "" {
			continue
		}
		f := found[r.FindingID]
		m := mappings[f.ProductID]
		issueID, key, err := s.requestIssue(ctx, actor.UserID, m, []db.GetTicketFindingsRow{f}, false, "")
		var ce *ConflictError
		switch {
		case errors.As(err, &ce) && ce.Reason == ReasonAlreadyLinked:
			r.Outcome, r.IssueID, r.IssueKey = OutcomeExists, issueID, key
		case err != nil:
			return nil, err
		default:
			r.Outcome, r.IssueID = OutcomeQueued, issueID
			queued = true
		}
	}
	if queued {
		s.queue.Notify()
	}
	return results, nil
}

// createGrouped requests one issue for all findings of req.
func (s *Service) createGrouped(ctx context.Context, actorID int64, req TicketRequest, found map[int64]db.GetTicketFindingsRow,
	results []TicketResult, mappings map[int64]*db.GetMappingRow,
) ([]TicketResult, error) {
	for _, r := range results {
		if r.Outcome != "" {
			return results, &GroupError{Result: r}
		}
	}
	rows := make([]db.GetTicketFindingsRow, 0, len(req.FindingIDs))
	for _, id := range req.FindingIDs {
		rows = append(rows, found[id])
	}
	product := rows[0].ProductID
	if slices.ContainsFunc(rows, func(r db.GetTicketFindingsRow) bool { return r.ProductID != product }) {
		return nil, &ValidationError{Field: "finding_ids", Reason: "must belong to one product for one issue for all findings"}
	}
	issueID, key, err := s.requestIssue(ctx, actorID, mappings[product], rows, true, req.Summary)
	var ce *ConflictError
	if errors.As(err, &ce) && ce.Reason == ReasonAlreadyLinked {
		return nil, &ConflictError{Reason: ReasonAlreadyLinked, IssueKey: key}
	}
	if err != nil {
		return nil, err
	}
	for i := range results {
		results[i].Outcome, results[i].IssueID = OutcomeQueued, issueID
	}
	s.queue.Notify()
	return results, nil
}

// GroupError is a grouped request that failed because of one of its findings.
type GroupError struct {
	Result TicketResult
}

func (e *GroupError) Error() string {
	return fmt.Sprintf("jira: finding %d cannot be linked: %s", e.Result.FindingID, e.Result.Outcome)
}

// requestIssue stores a pending issue for findings of one product with the
// product's mapping, links the findings and queues the job that creates it, in one
// transaction. A finding linked to an issue of the connection already makes it a
// *ConflictError already_linked; the existing issue's ID and key are returned.
func (s *Service) requestIssue(ctx context.Context, actorID int64, m *db.GetMappingRow, findings []db.GetTicketFindingsRow,
	grouped bool, summary string,
) (int64, string, error) {
	ids := make([]int64, 0, len(findings))
	open := false
	for i := range findings {
		ids = append(ids, findings[i].ID)
		open = open || findings[i].OpenCount > 0
	}
	reported := "mitigated"
	if open {
		reported = "open"
	}
	var issueID int64
	var existingKey string
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		linked, err := q.ListLinkedFindings(ctx, db.ListLinkedFindingsParams{ConnectionID: m.ConnectionID, Ids: ids})
		if err != nil {
			return fmt.Errorf("jira: reading links: %w", err)
		}
		if len(linked) > 0 {
			issueID, existingKey = linked[0].IssueID, linked[0].IssueKey.String
			return &ConflictError{Reason: ReasonAlreadyLinked, IssueKey: existingKey}
		}
		issueID, err = q.InsertIssue(ctx, db.InsertIssueParams{
			ConnectionID: m.ConnectionID, ProductID: m.ProductID, Grouped: grouped, Summary: summary,
			ProjectKey: m.ProjectKey, IssueTypeID: m.IssueTypeID, ReportedState: reported,
			CreatedAt: s.now(), CreatedBy: nullID(actorID),
		})
		if err != nil {
			return fmt.Errorf("jira: storing an issue: %w", err)
		}
		for _, id := range ids {
			err := q.InsertIssueFinding(ctx, db.InsertIssueFindingParams{IssueID: issueID, FindingID: id, ConnectionID: m.ConnectionID})
			if database.IsDuplicateKey(err) {
				// Linked by a concurrent request since the check.
				return &ConflictError{Reason: ReasonAlreadyLinked}
			}
			if err != nil {
				return fmt.Errorf("jira: linking finding %d: %w", id, err)
			}
		}
		if _, err := s.queue.Enqueue(ctx, tx, JobCreateIssue, issuePayload{IssueID: issueID}, jobs.EnqueueOptions{MaxAttempts: createAttempts}); err != nil {
			return err
		}
		return s.record(ctx, tx, audit.ActionJiraIssueRequest, audit.TargetTypeProduct, m.ProductID, map[string]any{
			"issue_id": issueID, "connection_id": m.ConnectionID, "project_key": m.ProjectKey, "finding_ids": ids,
			"grouped": grouped,
		})
	})
	return issueID, existingKey, err
}

// Issues returns the issues linked to a finding (finding.view).
func (s *Service) Issues(ctx context.Context, findingID int64) ([]Issue, error) {
	q := db.New(s.db)
	if _, failed, err := s.authorizeFindings(ctx, q, []int64{findingID}, authz.FindingView); err != nil {
		return nil, err
	} else if failed[findingID] != nil {
		return nil, ErrNotFound
	}
	rows, err := q.ListIssuesOfFinding(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("jira: reading the issues of finding %d: %w", findingID, err)
	}
	out := make([]Issue, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		is := Issue{
			ID: r.ID, ConnectionID: r.ConnectionID, ConnectionName: r.ConnectionName, State: IssueState(r.State),
			Grouped: r.Grouped, FindingCount: int(r.FindingCount), Summary: r.Summary, Key: r.IssueKey.String,
			Status: r.StatusName, StatusCategory: categoryOf(r.StatusCategory), Assignee: r.AssigneeName,
			Resolution: r.Resolution, Missing: r.Missing, ReportedState: r.ReportedState,
			SyncedAt: timeOf(r.SyncedAt), LastError: r.LastError, LastErrorAt: timeOf(r.LastErrorAt),
			SyncError: r.SyncError, SyncErrorAt: timeOf(r.SyncErrorAt),
			CreatedAt: r.CreatedAt, CreatedBy: r.CreatorDisplayName,
		}
		if is.CreatedBy == "" {
			is.CreatedBy = r.CreatorUsername
		}
		if is.Key != "" {
			is.URL = strings.TrimRight(r.ConnectionUrl, "/") + "/browse/" + is.Key
		}
		out = append(out, is)
	}
	return out, nil
}

// Unlink removes the link between a finding and an issue (finding.ticket; audited).
// The issue stays in Jira; an issue without findings is forgotten, and a pending one
// is then not created.
func (s *Service) Unlink(ctx context.Context, findingID, issueID int64) error {
	q := db.New(s.db)
	found, failed, err := s.authorizeFindings(ctx, q, []int64{findingID}, authz.FindingTicket)
	if err != nil {
		return err
	}
	if err := failed[findingID]; err != nil {
		return err
	}
	productID := found[findingID].ProductID
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		is, err := q.GetIssueLinkForUpdate(ctx, db.GetIssueLinkForUpdateParams{IssueID: issueID, FindingID: findingID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("jira: reading the link of issue %d: %w", issueID, err)
		}
		if err := q.DeleteIssueFinding(ctx, db.DeleteIssueFindingParams{IssueID: issueID, FindingID: findingID}); err != nil {
			return fmt.Errorf("jira: unlinking issue %d: %w", issueID, err)
		}
		n, err := q.CountIssueFindings(ctx, issueID)
		if err != nil {
			return fmt.Errorf("jira: counting the findings of issue %d: %w", issueID, err)
		}
		if n == 0 {
			if err := q.DeleteIssue(ctx, issueID); err != nil {
				return fmt.Errorf("jira: removing issue %d: %w", issueID, err)
			}
		}
		return s.record(ctx, tx, audit.ActionJiraIssueUnlink, audit.TargetTypeProduct, productID, map[string]any{
			"issue_id": issueID, "issue_key": is.IssueKey.String, "state": is.State, "finding_id": findingID,
			"connection_id": is.ConnectionID, "removed": n == 0,
		})
	})
}

// Link links an existing Jira issue to a finding by its key (finding.ticket;
// audited): an issue opened by hand, or the issue that Jira created for a
// request that failed after it was sent. Jira must find the issue with the
// connection's account in the project of the product's mapping. When the finding's
// issue of the connection failed, that issue (with all its findings) becomes the one
// found in Jira; when the Jira issue is linked to other findings of the same product
// already, the finding joins them. Any other link is a conflict.
func (s *Service) Link(ctx context.Context, findingID int64, key string) error {
	key = strings.ToUpper(strings.TrimSpace(key))
	if !issueKey.MatchString(key) {
		return &ValidationError{Field: "key", Reason: "must be a Jira issue key such as SEC-123"}
	}
	actor, err := caller(ctx)
	if err != nil {
		return err
	}
	q := db.New(s.db)
	found, failed, err := s.authorizeFindings(ctx, q, []int64{findingID}, authz.FindingTicket)
	if err != nil {
		return err
	}
	if err := failed[findingID]; err != nil {
		return err
	}
	f := found[findingID]
	if f.ProductArchivedAt.Valid {
		return &ConflictError{Reason: ReasonArchived}
	}
	m, err := q.GetMapping(ctx, f.ProductID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return &ConflictError{Reason: ReasonNotMapped}
	case err != nil:
		return fmt.Errorf("jira: reading the mapping of product %d: %w", f.ProductID, err)
	case !m.ConnectionEnabled:
		return &ConflictError{Reason: ReasonConnectionDisabled}
	}
	conn, err := q.GetConnection(ctx, m.ConnectionID)
	if err != nil {
		return fmt.Errorf("jira: reading connection %d: %w", m.ConnectionID, err)
	}
	st, err := s.site(&conn)
	if err != nil {
		return classify(err)
	}
	remote, ok, err := st.issue(ctx, key)
	switch {
	case err != nil:
		return classify(err)
	case !ok:
		return &ValidationError{Field: "key", Reason: "is not an issue that the connection's Jira account can see"}
	case remote.Project != m.ProjectKey:
		return &ValidationError{Field: "key", Reason: "is not in the Jira project " + m.ProjectKey + " of the product"}
	}
	reported := "mitigated"
	if f.OpenCount > 0 {
		reported = "open"
	}
	var issueID int64
	recovered, joined := false, false
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		linked, err := q.ListLinkedFindings(ctx, db.ListLinkedFindingsParams{ConnectionID: m.ConnectionID, Ids: []int64{findingID}})
		if err != nil {
			return fmt.Errorf("jira: reading links: %w", err)
		}
		other, err := q.GetIssueByRemoteForUpdate(ctx, db.GetIssueByRemoteForUpdateParams{
			ConnectionID: m.ConnectionID, RemoteID: sql.NullString{String: remote.ID, Valid: true},
		})
		switch {
		case errors.Is(err, sql.ErrNoRows):
			other.ID = 0
		case err != nil:
			return fmt.Errorf("jira: reading the issue %s: %w", remote.Key, err)
		}
		switch {
		case len(linked) > 0 && linked[0].State == string(IssueStateFailed) && other.ID == 0:
			// The failed request's issue becomes the one found in Jira.
			issueID, recovered = linked[0].IssueID, true
			n, err := q.RecoverFailedIssue(ctx, db.RecoverFailedIssueParams{
				RemoteID: sql.NullString{String: remote.ID, Valid: true}, IssueKey: sql.NullString{String: remote.Key, Valid: true}, ID: issueID,
			})
			if err != nil {
				return fmt.Errorf("jira: recording issue %s: %w", remote.Key, err)
			}
			if n == 0 {
				return &ConflictError{Reason: ReasonAlreadyLinked}
			}
		case len(linked) > 0:
			return &ConflictError{Reason: ReasonAlreadyLinked, IssueKey: linked[0].IssueKey.String}
		case other.ID != 0:
			// Linked to other findings already: only those of the same product, so
			// that an issue never mixes products.
			if other.ProductID != f.ProductID || other.State != string(IssueStateCreated) {
				return &ConflictError{Reason: ReasonAlreadyLinked, IssueKey: other.IssueKey.String}
			}
			issueID, joined = other.ID, true
			if err := q.MarkIssueGrouped(ctx, issueID); err != nil {
				return fmt.Errorf("jira: grouping issue %d: %w", issueID, err)
			}
		default:
			issueID, err = q.InsertLinkedIssue(ctx, db.InsertLinkedIssueParams{
				ConnectionID: m.ConnectionID, ProductID: f.ProductID, ProjectKey: m.ProjectKey, IssueTypeID: m.IssueTypeID,
				RemoteID: sql.NullString{String: remote.ID, Valid: true}, IssueKey: sql.NullString{String: remote.Key, Valid: true},
				ReportedState: reported, CreatedAt: s.now(), CreatedBy: nullID(actor.UserID),
			})
			if database.IsDuplicateKey(err) {
				return &ConflictError{Reason: ReasonAlreadyLinked, IssueKey: remote.Key}
			}
			if err != nil {
				return fmt.Errorf("jira: storing issue %s: %w", remote.Key, err)
			}
		}
		if !recovered {
			err := q.InsertIssueFinding(ctx, db.InsertIssueFindingParams{IssueID: issueID, FindingID: findingID, ConnectionID: m.ConnectionID})
			if database.IsDuplicateKey(err) {
				return &ConflictError{Reason: ReasonAlreadyLinked}
			}
			if err != nil {
				return fmt.Errorf("jira: linking finding %d: %w", findingID, err)
			}
		}
		return s.record(ctx, tx, audit.ActionJiraIssueLink, audit.TargetTypeProduct, f.ProductID, map[string]any{
			"issue_id": issueID, "issue_key": remote.Key, "connection_id": m.ConnectionID, "finding_id": findingID,
			"recovered": recovered, "joined": joined,
		})
	})
	if err != nil {
		return err
	}
	s.storeRemote(ctx, db.New(s.db), issueID, &remote)
	return nil
}
