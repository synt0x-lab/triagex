package jira

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

// Job kinds.
const (
	// JobCreateIssue creates one requested issue in Jira.
	JobCreateIssue = "jira.create_issue"
	// JobSync reads the status of the linked issues of every enabled connection and
	// queues the comments of issues whose findings changed state (every 5 minutes).
	JobSync = "jira.sync"
	// JobNotify comments on an issue whose findings were mitigated or reopened, and
	// moves it to the mapping's status when they were mitigated.
	JobNotify = "jira.notify"
)

// notifyAttempts: like issue creation.
const notifyAttempts = 10

// syncBatch is the number of issues read per query by the synchronization.
const syncBatch = searchBatch

// JobHandlers returns the handlers of the Jira jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobCreateIssue: {Run: s.runCreateIssue, Failed: s.createIssueFailed},
		JobSync:        {Run: func(ctx context.Context, _ jobs.Job) error { return s.Sync(ctx) }},
		JobNotify:      {Run: s.runNotify, Failed: s.notifyFailed},
	}
}

type issuePayload struct {
	IssueID int64 `json:"issue_id"`
}

type notifyPayload struct {
	IssueID int64 `json:"issue_id"`
	// State is the state to tell Jira: mitigated or open.
	State string `json:"state"`
}

// jobError turns a failed write to Jira (creating an issue, commenting) into the
// job's error: retried only when Jira cannot have carried it out — the request was
// not sent, or Jira refused it before processing (429, 503; with its Retry-After) —
// else permanent. A timeout after sending, a 502 or 504 of a gateway and any failure
// while reading the answer are permanent: Jira may have created the issue or the
// comment, and a retry would duplicate it.
func jobError(err error) error {
	var oe *outbound.Error
	if !errors.As(err, &oe) {
		return err
	}
	if !oe.RetryableWrite() {
		return jobs.Permanent(err)
	}
	if oe.RetryAfter > 0 {
		return jobs.RetryAfter(err, oe.RetryAfter)
	}
	return err
}

// mayHaveBeenWritten reports whether a failed write may have been carried out by Jira.
func mayHaveBeenWritten(err error) bool {
	var oe *outbound.Error
	return errors.As(err, &oe) && oe.MayHaveBeenProcessed()
}

// connection reads a connection for a job.
func (s *Service) connection(ctx context.Context, q *db.Queries, id int64) (*site, error) {
	c, err := q.GetConnection(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("jira: reading connection %d: %w", id, err)
	}
	st, err := s.site(&c)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	return st, nil
}

// runCreateIssue creates a requested issue.
func (s *Service) runCreateIssue(ctx context.Context, job jobs.Job) error {
	var p issuePayload
	if err := job.Decode(&p); err != nil {
		return err
	}
	q := db.New(s.db)
	is, err := q.GetIssueForJob(ctx, p.IssueID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // unlinked before it was created
	}
	if err != nil {
		return fmt.Errorf("jira: reading issue %d: %w", p.IssueID, err)
	}
	if is.State != string(IssueStatePending) {
		return nil
	}
	if !is.ConnectionEnabled {
		return jobs.Permanent(errors.New("the connection is disabled"))
	}
	content, err := s.content(ctx, q, &is)
	if err != nil {
		return err
	}
	if len(content.Findings) == 0 {
		return nil
	}
	st, err := s.connection(ctx, q, is.ConnectionID)
	if err != nil {
		return err
	}
	out, err := st.createIssue(ctx, newIssue{
		Project: is.ProjectKey, IssueTypeID: is.IssueTypeID, Summary: content.summary(), Description: content.description(),
	})
	if err != nil {
		s.log.WarnContext(ctx, "creating a jira issue failed", slog.Int64("issue", is.ID), slog.Any("error", err))
		return jobError(err)
	}
	n, err := q.MarkIssueCreated(ctx, db.MarkIssueCreatedParams{
		RemoteID: sql.NullString{String: out.ID, Valid: true}, IssueKey: sql.NullString{String: out.Key, Valid: true}, ID: is.ID,
	})
	if err != nil {
		// Jira has the issue: a retry would create a second one.
		return jobs.Permanent(fmt.Errorf("jira: recording issue %s: %w", out.Key, err))
	}
	if n == 0 {
		s.log.WarnContext(ctx, "a jira issue was created for findings that were unlinked meanwhile",
			slog.Int64("issue", is.ID), slog.String("key", out.Key))
		return nil
	}
	// The status is shown at once rather than after the next synchronization.
	if remote, ok, err := st.issue(ctx, out.ID); err == nil && ok {
		s.storeRemote(ctx, q, is.ID, &remote)
	}
	return nil
}

// createIssueFailed marks an issue failed when its job gives up.
func (s *Service) createIssueFailed(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
	var p issuePayload
	if err := json.Unmarshal(job.Payload, &p); err != nil {
		return nil //nolint:nilerr // A payload that does not decode has no issue to mark.
	}
	var msg string
	var oe *outbound.Error
	switch {
	case mayHaveBeenWritten(cause):
		msg = describe(cause) + "; the issue may have been created: check Jira and link it, or unlink this one and request it again"
	case errors.As(cause, &oe), classify(cause).Reason == RemoteUnknownSecret:
		msg = describe(cause)
	default:
		// Errors of TriageX itself, such as a disabled connection.
		msg = clip(cause.Error(), 500)
	}
	return db.New(tx).MarkIssueFailed(ctx, db.MarkIssueFailedParams{LastError: msg, LastErrorAt: nullTime(s.now()), ID: p.IssueID})
}

// sourceDetails is the part of a source's details that issues use.
type sourceDetails struct {
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	Location    struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		Resource  string `json:"resource"`
	} `json:"location"`
}

// content reads what the issue says about its findings.
func (s *Service) content(ctx context.Context, q *db.Queries, is *db.GetIssueForJobRow) (*issueContent, error) {
	ids, err := q.ListIssueFindingIDs(ctx, db.ListIssueFindingIDsParams{IssueID: is.ID, Limit: MaxTicketFindings})
	if err != nil {
		return nil, fmt.Errorf("jira: reading the findings of issue %d: %w", is.ID, err)
	}
	creator := is.CreatorDisplayName
	if creator == "" {
		creator = is.CreatorUsername
	}
	if creator == "" {
		creator = "a former user"
	}
	c := &issueContent{
		Product: is.ProductName, Creator: creator, PublicURL: s.publicURL, Details: is.IncludeDescriptions,
	}
	if is.Grouped {
		c.Summary = is.Summary
	}
	if len(ids) == 0 {
		return c, nil
	}
	rows, err := q.GetTicketFindings(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("jira: reading findings: %w", err)
	}
	versions, err := q.ListOpenVersions(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("jira: reading versions: %w", err)
	}
	byFinding := map[int64][]string{}
	for _, v := range versions {
		byFinding[v.FindingID] = append(byFinding[v.FindingID], v.Name)
	}
	sources, err := q.ListSourceDetails(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("jira: reading sources: %w", err)
	}
	details := map[int64]sourceDetails{}
	for _, src := range sources {
		if _, ok := details[src.FindingID]; ok {
			continue // the newest source of each finding
		}
		var d sourceDetails
		if json.Unmarshal(src.Details, &d) == nil {
			details[src.FindingID] = d
		}
	}
	for i := range rows {
		r := &rows[i]
		d := details[r.ID]
		loc := d.Location.Resource
		if d.Location.Path != "" {
			loc = d.Location.Path
			if d.Location.StartLine > 0 {
				loc += ":" + strconv.Itoa(d.Location.StartLine)
			}
		}
		f := issueFinding{
			ID: r.ID, Title: r.Title, Severity: r.EffectiveSeverity, Kind: r.Kind, VulnerabilityID: r.VulnerabilityID,
			Package: r.Package, Location: loc, Asset: r.AssetName, Versions: byFinding[r.ID],
		}
		if c.Details {
			f.Description, f.Remediation = d.Description, d.Remediation
		}
		c.Findings = append(c.Findings, f)
	}
	return c, nil
}

// storeRemote stores what Jira says about an issue; failures are logged, the next
// synchronization repeats it.
func (s *Service) storeRemote(ctx context.Context, q *db.Queries, id int64, r *remoteIssue) {
	if err := q.UpdateIssueRemote(ctx, remoteParams(id, r, s.now())); err != nil {
		s.log.WarnContext(ctx, "storing a jira issue's status failed", slog.Int64("issue", id), slog.Any("error", err))
	}
}

// missingRecheck is how often issues that Jira no longer finds are read again.
const missingRecheck = 24 * time.Hour

func remoteParams(id int64, r *remoteIssue, now time.Time) db.UpdateIssueRemoteParams {
	return db.UpdateIssueRemoteParams{
		IssueKey: sql.NullString{String: r.Key, Valid: true}, ProjectKey: r.Project, StatusName: r.Status,
		StatusCategory: r.StatusCategory, AssigneeName: r.Assignee, Resolution: r.Resolution,
		SyncedAt: nullTime(now), ID: id,
	}
}

// Sync synchronizes every enabled connection: the status of its issues, then the
// comments of issues whose findings changed state. A failing connection is recorded
// on it and does not stop the others.
func (s *Service) Sync(ctx context.Context) error {
	_, err := s.SyncWaiting(ctx, 0)
	return err
}

// SyncResult is the outcome of synchronizing one connection.
type SyncResult struct {
	ConnectionID int64
	// Skipped: another run was synchronizing the connection.
	Skipped bool
	// Err is the connection's failure, also recorded on the connection.
	Err error
}

// SyncWaiting synchronizes every enabled connection now, like the periodic job, and
// returns what happened to each (triagex jira sync). A connection that
// another run is synchronizing is waited for up to wait, then skipped; the job does
// not wait. Failures of TriageX's own database are returned.
func (s *Service) SyncWaiting(ctx context.Context, wait time.Duration) ([]SyncResult, error) {
	q := db.New(s.db)
	ids, err := q.ListEnabledConnectionIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("jira: listing connections: %w", err)
	}
	results := make([]SyncResult, 0, len(ids))
	for _, id := range ids {
		err := s.syncConnectionOnce(ctx, q, id, wait)
		if errors.Is(err, errSyncRunning) {
			results = append(results, SyncResult{ConnectionID: id, Skipped: true})
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return results, ctx.Err()
			}
			var dbErr *syncDBError
			if errors.As(err, &dbErr) {
				return results, dbErr.err
			}
			s.log.WarnContext(ctx, "jira synchronization failed", slog.Int64("connection", id), slog.Any("error", err))
			if sErr := q.SetConnectionError(ctx, db.SetConnectionErrorParams{LastError: describe(err), LastErrorAt: nullTime(s.now()), ID: id}); sErr != nil {
				return results, fmt.Errorf("jira: recording the failure of connection %d: %w", id, sErr)
			}
			results = append(results, SyncResult{ConnectionID: id, Err: err})
			continue
		}
		if err := q.SetConnectionSynced(ctx, db.SetConnectionSyncedParams{LastSyncAt: nullTime(s.now()), ID: id}); err != nil {
			return results, fmt.Errorf("jira: recording the synchronization of connection %d: %w", id, err)
		}
		results = append(results, SyncResult{ConnectionID: id})
	}
	return results, nil
}

// errSyncRunning: another run is synchronizing the connection.
var errSyncRunning = errors.New("jira: the connection is being synchronized")

// syncDBError is a failure of TriageX's own database during a synchronization: it
// fails the job rather than being recorded as the connection's error.
type syncDBError struct{ err error }

func (e *syncDBError) Error() string { return e.err.Error() }
func (e *syncDBError) Unwrap() error { return e.err }

func dbError(format string, args ...any) error {
	return &syncDBError{err: fmt.Errorf(format, args...)}
}

// syncConnectionOnce synchronizes a connection unless another run is doing it: a run
// that takes longer than the job's period must not overlap with the next one. The
// lock is per connection, so the other connections still go on.
func (s *Service) syncConnectionOnce(ctx context.Context, q *db.Queries, id int64, wait time.Duration) error {
	err := database.WithLock(ctx, s.db, "jira/sync/"+strconv.FormatInt(id, 10), wait, func() error {
		return s.syncConnection(ctx, q, id)
	})
	if errors.Is(err, database.ErrLockTimeout) {
		s.log.InfoContext(ctx, "jira synchronization skipped: the previous run is still working", slog.Int64("connection", id))
		return errSyncRunning
	}
	return err
}

// syncConnection reads the statuses of a connection's issues, the missing issues
// that are due again, and then reconciles: it queues the comments of issues whose
// findings changed state. Reconciling reads only TriageX's database and runs even
// when reading from Jira failed, so that one unreadable issue, or Jira being busy
// or down for a while, never holds back the comments of the others; only
// errors that last until the connection is changed (credentials or address refused)
// hold them back, as every comment would fail too. The first error that concerns
// the whole connection is returned afterwards.
func (s *Service) syncConnection(ctx context.Context, q *db.Queries, id int64) error {
	st, err := s.connection(ctx, q, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil // deleted meanwhile
	case err != nil && jobs.IsPermanent(err):
		// The token cannot be decrypted: comments would fail too; they wait for a
		// new token, when reconciling finds the changed states again.
		return err
	case err != nil:
		return &syncDBError{err: err}
	}
	remoteErr := s.syncStatuses(ctx, q, st, id)
	if remoteErr == nil {
		remoteErr = s.recheckMissing(ctx, q, st, id)
	}
	var dbErr *syncDBError
	if errors.As(remoteErr, &dbErr) || lasting(remoteErr) {
		// Comments would fail as well and be lost; they are queued once the
		// connection works again.
		return remoteErr
	}
	if err := s.reconcile(ctx, q, id); err != nil {
		return &syncDBError{err: err}
	}
	return remoteErr
}

// lasting reports whether a connection error stays until someone changes the
// connection (credentials refused, address refused or invalid), as opposed to Jira
// being unreachable or busy for a while, which the comment jobs ride out with their
// retries.
func lasting(err error) bool {
	var oe *outbound.Error
	if err == nil || !errors.As(err, &oe) {
		return false
	}
	switch oe.Kind {
	case outbound.KindRefused, outbound.KindInvalidURL, outbound.KindRedirect:
		return true
	case outbound.KindStatus:
		return oe.Status == http.StatusUnauthorized
	default:
		return false
	}
}

// connectionLevel reports whether a failed request concerns the whole connection
// (Jira unreachable, the credentials refused, the rate limit reached), so that the
// run stops reading, rather than one issue.
func connectionLevel(err error) bool {
	var oe *outbound.Error
	if !errors.As(err, &oe) {
		return true
	}
	switch oe.Kind {
	case outbound.KindStatus:
		switch oe.Status {
		case http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusServiceUnavailable,
			http.StatusBadGateway, http.StatusGatewayTimeout:
			return true
		}
		return false
	case outbound.KindResponse:
		return false
	default:
		// DNS, connect, TLS, timeouts, refused addresses and redirects.
		return true
	}
}

// syncStatuses reads the issues of a connection in batches. Issues in the result of
// a search are updated; those missing from it are read one by one, which tells a
// deleted issue (404) from one the search did not return. When a search is refused
// (some Jira versions refuse a whole query for one unknown ID), the batch is read
// one by one too. A failure to read one issue is recorded on the issue.
func (s *Service) syncStatuses(ctx context.Context, q *db.Queries, st *site, id int64) error {
	var after int64
	for {
		rows, err := q.ListCreatedIssues(ctx, db.ListCreatedIssuesParams{ConnectionID: id, ID: after, Limit: syncBatch})
		if err != nil {
			return dbError("jira: listing issues of connection %d: %w", id, err)
		}
		if len(rows) == 0 {
			return nil
		}
		after = rows[len(rows)-1].ID
		remoteIDs := make([]string, 0, len(rows))
		for _, r := range rows {
			remoteIDs = append(remoteIDs, r.RemoteID.String)
		}
		found, err := st.search(ctx, remoteIDs)
		if err != nil && status(err) != http.StatusBadRequest {
			return err
		}
		byID := make(map[string]*remoteIssue, len(found))
		for i := range found {
			byID[found[i].ID] = &found[i]
		}
		// The issues of a search are stored in one transaction: one commit per
		// batch instead of one per issue (measured).
		if err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
			tq := db.New(tx)
			for _, r := range rows {
				if remote, ok := byID[r.RemoteID.String]; ok {
					if err := tq.UpdateIssueRemote(ctx, remoteParams(r.ID, remote, s.now())); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return dbError("jira: storing the issues of connection %d: %w", id, err)
		}
		for _, r := range rows {
			if _, ok := byID[r.RemoteID.String]; ok {
				continue
			}
			if err := s.readOne(ctx, q, st, r.ID, r.RemoteID.String); err != nil {
				return err
			}
		}
		if len(rows) < syncBatch {
			return nil
		}
	}
}

// recheckMissing reads the issues that Jira did not find, once a day each: a 404 may
// also have been a permission that came back.
func (s *Service) recheckMissing(ctx context.Context, q *db.Queries, st *site, id int64) error {
	before := s.now().Add(-missingRecheck)
	var after int64
	for {
		rows, err := q.ListMissingIssuesDue(ctx, db.ListMissingIssuesDueParams{
			ConnectionID: id, AfterID: after, Before: nullTime(before), Limit: syncBatch,
		})
		if err != nil {
			return dbError("jira: listing missing issues of connection %d: %w", id, err)
		}
		for _, r := range rows {
			after = r.ID
			if err := s.readOne(ctx, q, st, r.ID, r.RemoteID.String); err != nil {
				return err
			}
		}
		if len(rows) < syncBatch {
			return nil
		}
	}
}

// readOne reads one issue: stored when found, marked missing on 404. Other failures
// are recorded on the issue, unless they concern the whole connection, which stops
// the run.
func (s *Service) readOne(ctx context.Context, q *db.Queries, st *site, id int64, remoteID string) error {
	remote, ok, err := st.issue(ctx, remoteID)
	switch {
	case err != nil && connectionLevel(err):
		return err
	case err != nil:
		s.log.WarnContext(ctx, "reading a jira issue failed", slog.Int64("issue", id), slog.Any("error", err))
		if err := q.SetIssueSyncError(ctx, db.SetIssueSyncErrorParams{
			SyncError: describe(err), SyncErrorAt: nullTime(s.now()), ID: id,
		}); err != nil {
			return dbError("jira: recording the failure of issue %d: %w", id, err)
		}
	case !ok:
		if err := q.MarkIssueMissing(ctx, db.MarkIssueMissingParams{SyncedAt: nullTime(s.now()), ID: id}); err != nil {
			return dbError("jira: marking issue %d missing: %w", id, err)
		}
	default:
		s.storeRemote(ctx, q, id, &remote)
	}
	return nil
}

// reconcile queues a comment job for every issue of the connection whose findings
// changed state since TriageX last told Jira: all mitigated, or one
// open again. The new state is recorded with the job in one transaction, so that the
// next run does not queue it again.
func (s *Service) reconcile(ctx context.Context, q *db.Queries, connectionID int64) error {
	var after int64
	queued := false
	for {
		rows, err := q.ListIssuesToReport(ctx, db.ListIssuesToReportParams{ConnectionID: connectionID, AfterID: after, Limit: syncBatch})
		if err != nil {
			return fmt.Errorf("jira: listing issues to report: %w", err)
		}
		for _, r := range rows {
			after = r.ID
			next := "mitigated"
			if r.ReportedState == "mitigated" {
				next = "open"
			}
			err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
				n, err := db.New(tx).SetReportedState(ctx, db.SetReportedStateParams{State: next, ID: r.ID, Previous: r.ReportedState})
				if err != nil || n == 0 {
					return err
				}
				_, err = s.queue.Enqueue(ctx, tx, JobNotify, notifyPayload{IssueID: r.ID, State: next}, jobs.EnqueueOptions{MaxAttempts: notifyAttempts})
				return err
			})
			if err != nil {
				return fmt.Errorf("jira: queueing the comment of issue %d: %w", r.ID, err)
			}
			queued = true
		}
		if len(rows) < syncBatch {
			break
		}
	}
	if queued {
		s.queue.Notify()
	}
	return nil
}

// runNotify comments on an issue and, when its findings were mitigated and the
// product mapping names a status, moves the issue there. A state that changed again
// since the job was queued is left to the newer job.
func (s *Service) runNotify(ctx context.Context, job jobs.Job) error {
	var p notifyPayload
	if err := job.Decode(&p); err != nil {
		return err
	}
	q := db.New(s.db)
	is, err := q.GetIssueForJob(ctx, p.IssueID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("jira: reading issue %d: %w", p.IssueID, err)
	}
	if is.State != string(IssueStateCreated) || is.ReportedState != p.State || !is.ConnectionEnabled || is.Missing {
		return nil
	}
	ids, err := q.ListIssueFindingIDs(ctx, db.ListIssueFindingIDsParams{IssueID: is.ID, Limit: 1})
	if err != nil {
		return fmt.Errorf("jira: reading the findings of issue %d: %w", is.ID, err)
	}
	var findingID int64
	if len(ids) > 0 {
		findingID = ids[0]
	}
	var text string
	if p.State == "mitigated" {
		last, err := q.LastMitigation(ctx, is.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("jira: reading the last mitigation of issue %d: %w", is.ID, err)
		}
		text = mitigatedComment(last.MitigatedScanID.Int64, last.VersionName, s.publicURL, findingID, is.Grouped)
	} else {
		last, err := q.LastReopen(ctx, is.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("jira: reading the last reopening of issue %d: %w", is.ID, err)
		}
		text = reopenedComment(last.ReopenedScanID.Int64, last.VersionName, s.publicURL, findingID, is.Grouped)
	}
	st, err := s.connection(ctx, q, is.ConnectionID)
	if err != nil {
		return err
	}
	if err := st.comment(ctx, is.RemoteID.String, text); err != nil {
		s.log.WarnContext(ctx, "commenting on a jira issue failed", slog.Int64("issue", is.ID), slog.Any("error", err))
		return jobError(err)
	}
	if p.State != "mitigated" {
		return s.clearIssueError(ctx, q, is.ID)
	}
	done, err := q.GetDoneStatus(ctx, db.GetDoneStatusParams{ProductID: is.ProductID, ConnectionID: is.ConnectionID})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// The comment is in: record instead of retrying, which would comment twice.
		return s.setIssueError(ctx, q, is.ID, "reading the product's Jira mapping failed")
	}
	if done == "" || strings.EqualFold(is.StatusName, done) {
		return s.clearIssueError(ctx, q, is.ID)
	}
	// The comment is in; a failed transition is recorded on the issue, not retried,
	// so that a retry does not comment twice.
	found, err := st.transitionTo(ctx, is.RemoteID.String, done)
	switch {
	case err != nil:
		s.log.WarnContext(ctx, "moving a jira issue failed", slog.Int64("issue", is.ID), slog.Any("error", err))
		return s.setIssueError(ctx, q, is.ID, "moving the issue to "+strconv.Quote(done)+" failed: "+describe(err))
	case !found:
		return s.setIssueError(ctx, q, is.ID, "no transition of the issue leads to the status "+strconv.Quote(done))
	}
	return s.clearIssueError(ctx, q, is.ID)
}

// notifyFailed records a comment that could not be written.
func (s *Service) notifyFailed(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
	var p notifyPayload
	if err := json.Unmarshal(job.Payload, &p); err != nil {
		return nil //nolint:nilerr // A payload that does not decode has no issue to mark.
	}
	msg := "commenting failed: " + describe(cause)
	if mayHaveBeenWritten(cause) {
		msg += "; the comment may have been written: check Jira"
	}
	return db.New(tx).SetIssueError(ctx, db.SetIssueErrorParams{
		LastError: clip(msg, 500), LastErrorAt: nullTime(s.now()), ID: p.IssueID,
	})
}

func (s *Service) setIssueError(ctx context.Context, q *db.Queries, id int64, msg string) error {
	return q.SetIssueError(ctx, db.SetIssueErrorParams{LastError: clip(msg, 500), LastErrorAt: nullTime(s.now()), ID: id})
}

func (s *Service) clearIssueError(ctx context.Context, q *db.Queries, id int64) error {
	return q.ClearIssueError(ctx, id)
}
