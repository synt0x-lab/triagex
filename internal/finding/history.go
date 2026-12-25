package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/attachment"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// EventType is the kind of a change in the history of a finding.
type EventType string

// Event types. Details (JSON) per type are documented in the API.
const (
	EventDecisionApplied         EventType = "decision_applied"
	EventRiskAcceptanceExpired   EventType = "risk_acceptance_expired"
	EventSeverityOverrideSet     EventType = "severity_override_set"
	EventSeverityOverrideRemoved EventType = "severity_override_removed"
	EventAssigneeChanged         EventType = "assignee_changed"
	EventCommentAdded            EventType = "comment_added"
	EventCommentEdited           EventType = "comment_edited"
	EventCommentDeleted          EventType = "comment_deleted"
	// Proposals. An approval writes the event of the change it applies,
	// with the proposal in its details.
	EventProposalCreated    EventType = "proposal_created"
	EventProposalRejected   EventType = "proposal_rejected"
	EventProposalWithdrawn  EventType = "proposal_withdrawn"
	EventProposalSuperseded EventType = "proposal_superseded"
	// Written by imports, per version.
	EventOccurrenceMitigated EventType = "occurrence_mitigated"
	EventOccurrenceReopened  EventType = "occurrence_reopened"
	// EventAttachmentRemoved: a bound file was removed; written by the
	// attachment package.
	EventAttachmentRemoved EventType = attachment.EventRemoved
)

// EventTypes lists all event types.
var EventTypes = []EventType{
	EventDecisionApplied, EventRiskAcceptanceExpired, EventSeverityOverrideSet, EventSeverityOverrideRemoved,
	EventAssigneeChanged, EventCommentAdded, EventCommentEdited, EventCommentDeleted,
	EventProposalCreated, EventProposalRejected, EventProposalWithdrawn, EventProposalSuperseded,
	EventOccurrenceMitigated, EventOccurrenceReopened, EventAttachmentRemoved, EventManualEdited, EventRetested,
}

// maxComment bounds comments (characters).
const maxComment = 10_000

// Event is a change in the history of a finding.
type Event struct {
	ID   int64
	Type EventType
	// Version is set for events of one version (zero ID otherwise).
	Version VersionRef
	// Actor is nil for the system and imports.
	Actor   *UserRef
	Details map[string]any
	// Comment is the current state of the comment of comment events.
	Comment *Comment
	// From and To are the previous and new assignee of assignee_changed events
	// (nil for nobody).
	From, To  *UserRef
	CreatedAt time.Time
}

// Comment is a plain-text comment on a finding.
type Comment struct {
	ID     int64
	Author UserRef
	// Body is empty for deleted comments.
	Body      string
	CreatedAt time.Time
	EditedAt  time.Time
	Deleted   bool
}

// Events returns the history of a finding, newest first (finding.view).
func (s *Service) Events(ctx context.Context, findingID int64, cursor string, limit int) (pagination.Page[Event], error) {
	empty := pagination.Page[Event]{Items: []Event{}}
	var before struct {
		I int64 `json:"i"`
	}
	has, err := pagination.Decode(cursor, &before)
	if err != nil || (has && before.I <= 0) {
		return empty, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	if !has {
		before.I = math.MaxInt64
	}
	q := db.New(s.db)
	if err := s.authorizeFinding(ctx, q, findingID, authz.FindingView); err != nil {
		return empty, err
	}
	limit = pagination.Limit(limit)
	rows, err := q.ListEvents(ctx, db.ListEventsParams{FindingID: findingID, BeforeID: before.I, Limit: int32(limit + 1)}) //nolint:gosec // G115: bounded by pagination.Limit.
	if err != nil {
		return empty, fmt.Errorf("finding: reading history of finding %d: %w", findingID, err)
	}

	events := make([]Event, 0, len(rows))
	var commentIDs []int64
	for i := range rows {
		r := &rows[i]
		e := Event{ID: r.ID, Type: EventType(r.Type), CreatedAt: r.CreatedAt}
		if r.VersionID.Valid {
			e.Version = VersionRef{ID: r.VersionID.Int64, Name: r.VersionName}
		}
		if r.ActorID.Valid {
			e.Actor = &UserRef{ID: r.ActorID.Int64, Username: r.ActorUsername, DisplayName: r.ActorDisplayName, Disabled: r.ActorDisabledAt.Valid}
		}
		if err := json.Unmarshal(r.Details, &e.Details); err != nil {
			return empty, fmt.Errorf("finding: decoding event %d: %w", r.ID, err)
		}
		if id := commentID(e.Details); id != 0 {
			commentIDs = append(commentIDs, id)
		}
		events = append(events, e)
	}
	if err := assigneesOf(ctx, q, events); err != nil {
		return empty, err
	}
	comments := map[int64]*Comment{}
	if len(commentIDs) > 0 {
		crs, err := q.ListCommentsByID(ctx, sortedUnique(commentIDs))
		if err != nil {
			return empty, fmt.Errorf("finding: reading comments of finding %d: %w", findingID, err)
		}
		for i := range crs {
			c := commentFromRow(&crs[i])
			comments[c.ID] = &c
		}
	}
	for i := range events {
		e := &events[i]
		c := comments[commentID(e.Details)]
		if c == nil {
			continue
		}
		e.Comment = c
		// A deleted comment's earlier texts are hidden as well.
		if c.Deleted {
			delete(e.Details, "previous_body")
		}
	}
	return pagination.Build(events, limit, func(e Event) Event { return e }, func(e Event) any {
		return struct {
			I int64 `json:"i"`
		}{e.ID}
	}), nil
}

// assigneesOf resolves the previous and new assignees of assignee_changed events.
func assigneesOf(ctx context.Context, q *db.Queries, events []Event) error {
	var ids []int64
	for i := range events {
		if events[i].Type == EventAssigneeChanged {
			ids = append(ids, detailID(events[i].Details, "from"), detailID(events[i].Details, "to"))
		}
	}
	ids = slices.DeleteFunc(sortedUnique(ids), func(id int64) bool { return id == 0 })
	if len(ids) == 0 {
		return nil
	}
	rows, err := q.ListUsersByID(ctx, ids)
	if err != nil {
		return fmt.Errorf("finding: reading assignees: %w", err)
	}
	users := make(map[int64]*UserRef, len(rows))
	for _, r := range rows {
		users[r.ID] = &UserRef{ID: r.ID, Username: r.Username, DisplayName: r.DisplayName, Disabled: r.DisabledAt.Valid}
	}
	for i := range events {
		if e := &events[i]; e.Type == EventAssigneeChanged {
			e.From, e.To = users[detailID(e.Details, "from")], users[detailID(e.Details, "to")]
		}
	}
	return nil
}

// detailID returns an ID in event details, 0 if absent or null.
func detailID(details map[string]any, key string) int64 {
	if v, ok := details[key].(float64); ok {
		return int64(v)
	}
	return 0
}

// commentID returns the comment of a comment event (JSON numbers decode as float64).
func commentID(details map[string]any) int64 {
	return detailID(details, "comment_id")
}

func commentFromRow(r *db.ListCommentsByIDRow) Comment {
	c := Comment{
		ID:        r.ID,
		Author:    UserRef{ID: r.AuthorID, Username: r.Username, DisplayName: r.DisplayName, Disabled: r.DisabledAt.Valid},
		CreatedAt: r.CreatedAt,
		EditedAt:  r.EditedAt.Time,
		Deleted:   r.DeletedAt.Valid,
	}
	if !c.Deleted {
		c.Body = r.Body
	}
	return c
}

// authorizeFinding checks perm on a finding (ErrNotFound if invisible).
func (s *Service) authorizeFinding(ctx context.Context, q *db.Queries, id int64, perm authz.Permission) error {
	row, err := q.GetFinding(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("finding: reading finding %d: %w", id, err)
	}
	return s.authorize(ctx, perm, authz.Product(row.TeamID, row.ProductID))
}

func normalizeComment(body string) (string, error) {
	body = strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	switch {
	case body == "":
		return "", &ValidationError{Field: "body", Reason: "is required"}
	case utf8.RuneCountInString(body) > maxComment:
		return "", &ValidationError{Field: "body", Reason: fmt.Sprintf("must have at most %d characters", maxComment)}
	}
	return body, nil
}

// AddComment adds a comment to a finding (finding.comment), with pending files of
// the caller on the finding.
func (s *Service) AddComment(ctx context.Context, findingID int64, body string, attachmentIDs []int64) (Comment, error) {
	body, err := normalizeComment(body)
	if err != nil {
		return Comment{}, err
	}
	ids, err := attachment.NormalizeIDs(attachmentIDs)
	if err != nil {
		return Comment{}, attachmentError(err)
	}
	id, err := s.addComment(ctx, findingID, body, ids)
	if err != nil {
		return Comment{}, err
	}
	return s.comment(ctx, id)
}

// addComment adds a normalized comment of the caller with normalized attachment IDs
// and returns its ID.
func (s *Service) addComment(ctx context.Context, findingID int64, body string, attachmentIDs []int64) (int64, error) {
	userID, err := actor(ctx)
	if err != nil {
		return 0, err
	}
	if err := s.authorizeFinding(ctx, db.New(s.db), findingID, authz.FindingComment); err != nil {
		return 0, err
	}
	var id int64
	// READ COMMITTED like triage: the finding's row lock serializes, gap locks would
	// only make imports wait.
	err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		now := s.now()
		if _, err := q.LockFindingForComment(ctx, findingID); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("finding: locking finding %d: %w", findingID, err)
		}
		n, err := q.CountComments(ctx, findingID)
		if err != nil {
			return fmt.Errorf("finding: counting comments: %w", err)
		}
		if n >= MaxCommentsPerFinding {
			return &ConflictError{Reason: ReasonLimitReached}
		}
		if id, err = q.InsertComment(ctx, db.InsertCommentParams{FindingID: findingID, AuthorID: userID, Body: body, CreatedAt: now}); err != nil {
			return fmt.Errorf("finding: adding comment: %w", err)
		}
		if err := bindAttachments(ctx, tx, findingID, userID, attachment.Parent{Type: attachment.ParentComment, ID: id}, attachmentIDs, now); err != nil {
			return err
		}
		details := map[string]any{"comment_id": id}
		if len(attachmentIDs) > 0 {
			details["attachment_ids"] = attachmentIDs
		}
		if err := insertEvent(ctx, q, findingID, userID, EventCommentAdded, details, now); err != nil {
			return err
		}
		// People named in the comment are notified; the dispatcher reads
		// the comment and checks who they are and whether they can see the finding.
		if !strings.Contains(body, "@") {
			return nil
		}
		return outbox.Record(ctx, q.Conn(), outbox.Event{
			Event: string(EventCommentAdded), FindingID: findingID, ActorID: userID,
			Details: map[string]any{"comment_id": id},
		}, now)
	})
	return id, err
}

// EditComment changes the text of one of the caller's comments (finding.comment)
// and adds pending files of the caller to it; the previous text stays in
// the history.
func (s *Service) EditComment(ctx context.Context, id int64, body string, attachmentIDs []int64) (Comment, error) {
	var err error
	if body, err = normalizeComment(body); err != nil {
		return Comment{}, err
	}
	ids, err := attachment.NormalizeIDs(attachmentIDs)
	if err != nil {
		return Comment{}, attachmentError(err)
	}
	err = s.changeComment(ctx, id, func(tx *sql.Tx, q *db.Queries, c *db.GetCommentForUpdateRow, userID int64, now time.Time) error {
		if c.Body == body && len(ids) == 0 {
			return nil
		}
		details := map[string]any{"comment_id": id}
		if c.Body != body {
			if err := q.UpdateCommentBody(ctx, db.UpdateCommentBodyParams{Body: body, EditedAt: sql.NullTime{Time: now, Valid: true}, ID: id}); err != nil {
				return fmt.Errorf("finding: editing comment %d: %w", id, err)
			}
			details["previous_body"] = c.Body
		}
		if len(ids) > 0 {
			if err := bindAttachments(ctx, tx, c.FindingID, userID, attachment.Parent{Type: attachment.ParentComment, ID: id}, ids, now); err != nil {
				return err
			}
			details["attachment_ids"] = ids
		}
		return insertEvent(ctx, q, c.FindingID, userID, EventCommentEdited, details, now)
	})
	if err != nil {
		return Comment{}, err
	}
	return s.comment(ctx, id)
}

// DeleteComment deletes one of the caller's comments (finding.comment). The comment
// stays as a placeholder without text; its files are removed with it.
func (s *Service) DeleteComment(ctx context.Context, id int64) error {
	return s.changeComment(ctx, id, func(tx *sql.Tx, q *db.Queries, c *db.GetCommentForUpdateRow, userID int64, now time.Time) error {
		if err := q.DeleteComment(ctx, db.DeleteCommentParams{DeletedAt: sql.NullTime{Time: now, Valid: true}, ID: id}); err != nil {
			return fmt.Errorf("finding: deleting comment %d: %w", id, err)
		}
		removed, err := attachment.RemoveWithComment(ctx, tx, id, userID, now)
		if err != nil {
			return err
		}
		details := map[string]any{"comment_id": id}
		if len(removed) > 0 {
			details["removed_attachment_ids"] = removed
		}
		return insertEvent(ctx, q, c.FindingID, userID, EventCommentDeleted, details, now)
	})
}

// changeComment runs fn for a comment of the caller that is not deleted, in a
// transaction holding the comment's row lock.
func (s *Service) changeComment(ctx context.Context, id int64, fn func(tx *sql.Tx, q *db.Queries, c *db.GetCommentForUpdateRow, userID int64, now time.Time) error) error {
	userID, err := actor(ctx)
	if err != nil {
		return err
	}
	ref, err := db.New(s.db).GetCommentFinding(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("finding: reading comment %d: %w", id, err)
	}
	if err := s.authorize(ctx, authz.FindingComment, authz.Product(ref.TeamID, ref.ProductID)); err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		c, err := q.GetCommentForUpdate(ctx, id)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && c.DeletedAt.Valid) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("finding: reading comment %d: %w", id, err)
		}
		if c.AuthorID != userID {
			return authz.ErrForbidden
		}
		return fn(tx, q, &c, userID, s.now())
	})
}

func (s *Service) comment(ctx context.Context, id int64) (Comment, error) {
	rows, err := db.New(s.db).ListCommentsByID(ctx, []int64{id})
	if err != nil {
		return Comment{}, fmt.Errorf("finding: reading comment %d: %w", id, err)
	}
	if len(rows) == 0 {
		return Comment{}, ErrNotFound
	}
	return commentFromRow(&rows[0]), nil
}
