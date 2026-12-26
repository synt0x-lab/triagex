package v1

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// triageBodyLimit bounds the request bodies of the triage operations: a comment of
// 10,000 characters may need four bytes per character, plus JSON escaping.
const triageBodyLimit = 64 * 1024

// Errors documented for the triage operations.
var triageErrors = []int{
	http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity,
}

// DecideInput is the request of the decide-finding operation.
type DecideInput struct {
	IDPath
	Body struct {
		State         string     `json:"state" enum:"confirmed,false_positive,risk_accepted,not_applicable,duplicate"`
		Justification string     `json:"justification,omitempty" maxLength:"4000" doc:"Required except for confirmed and duplicate"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty" doc:"Required for risk_accepted: in the future, within the policy's limit for the finding's severity (triage_options.max_risk_acceptance_days), at most 3 years ahead"`
		DuplicateOf   int64      `json:"duplicate_of,omitempty" minimum:"1" doc:"Required for duplicate: another finding of the same product that is open, and new or confirmed, in an active or maintained version; its asset, product and team must not be archived. Checked again when a proposal is approved. What happens to the original later changes nothing"`
		VersionScope  string     `json:"version_scope,omitempty" enum:"all,versions" doc:"all (the default): every version, also versions scanned later; it replaces version decisions. versions: only version_ids"`
		VersionIDs    []int64    `json:"version_ids,omitempty" maxItems:"100" doc:"Versions (with an occurrence of the finding) of a version-scoped decision"`
		Revision      int        `json:"revision" minimum:"0" doc:"triage_revision of the finding the decision is based on"`
		AttachmentIDs []int64    `json:"attachment_ids,omitempty" maxItems:"10" nullable:"false" doc:"Pending attachments of the caller on this finding (upload-finding-attachment) that the decision keeps as evidence; 422 on attachment_ids otherwise"`
	}
}

// SeverityOverrideInput is the request of the set-severity-override operation.
type SeverityOverrideInput struct {
	IDPath
	Body struct {
		Severity      string `json:"severity" enum:"critical,high,medium,low,info,unknown"`
		Justification string `json:"justification" minLength:"1" maxLength:"4000"`
		Revision      int    `json:"revision" minimum:"0"`
	}
}

// RemoveSeverityOverrideInput is the request of the remove-severity-override operation.
type RemoveSeverityOverrideInput struct {
	IDPath
	Revision      int    `query:"revision" required:"true" minimum:"0" doc:"triage_revision of the finding"`
	Justification string `query:"justification" maxLength:"4000" doc:"Optional reason"`
}

// AssigneeInput is the request of the set-assignee operation.
type AssigneeInput struct {
	IDPath
	Body struct {
		UserID   *int64 `json:"user_id" minimum:"1" required:"true" nullable:"true" doc:"The person to assign; null clears the assignee"`
		Revision int    `json:"revision" minimum:"0"`
	}
}

// AssignableUsersInput is the request of the list-assignable-users operation.
type AssignableUsersInput struct {
	IDPath
	Q string `query:"q" maxLength:"128" doc:"Part of the username or display name"`
}

// AssignableUsersOutput lists people a finding can be assigned to.
type AssignableUsersOutput struct {
	Body struct {
		Items []FindingUser `json:"items" nullable:"false"`
	}
}

// ListEventsInput is the request of the list-finding-events operation.
type ListEventsInput struct {
	IDPath
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// FindingEvent is a change in the history of a finding.
type FindingEvent struct {
	ID      int64                `json:"id"`
	Type    string               `json:"type" enum:"decision_applied,risk_acceptance_expired,severity_override_set,severity_override_removed,assignee_changed,comment_added,comment_edited,comment_deleted,proposal_created,proposal_rejected,proposal_withdrawn,proposal_superseded,occurrence_mitigated,occurrence_reopened,attachment_removed,manual_edited,retested"`
	Version *FindingVersionLabel `json:"version,omitempty" doc:"The version of occurrence events"`
	Actor   *FindingUser         `json:"actor,omitempty" doc:"Absent for the system and imports"`
	Details map[string]any       `json:"details" doc:"Type-specific: decision_applied: decision_id, state, previous_state, version_scope, version_ids, justification, expires_at, duplicate_of; risk_acceptance_expired: decision_id, expires_at; severity_override_set: severity, previous_severity, justification; severity_override_removed: previous_severity, justification; the three also proposal_id and proposed_by (user ID) when an approved proposal applied them (the actor is the approver); assignee_changed: from, to (user IDs or null), and rule (source: product or codeowners, pattern) when an assignment rule set it (no actor); comment_*: comment_id (comment_edited: previous_body, absent once the comment is deleted); proposal_created: proposal_id, kind and the content (as decision_applied, or severity: the new override or null to remove it, justification); proposal_rejected: proposal_id, reason; proposal_withdrawn: proposal_id; proposal_superseded: proposal_id, by (the type of the direct change); occurrence_*: scan_id, and reason license_policy when a change of the license policy re-evaluated the finding; attachment_removed: attachment_id, file_name, removal (deleted or purged), parent_type and parent_id, and the reason of a purge; manual_edited: fields (the changed fields), previous_title, previous_severity and severity when they changed; retested: version_id, result (fixed or present), note. decision_applied, proposal_created, comment_added and comment_edited also carry attachment_ids when files were bound with them, comment_deleted removed_attachment_ids"`
	Comment *FindingComment      `json:"comment,omitempty" doc:"Current state of the comment of comment events"`
	From    *FindingUser         `json:"from_user,omitempty" doc:"Previous assignee of assignee_changed events (absent: nobody)"`
	To      *FindingUser         `json:"to_user,omitempty" doc:"New assignee of assignee_changed events (absent: nobody)"`
	At      time.Time            `json:"created_at"`
}

// FindingVersionLabel names a version.
type FindingVersionLabel struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// FindingComment is a plain-text comment on a finding.
type FindingComment struct {
	ID        int64       `json:"id"`
	Author    FindingUser `json:"author"`
	Body      string      `json:"body,omitempty" doc:"Plain text; absent for deleted comments"`
	CreatedAt time.Time   `json:"created_at"`
	EditedAt  *time.Time  `json:"edited_at,omitempty"`
	Deleted   bool        `json:"deleted,omitempty"`
}

func commentOut(c *finding.Comment) FindingComment {
	return FindingComment{
		ID: c.ID, Author: *findingUserOut(&c.Author), Body: c.Body, CreatedAt: c.CreatedAt,
		EditedAt: optionalTime(c.EditedAt), Deleted: c.Deleted,
	}
}

// FindingEventList is a page of the history of a finding.
type FindingEventList struct {
	Items      []FindingEvent `json:"items" nullable:"false"`
	NextCursor string         `json:"next_cursor,omitempty" doc:"Cursor of the next page; absent on the last page"`
}

// FindingEventListOutput returns a page of the history of a finding.
type FindingEventListOutput struct {
	Body FindingEventList
}

// CommentBody is the text of a comment.
type CommentBody struct {
	Body          string  `json:"body" minLength:"1" maxLength:"10000" doc:"Plain text; line breaks are kept, links are recognized, nothing else is interpreted"`
	AttachmentIDs []int64 `json:"attachment_ids,omitempty" maxItems:"10" nullable:"false" doc:"Pending attachments of the caller on this finding (upload-finding-attachment) that the comment keeps as evidence; 422 on attachment_ids otherwise"`
}

// AddCommentInput is the request of the add-finding-comment operation.
type AddCommentInput struct {
	IDPath
	Body CommentBody
}

// EditCommentInput is the request of the edit-finding-comment operation.
type EditCommentInput struct {
	IDPath
	Body CommentBody
}

// CommentOutput returns a comment.
type CommentOutput struct {
	Body FindingComment
}

func registerTriage(api huma.API, svc *finding.Service) {
	tags := []string{"Findings"}

	huma.Register(api, huma.Operation{
		OperationID:  "decide-finding",
		Method:       http.MethodPost,
		Path:         "/findings/{id}/decisions",
		Summary:      "Apply a triage decision",
		Description:  "Sets the triage state of all versions of the finding or of some, if the approval policy lets the caller apply it directly (triage_options; otherwise 403, propose it instead). Supersedes a pending proposal. A stale revision is 409 stale_revision. Returns the updated finding.",
		Tags:         tags,
		MaxBodyBytes: triageBodyLimit,
		Errors:       triageErrors,
	}, func(ctx context.Context, in *DecideInput) (*FindingOutput, error) {
		b := in.Body
		dec := finding.DecisionInput{
			State: finding.TriageState(b.State), Justification: b.Justification, DuplicateOf: b.DuplicateOf,
			Scope: finding.VersionScope(b.VersionScope), VersionIDs: b.VersionIDs, Revision: b.Revision,
			AttachmentIDs: b.AttachmentIDs,
		}
		if b.ExpiresAt != nil {
			dec.ExpiresAt = *b.ExpiresAt
		}
		d, err := svc.Decide(ctx, in.ID, dec)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-severity-override",
		Method:       http.MethodPut,
		Path:         "/findings/{id}/severity-override",
		Summary:      "Override the severity",
		Description:  "Sets the effective severity of the finding if the approval policy lets the caller apply it directly (triage_options.severity); imports keep updating the resolved severity, the override stays. Supersedes a pending proposal. Returns the updated finding.",
		Tags:         tags,
		MaxBodyBytes: triageBodyLimit,
		Errors:       triageErrors,
	}, func(ctx context.Context, in *SeverityOverrideInput) (*FindingOutput, error) {
		d, err := svc.SetSeverityOverride(ctx, in.ID, severity.Level(in.Body.Severity), in.Body.Justification, in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "remove-severity-override",
		Method:      http.MethodDelete,
		Path:        "/findings/{id}/severity-override",
		Summary:     "Remove the severity override",
		Description: "The resolved severity applies again, if the approval policy lets the caller apply it directly (triage_options.remove_override). Supersedes a pending proposal. Returns the updated finding.",
		Tags:        tags,
		Errors:      triageErrors,
	}, func(ctx context.Context, in *RemoveSeverityOverrideInput) (*FindingOutput, error) {
		d, err := svc.RemoveSeverityOverride(ctx, in.ID, in.Justification, in.Revision)
		if err != nil {
			return nil, findingError(err)
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-finding-assignee",
		Method:       http.MethodPut,
		Path:         "/findings/{id}/assignee",
		Summary:      "Assign the finding",
		Description:  "Assigns the finding to an active person who can see it, or clears the assignee (finding.assign). Returns the updated finding.",
		Tags:         tags,
		MaxBodyBytes: triageBodyLimit,
		Errors:       triageErrors,
	}, func(ctx context.Context, in *AssigneeInput) (*FindingOutput, error) {
		var userID int64
		if in.Body.UserID != nil {
			userID = *in.Body.UserID
		}
		d, err := svc.SetAssignee(ctx, in.ID, userID, in.Body.Revision)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &FindingOutput{Body: findingDetailOut(&d)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-assignable-users",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/assignable-users",
		Summary:     "List people the finding can be assigned to",
		Description: "Active people who can see the finding, up to 20 (finding.assign).",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *AssignableUsersInput) (*AssignableUsersOutput, error) {
		users, err := svc.AssignableUsers(ctx, in.ID, in.Q, 20)
		if err != nil {
			return nil, findingError(err)
		}
		out := &AssignableUsersOutput{}
		out.Body.Items = make([]FindingUser, 0, len(users))
		for i := range users {
			out.Body.Items = append(out.Body.Items, *findingUserOut(&users[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-mentionable-users",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/mentionable-users",
		Summary:     "List people who can be mentioned in a comment",
		Description: "Active people who can see the finding, up to 20 (finding.comment). A comment notifies the people it names as @username.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *AssignableUsersInput) (*AssignableUsersOutput, error) {
		users, err := svc.MentionableUsers(ctx, in.ID, in.Q, 20)
		if err != nil {
			return nil, findingError(err)
		}
		out := &AssignableUsersOutput{}
		out.Body.Items = make([]FindingUser, 0, len(users))
		for i := range users {
			out.Body.Items = append(out.Body.Items, *findingUserOut(&users[i]))
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-finding-events",
		Method:      http.MethodGet,
		Path:        "/findings/{id}/events",
		Summary:     "List the history of a finding",
		Description: "Triage changes, comments and detection changes per version, newest first (finding.view).",
		Tags:        tags,
		Errors:      []int{http.StatusNotFound, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListEventsInput) (*FindingEventListOutput, error) {
		page, err := svc.Events(ctx, in.ID, in.Cursor, in.Limit)
		if err != nil {
			return nil, findingError(err)
		}
		out := &FindingEventListOutput{Body: FindingEventList{Items: make([]FindingEvent, 0, len(page.Items)), NextCursor: page.NextCursor}}
		for i := range page.Items {
			e := &page.Items[i]
			fe := FindingEvent{
				ID: e.ID, Type: string(e.Type), Actor: findingUserOut(e.Actor), Details: e.Details, At: e.CreatedAt,
				From: findingUserOut(e.From), To: findingUserOut(e.To),
			}
			if fe.Details == nil {
				fe.Details = map[string]any{}
			}
			if e.Version.ID != 0 {
				fe.Version = &FindingVersionLabel{ID: e.Version.ID, Name: e.Version.Name}
			}
			if e.Comment != nil {
				c := commentOut(e.Comment)
				fe.Comment = &c
			}
			out.Body.Items = append(out.Body.Items, fe)
		}
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "add-finding-comment",
		Method:        http.MethodPost,
		Path:          "/findings/{id}/comments",
		Summary:       "Comment on a finding",
		Description:   "Adds a plain-text comment (finding.comment). A finding has at most 1,000 comments, deleted ones included: 409 limit_reached beyond.",
		Tags:          tags,
		MaxBodyBytes:  triageBodyLimit,
		DefaultStatus: http.StatusCreated,
		Errors:        triageErrors,
	}, func(ctx context.Context, in *AddCommentInput) (*CommentOutput, error) {
		c, err := svc.AddComment(ctx, in.ID, in.Body.Body, in.Body.AttachmentIDs)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &CommentOutput{Body: commentOut(&c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "edit-finding-comment",
		Method:       http.MethodPatch,
		Path:         "/comments/{id}",
		Summary:      "Edit a comment",
		Description:  "Changes the text of one of the caller's comments and adds the caller's pending attachments to it (a comment keeps at most 10); the previous text stays in the history. Files are removed with delete-attachment.",
		Tags:         tags,
		MaxBodyBytes: triageBodyLimit,
		Errors:       triageErrors,
	}, func(ctx context.Context, in *EditCommentInput) (*CommentOutput, error) {
		c, err := svc.EditComment(ctx, in.ID, in.Body.Body, in.Body.AttachmentIDs)
		if err != nil {
			return nil, findingErrorIn(err, "body")
		}
		return &CommentOutput{Body: commentOut(&c)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-finding-comment",
		Method:        http.MethodDelete,
		Path:          "/comments/{id}",
		Summary:       "Delete a comment",
		Description:   "Deletes one of the caller's comments; a placeholder without text remains, and the comment's attachments are removed with it.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
		Errors:        []int{http.StatusForbidden, http.StatusNotFound},
	}, func(ctx context.Context, in *IDPath) (*struct{}, error) {
		return nil, findingError(svc.DeleteComment(ctx, in.ID))
	})
}
