package v1

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auditlog"
	"github.com/synt0x-lab/triagex/internal/authz"
)

// The enum tags of categories and outcomes repeat audit.Categories and
// audit.Outcomes; TestEnumTagsMatchAuthz keeps them in sync.

// AuditActor is who performed an audited action.
type AuditActor struct {
	ID   int64  `json:"id,omitempty" doc:"User or service account ID; absent for the CLI (\"system\") and for failed logins of unknown users"`
	Name string `json:"name" doc:"Name at the time of the event; for failed logins the attempted username"`
	// TokenID is set when the actor used an API token.
	TokenID int64 `json:"token_id,omitempty" doc:"The API token the actor used, if any"`
}

// AuditEvent is an entry of the audit log.
type AuditEvent struct {
	ID         int64          `json:"id"`
	OccurredAt time.Time      `json:"occurred_at"`
	Action     string         `json:"action" example:"auth.login"`
	Outcome    string         `json:"outcome" enum:"success,failure,denied"`
	Actor      AuditActor     `json:"actor"`
	TargetType string         `json:"target_type,omitempty" example:"user"`
	TargetID   string         `json:"target_id,omitempty"`
	ClientIP   string         `json:"client_ip,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	Details    map[string]any `json:"details" nullable:"false" doc:"Action-specific data; never contains secrets"`
}

func auditEventOut(e audit.Entry) AuditEvent {
	details := map[string]any{}
	// Details are always a JSON object written by audit.Recorder; an unreadable
	// value is shown as empty rather than failing the whole page.
	_ = json.Unmarshal(e.Details, &details)
	return AuditEvent{
		ID:         e.ID,
		OccurredAt: e.OccurredAt,
		Action:     e.Action,
		Outcome:    string(e.Outcome),
		Actor:      AuditActor{ID: e.ActorUserID, Name: e.ActorName, TokenID: e.TokenID},
		TargetType: e.TargetType,
		TargetID:   e.TargetID,
		ClientIP:   e.ClientIP,
		RequestID:  e.RequestID,
		Details:    details,
	}
}

// AuditEventList is a page of audit events.
type AuditEventList struct {
	Items      []AuditEvent `json:"items" nullable:"false"`
	NextCursor string       `json:"next_cursor,omitempty" doc:"Cursor of the next (older) page; absent on the last page"`
}

// AuditEventListInput is the request of the list-audit-events operation.
type AuditEventListInput struct {
	Category   string    `query:"category" enum:"auth,user,role,service_account,token,team,product,asset,version,scan,triage_policy,sla_policy,finding_events,saved_filter,tag,finding,settings,jira,attachment,assessment" doc:"Only actions of this category (the part of the action before the dot)"`
	Action     string    `query:"action" maxLength:"64" doc:"Only this action, e.g. auth.login"`
	Outcome    string    `query:"outcome" enum:"success,failure,denied"`
	ActorID    int64     `query:"actor_id" minimum:"0" doc:"Only actions of this user or service account"`
	TargetType string    `query:"target_type" maxLength:"64" doc:"Only events about objects of this type, e.g. team"`
	TargetID   string    `query:"target_id" maxLength:"64" doc:"Only events about this object (requires target_type)"`
	From       time.Time `query:"from" doc:"Only events at or after this time"`
	To         time.Time `query:"to" doc:"Only events before this time"`
	Limit      int       `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor     string    `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// AuditEventListOutput returns a page of audit events.
type AuditEventListOutput struct {
	Body AuditEventList
}

// auditError translates errors of the audit log into API problems.
func auditError(err error) error {
	var ve *auditlog.ValidationError
	switch {
	case errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to read the audit log.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return huma.Error422UnprocessableEntity("Invalid input.", &huma.ErrorDetail{
			Location: "query." + ve.Field,
			Message:  ve.Reason,
			Value:    map[string]any{"reason": "invalid", "field": ve.Field},
		})
	default:
		return err
	}
}

func registerAudit(api huma.API, svc *auditlog.Service) {
	huma.Register(api, huma.Operation{
		OperationID: "list-audit-events",
		Method:      http.MethodGet,
		Path:        "/audit-events",
		Summary:     "List audit events",
		Description: "Returns audit events newest first (requires audit.view in the global scope). All filters are optional and combined.",
		Tags:        []string{"Audit log"},
		Errors:      []int{http.StatusForbidden, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *AuditEventListInput) (*AuditEventListOutput, error) {
		page, err := svc.List(ctx, auditlog.ListOptions{
			Category:    in.Category,
			Action:      in.Action,
			Outcome:     audit.Outcome(in.Outcome),
			ActorUserID: in.ActorID,
			TargetType:  in.TargetType,
			TargetID:    in.TargetID,
			From:        in.From,
			To:          in.To,
			Limit:       in.Limit,
			Cursor:      in.Cursor,
		})
		if err != nil {
			return nil, auditError(err)
		}
		out := &AuditEventListOutput{Body: AuditEventList{
			Items: make([]AuditEvent, 0, len(page.Items)), NextCursor: page.NextCursor,
		}}
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, auditEventOut(page.Items[i]))
		}
		return out, nil
	})
}
