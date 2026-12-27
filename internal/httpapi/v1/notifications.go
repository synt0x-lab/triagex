package v1

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/notify"
)

// NotificationParams are the display values of a notification, captured when it was
// delivered.
type NotificationParams struct {
	Title      string         `json:"title,omitempty" doc:"Finding title"`
	Severity   string         `json:"severity,omitempty" doc:"Effective severity of the finding"`
	Product    string         `json:"product,omitempty" doc:"Product name"`
	Actor      string         `json:"actor,omitempty" doc:"Display name of the person who caused the event"`
	Outcome    string         `json:"outcome,omitempty" enum:"approved,rejected,superseded" doc:"proposal_decided: what happened to the proposal"`
	ProposalID int64          `json:"proposal_id,omitempty"`
	CommentID  int64          `json:"comment_id,omitempty"`
	ScanID     int64          `json:"scan_id,omitempty"`
	Held       int            `json:"held,omitempty" doc:"held_waiting: held mitigations of the scan"`
	Version    string         `json:"version,omitempty"`
	VersionID  int64          `json:"version_id,omitempty"`
	Asset      string         `json:"asset,omitempty"`
	AssetID    int64          `json:"asset_id,omitempty"`
	Team       string         `json:"team,omitempty"`
	TeamID     int64          `json:"team_id,omitempty"`
	Object     string         `json:"object,omitempty" enum:"asset,product,team" doc:"archived: what was archived"`
	Open       int            `json:"open,omitempty" doc:"version_archived: open findings of the archived versions; archived: findings that stopped counting in SLAs and dashboards"`
	Overdue    int            `json:"overdue,omitempty" doc:"archived: how many of these findings were overdue"`
	Days       int            `json:"days,omitempty" doc:"accounts_disabled_inactive: the SSO inactivity setting in days; intel_problem: the age of the data or how long the download has failed"`
	Intel      string         `json:"intel,omitempty" enum:"kev,epss" doc:"intel_problem: which data"`
	Problem    string         `json:"problem,omitempty" enum:"stale,download_failing" doc:"intel_problem: what is wrong"`
	Action     string         `json:"action,omitempty" doc:"account_security: the audit action, e.g. auth.mfa_enroll"`
	DueAt      *time.Time     `json:"due_at,omitempty"`
	Items      map[string]int `json:"items,omitempty" doc:"digest: events per kind"`
}

// Notification is an in-app notification of the caller.
type Notification struct {
	ID        int64              `json:"id"`
	Kind      string             `json:"kind" enum:"mention,assigned,proposal_decided,proposal_waiting,held_waiting,sla_due_soon,sla_overdue,risk_acceptance_expiring,version_end_of_life,archived,version_archived,accounts_disabled_inactive,intel_problem,account_security,digest"`
	ProductID int64              `json:"product_id,omitempty"`
	FindingID int64              `json:"finding_id,omitempty" doc:"The finding, or the first of several (count > 1)"`
	Count     int                `json:"count" doc:"Events grouped into this notification"`
	Params    NotificationParams `json:"params"`
	CreatedAt time.Time          `json:"created_at"`
	Read      bool               `json:"read"`
}

func notificationOut(n *notify.Notification) Notification {
	p := n.Params
	out := Notification{
		ID: n.ID, Kind: string(n.Kind), ProductID: n.ProductID, FindingID: n.FindingID, Count: n.Count,
		CreatedAt: n.CreatedAt, Read: n.Read,
		Params: NotificationParams{
			Title: p.Title, Severity: p.Severity, Product: p.Product, Actor: p.Actor, Outcome: p.Outcome,
			ProposalID: p.ProposalID, CommentID: p.CommentID, ScanID: p.ScanID, Held: p.Held, Version: p.Version,
			VersionID: p.VersionID, Asset: p.Asset, AssetID: p.AssetID, Team: p.Team, TeamID: p.TeamID,
			Object: p.Object, Open: p.Open, Overdue: p.Overdue, Days: p.Days, Intel: p.Intel, Problem: p.Problem, Action: p.Action, DueAt: p.DueAt,
		},
	}
	if len(p.Items) > 0 {
		out.Params.Items = make(map[string]int, len(p.Items))
		for k, v := range p.Items {
			out.Params.Items[string(k)] = v
		}
	}
	return out
}

// ListNotificationsInput is the request of the list-notifications operation.
type ListNotificationsInput struct {
	Unread bool   `query:"unread" doc:"Only unread notifications"`
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// NotificationListOutput is a page of notifications.
type NotificationListOutput struct {
	Body struct {
		Items      []Notification `json:"items" nullable:"false"`
		NextCursor string         `json:"next_cursor,omitempty"`
	}
}

// UnreadCountOutput returns the number of unread notifications.
type UnreadCountOutput struct {
	Body struct {
		Count int `json:"count"`
	}
}

// MarkReadInput is the request of the mark-notifications-read operation.
type MarkReadInput struct {
	Body struct {
		IDs []int64 `json:"ids,omitempty" maxItems:"200" doc:"Notifications to mark as read"`
		All bool    `json:"all,omitempty" doc:"Mark all of the caller's notifications as read"`
	}
}

// MarkReadOutput returns how many notifications changed.
type MarkReadOutput struct {
	Body struct {
		Updated int `json:"updated"`
	}
}

// NotificationPreference is how the caller receives one kind of notification.
type NotificationPreference struct {
	Kind         string `json:"kind" enum:"mention,assigned,proposal_decided,proposal_waiting,held_waiting,sla_due_soon,sla_overdue,risk_acceptance_expiring,version_end_of_life,archived,version_archived,accounts_disabled_inactive,intel_problem,account_security"`
	Delivery     string `json:"delivery" enum:"immediate,digest,off,auto" doc:"auto (default of proposal_waiting and held_waiting): immediate when the caller's role on the product is scoped to its team or the product, digest when it is global"`
	Email        bool   `json:"email"`
	Default      bool   `json:"default" doc:"The caller kept the default"`
	Configurable bool   `json:"configurable" doc:"account_security cannot be changed: always immediate, also by e-mail"`
}

// NotificationPreferences are the caller's notification settings.
type NotificationPreferences struct {
	Locale        string                   `json:"locale,omitempty" enum:"en,de" doc:"Language of e-mails; absent: default_locale"`
	DefaultLocale string                   `json:"default_locale" enum:"en,de"`
	EmailEnabled  bool                     `json:"email_enabled" doc:"The instance sends e-mails"`
	HasEmail      bool                     `json:"has_email" doc:"The caller has an e-mail address"`
	Kinds         []NotificationPreference `json:"kinds" nullable:"false"`
}

func preferencesOut(p *notify.Preferences) NotificationPreferences {
	out := NotificationPreferences{
		Locale: p.Locale, DefaultLocale: p.DefaultLocale, EmailEnabled: p.EmailEnabled, HasEmail: p.HasEmail,
		Kinds: make([]NotificationPreference, 0, len(p.Kinds)),
	}
	for _, k := range p.Kinds {
		out.Kinds = append(out.Kinds, NotificationPreference{
			Kind: string(k.Kind), Delivery: string(k.Delivery), Email: k.Email, Default: k.Default,
			Configurable: k.Kind.Configurable(),
		})
	}
	return out
}

// PreferencesOutput returns the caller's notification settings.
type PreferencesOutput struct {
	Body NotificationPreferences
}

// PreferenceChange changes one kind; absent fields go back to the default.
type PreferenceChange struct {
	Kind     string  `json:"kind" enum:"mention,assigned,proposal_decided,proposal_waiting,held_waiting,sla_due_soon,sla_overdue,risk_acceptance_expiring,version_end_of_life,archived,version_archived,accounts_disabled_inactive,intel_problem"`
	Delivery *string `json:"delivery,omitempty" enum:"immediate,digest,off"`
	Email    *bool   `json:"email,omitempty"`
}

// SetPreferencesInput is the request of the set-notification-preferences operation.
type SetPreferencesInput struct {
	Body struct {
		Locale *string            `json:"locale,omitempty" enum:"en,de," doc:"Language of e-mails; empty: the instance default; absent: unchanged"`
		Kinds  []PreferenceChange `json:"kinds,omitempty" maxItems:"20" doc:"Kinds to change; others keep their setting"`
	}
}

// EmailDelivery is an e-mail sent or to be sent.
type EmailDelivery struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	Address   string `json:"address"`
	Subject   string `json:"subject"`
	Status    string `json:"status" enum:"pending,sent,failed,skipped"`
	Attempts  int    `json:"attempts"`
	LastError string `json:"last_error,omitempty" doc:"The mail server's answer of the last failed attempt"`
	// SkipReason is set for skipped deliveries.
	SkipReason string     `json:"skip_reason,omitempty" enum:"inactive,address_changed,no_access" doc:"skipped: why the e-mail was not sent: the person was disabled, their address changed, or they lost access to the product before an attempt"`
	CreatedAt  time.Time  `json:"created_at"`
	SentAt     *time.Time `json:"sent_at,omitempty"`
}

// ListDeliveriesInput is the request of the list-email-deliveries operation.
type ListDeliveriesInput struct {
	Status string `query:"status" enum:"pending,sent,failed,skipped" doc:"Only deliveries in this state"`
	Limit  int    `query:"limit" minimum:"1" maximum:"200" default:"50" doc:"Maximum number of items"`
	Cursor string `query:"cursor" maxLength:"1024" doc:"next_cursor of the previous page"`
}

// DeliveryListOutput is a page of e-mail deliveries.
type DeliveryListOutput struct {
	Body struct {
		EmailEnabled bool            `json:"email_enabled" doc:"The instance sends e-mails (email.smtp.host is set)"`
		Items        []EmailDelivery `json:"items" nullable:"false"`
		NextCursor   string          `json:"next_cursor,omitempty"`
	}
}

func notifyError(err error) error {
	var ve *notify.ValidationError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, notify.ErrNotPerson), errors.Is(err, authz.ErrForbidden):
		return huma.Error403Forbidden("You are not allowed to perform this action.")
	case errors.Is(err, authz.ErrUnauthenticated):
		return huma.Error401Unauthorized("Authentication required.")
	case errors.As(err, &ve):
		return huma.Error422UnprocessableEntity("Invalid input.", &huma.ErrorDetail{
			Message: ve.Reason, Location: "body." + ve.Field,
		})
	default:
		return err
	}
}

func registerNotifications(api huma.API, svc *notify.Service) {
	tags := []string{"Notifications"}

	huma.Register(api, huma.Operation{
		OperationID: "list-notifications",
		Method:      http.MethodGet,
		Path:        "/notifications",
		Summary:     "List my notifications",
		Description: "The caller's notifications, newest first, without those about products the caller can no longer see (finding.view). Kept for notifications.retention (90 days by default).",
		Tags:        tags,
		Security:    sessionOnlySecurity,
		Metadata:    sessionOnlyMetadata,
		Errors:      []int{http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListNotificationsInput) (*NotificationListOutput, error) {
		page, err := svc.List(ctx, notify.ListOptions{UnreadOnly: in.Unread, Limit: in.Limit, Cursor: in.Cursor})
		if err != nil {
			return nil, notifyError(err)
		}
		out := &NotificationListOutput{}
		out.Body.Items = make([]Notification, 0, len(page.Items))
		for i := range page.Items {
			out.Body.Items = append(out.Body.Items, notificationOut(&page.Items[i]))
		}
		out.Body.NextCursor = page.NextCursor
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "count-unread-notifications",
		Method:      http.MethodGet,
		Path:        "/notifications/unread-count",
		Summary:     "Count my unread notifications",
		Description: "The number of the caller's unread notifications that list-notifications returns.",
		Tags:        tags,
		Security:    sessionOnlySecurity,
		Metadata:    sessionOnlyMetadata,
	}, func(ctx context.Context, _ *struct{}) (*UnreadCountOutput, error) {
		n, err := svc.UnreadCount(ctx)
		if err != nil {
			return nil, notifyError(err)
		}
		out := &UnreadCountOutput{}
		out.Body.Count = n
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "mark-notifications-read",
		Method:       http.MethodPost,
		Path:         "/notifications/read",
		Summary:      "Mark notifications as read",
		Description:  "Marks the given notifications of the caller, or all of them, as read. IDs of other people's notifications change nothing.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyMetadata,
		Errors:       []int{http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *MarkReadInput) (*MarkReadOutput, error) {
		n, err := svc.MarkRead(ctx, in.Body.IDs, in.Body.All)
		if err != nil {
			return nil, notifyError(err)
		}
		out := &MarkReadOutput{}
		out.Body.Updated = n
		return out, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-notification-preferences",
		Method:      http.MethodGet,
		Path:        "/notifications/preferences",
		Summary:     "Get my notification settings",
		Description: "How the caller receives each kind of notification, and the language of e-mails.",
		Tags:        tags,
		Security:    sessionOnlySecurity,
		Metadata:    sessionOnlyMetadata,
	}, func(ctx context.Context, _ *struct{}) (*PreferencesOutput, error) {
		p, err := svc.Preferences(ctx)
		if err != nil {
			return nil, notifyError(err)
		}
		return &PreferencesOutput{Body: preferencesOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:  "set-notification-preferences",
		Method:       http.MethodPut,
		Path:         "/notifications/preferences",
		Summary:      "Change my notification settings",
		Description:  "Changes the listed kinds (absent fields go back to the default) and the language of e-mails.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Security:     sessionOnlySecurity,
		Metadata:     sessionOnlyMetadata,
		Errors:       []int{http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *SetPreferencesInput) (*PreferencesOutput, error) {
		change := notify.PreferencesInput{Locale: in.Body.Locale}
		for _, k := range in.Body.Kinds {
			pi := notify.PreferenceInput{Kind: notify.Kind(k.Kind), Email: k.Email}
			if k.Delivery != nil {
				d := notify.Delivery(*k.Delivery)
				pi.Delivery = &d
			}
			change.Kinds = append(change.Kinds, pi)
		}
		p, err := svc.SetPreferences(ctx, change)
		if err != nil {
			return nil, notifyError(err)
		}
		return &PreferencesOutput{Body: preferencesOut(&p)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-email-deliveries",
		Method:      http.MethodGet,
		Path:        "/email/deliveries",
		Summary:     "List e-mail deliveries",
		Description: "E-mails sent, waiting and failed, newest first, for instance administrators (user.manage in the global scope). Kept for notifications.delivery_retention.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden, http.StatusUnprocessableEntity},
	}, func(ctx context.Context, in *ListDeliveriesInput) (*DeliveryListOutput, error) {
		page, err := svc.Deliveries(ctx, notify.DeliveryListOptions{Status: in.Status, Limit: in.Limit, Cursor: in.Cursor})
		if err != nil {
			return nil, notifyError(err)
		}
		out := &DeliveryListOutput{}
		out.Body.EmailEnabled = svc.EmailEnabled()
		out.Body.Items = make([]EmailDelivery, 0, len(page.Items))
		for i := range page.Items {
			d := &page.Items[i]
			e := EmailDelivery{
				ID: d.ID, UserID: d.UserID, Username: d.Username, Address: d.Address, Subject: d.Subject,
				Status: d.Status, Attempts: d.Attempts, LastError: d.LastError, SkipReason: d.SkipReason, CreatedAt: d.CreatedAt,
			}
			if !d.SentAt.IsZero() {
				at := d.SentAt
				e.SentAt = &at
			}
			out.Body.Items = append(out.Body.Items, e)
		}
		out.Body.NextCursor = page.NextCursor
		return out, nil
	})
}
