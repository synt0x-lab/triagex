package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/notify/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/pagination"
)

// ErrNotPerson is returned to service accounts: notifications are for people.
var ErrNotPerson = errors.New("notify: notifications are for people only")

// ValidationError reports an invalid input value.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "notify: invalid " + e.Field + ": " + e.Reason }

// Notification is an in-app notification of the reader.
type Notification struct {
	ID        int64
	Kind      Kind
	ProductID int64
	FindingID int64
	Count     int
	Params    Params
	CreatedAt time.Time
	Read      bool
}

// ListOptions page the reader's notifications.
type ListOptions struct {
	UnreadOnly bool
	Limit      int
	Cursor     string
}

// cursorKey is the keyset of the list: newest first by ID.
type cursorKey struct {
	ID int64 `json:"i"`
}

// reader returns the caller, who must be a person.
func reader(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return auth.Principal{}, authz.ErrUnauthenticated
	}
	if p.ServiceAccount {
		return auth.Principal{}, ErrNotPerson
	}
	return p, nil
}

// visibility returns the reader's finding.view scope as query arguments.
func (s *Service) visibility(ctx context.Context) (all int64, teams, products []int64, err error) {
	f, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil {
		return 0, nil, nil, err
	}
	if f.All {
		all = 1
	}
	return all, f.TeamIDs, f.ProductIDs, nil
}

// List returns the caller's notifications newest first, without those about
// products the caller can no longer see.
func (s *Service) List(ctx context.Context, opts ListOptions) (pagination.Page[Notification], error) {
	p, err := reader(ctx)
	if err != nil {
		return pagination.Page[Notification]{}, err
	}
	after := cursorKey{ID: math.MaxInt64}
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[Notification]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	all, teams, products, err := s.visibility(ctx)
	if err != nil {
		return pagination.Page[Notification]{}, err
	}
	limit := pagination.Limit(opts.Limit)
	rows, err := db.New(s.db).ListNotifications(ctx, db.ListNotificationsParams{
		UserID: p.UserID, AllVisible: all, TeamIds: teams, ProductIds: products,
		UnreadOnly: flag(opts.UnreadOnly), BeforeID: after.ID, Limit: int32(limit + 1), //nolint:gosec // G115: bounded by pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[Notification]{}, fmt.Errorf("notify: listing notifications: %w", err)
	}
	return pagination.Build(rows, limit, toNotification, func(r db.ListNotificationsRow) any { return cursorKey{ID: r.ID} }), nil
}

func toNotification(r db.ListNotificationsRow) Notification {
	n := Notification{
		ID: r.ID, Kind: Kind(r.Kind), ProductID: r.ProductID.Int64, FindingID: r.FindingID.Int64,
		Count: int(r.Count), CreatedAt: r.CreatedAt, Read: r.ReadAt.Valid,
	}
	// Written by the dispatcher; a row that does not decode shows without values.
	_ = json.Unmarshal(r.Params, &n.Params)
	return n
}

func flag(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// UnreadCount returns the number of the caller's unread notifications.
func (s *Service) UnreadCount(ctx context.Context) (int, error) {
	p, err := reader(ctx)
	if err != nil {
		return 0, err
	}
	all, teams, products, err := s.visibility(ctx)
	if err != nil {
		return 0, err
	}
	n, err := db.New(s.db).CountUnread(ctx, db.CountUnreadParams{UserID: p.UserID, AllVisible: all, TeamIds: teams, ProductIds: products})
	if err != nil {
		return 0, fmt.Errorf("notify: counting notifications: %w", err)
	}
	return int(n), nil
}

// maxMarkRead bounds the IDs of one MarkRead.
const maxMarkRead = 200

// MarkRead marks the caller's notifications with the given IDs, or all of them, as
// read and returns how many changed. IDs of other people's notifications are ignored.
func (s *Service) MarkRead(ctx context.Context, ids []int64, all bool) (int, error) {
	p, err := reader(ctx)
	if err != nil {
		return 0, err
	}
	q := db.New(s.db)
	now := s.now()
	var n int64
	switch {
	case all:
		n, err = q.MarkAllRead(ctx, db.MarkAllReadParams{ReadAt: sql.NullTime{Time: now, Valid: true}, UserID: p.UserID})
	case len(ids) == 0:
		return 0, &ValidationError{Field: "ids", Reason: "must name notifications, or set all"}
	case len(ids) > maxMarkRead:
		return 0, &ValidationError{Field: "ids", Reason: fmt.Sprintf("must not have more than %d items", maxMarkRead)}
	default:
		n, err = q.MarkRead(ctx, db.MarkReadParams{ReadAt: sql.NullTime{Time: now, Valid: true}, UserID: p.UserID, Ids: ids})
	}
	if err != nil {
		return 0, fmt.Errorf("notify: marking notifications read: %w", err)
	}
	return int(n), nil
}

// Preferences are a person's notification settings.
type Preferences struct {
	// Locale is the language of e-mails; empty: the instance default.
	Locale string
	// DefaultLocale is the instance default.
	DefaultLocale string
	// Email reports whether the instance sends e-mails, and whether the person has an
	// address.
	EmailEnabled bool
	HasEmail     bool
	Kinds        []Preference
}

// Preferences returns the caller's preferences.
func (s *Service) Preferences(ctx context.Context) (Preferences, error) {
	p, err := reader(ctx)
	if err != nil {
		return Preferences{}, err
	}
	return s.preferencesOf(ctx, db.New(s.db), p.UserID)
}

func (s *Service) preferencesOf(ctx context.Context, q *db.Queries, userID int64) (Preferences, error) {
	person, err := loadPerson(ctx, q, userID)
	if err != nil {
		return Preferences{}, err
	}
	if person == nil {
		return Preferences{}, ErrNotPerson
	}
	prefs, err := loadPreferences(ctx, q, userID)
	if err != nil {
		return Preferences{}, err
	}
	out := Preferences{
		Locale: person.Locale, DefaultLocale: s.cfg.DefaultLocale,
		EmailEnabled: s.mailer != nil, HasEmail: person.Email != "",
	}
	for _, k := range Kinds {
		out.Kinds = append(out.Kinds, prefs[k])
	}
	return out, nil
}

// PreferenceInput changes one kind; nil fields go back to the default.
type PreferenceInput struct {
	Kind     Kind
	Delivery *Delivery
	Email    *bool
}

// PreferencesInput changes the caller's preferences. Kinds that are not listed keep
// their setting; Locale nil keeps the language, "" resets it to the default.
type PreferencesInput struct {
	Locale *string
	Kinds  []PreferenceInput
}

// SetPreferences changes the caller's preferences and returns them.
func (s *Service) SetPreferences(ctx context.Context, in PreferencesInput) (Preferences, error) {
	p, err := reader(ctx)
	if err != nil {
		return Preferences{}, err
	}
	if in.Locale != nil && *in.Locale != "" && !slices.Contains(Locales, *in.Locale) {
		return Preferences{}, &ValidationError{Field: "locale", Reason: "must be one of en, de"}
	}
	seen := map[Kind]bool{}
	for _, k := range in.Kinds {
		switch {
		case !k.Kind.Configurable():
			return Preferences{}, &ValidationError{Field: "kinds", Reason: fmt.Sprintf("%q cannot be configured", k.Kind)}
		case seen[k.Kind]:
			return Preferences{}, &ValidationError{Field: "kinds", Reason: fmt.Sprintf("%q is listed twice", k.Kind)}
		case k.Delivery != nil && !k.Delivery.Valid():
			return Preferences{}, &ValidationError{Field: "delivery", Reason: "must be one of immediate, digest, off"}
		}
		seen[k.Kind] = true
	}
	var out Preferences
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		if in.Locale != nil {
			if err := q.SetLocale(ctx, db.SetLocaleParams{Locale: sql.NullString{String: *in.Locale, Valid: *in.Locale != ""}, ID: p.UserID}); err != nil {
				return fmt.Errorf("notify: setting the language: %w", err)
			}
		}
		for _, k := range in.Kinds {
			arg := db.UpsertPreferenceParams{UserID: p.UserID, Kind: string(k.Kind)}
			if k.Delivery != nil {
				arg.Delivery = sql.NullString{String: string(*k.Delivery), Valid: true}
			}
			if k.Email != nil {
				arg.Email = sql.NullBool{Bool: *k.Email, Valid: true}
			}
			if err := q.UpsertPreference(ctx, arg); err != nil {
				return fmt.Errorf("notify: saving preferences: %w", err)
			}
		}
		out, err = s.preferencesOf(ctx, q, p.UserID)
		return err
	})
	return out, err
}

// EmailDelivery is an e-mail delivery, as administrators see it.
type EmailDelivery struct {
	ID        int64
	UserID    int64
	Username  string
	Address   string
	Subject   string
	Status    string
	Attempts  int
	LastError string
	// SkipReason says why a skipped delivery was not sent (SkipInactive, ...).
	SkipReason string
	CreatedAt  time.Time
	SentAt     time.Time
}

// DeliveryStatuses are the states of a delivery.
var DeliveryStatuses = []string{"pending", "sent", "failed", "skipped"}

// DeliveryListOptions page the e-mail deliveries.
type DeliveryListOptions struct {
	Status string
	Limit  int
	Cursor string
}

// Deliveries returns the e-mail deliveries newest first (user.manage in the global
// scope: instance administrators).
func (s *Service) Deliveries(ctx context.Context, opts DeliveryListOptions) (pagination.Page[EmailDelivery], error) {
	if err := s.authz.Authorize(ctx, authz.UserManage, authz.Global); err != nil {
		return pagination.Page[EmailDelivery]{}, err
	}
	if opts.Status != "" && !slices.Contains(DeliveryStatuses, opts.Status) {
		return pagination.Page[EmailDelivery]{}, &ValidationError{Field: "status", Reason: "must be one of pending, sent, failed, skipped"}
	}
	after := cursorKey{ID: math.MaxInt64}
	if _, err := pagination.Decode(opts.Cursor, &after); err != nil {
		return pagination.Page[EmailDelivery]{}, &ValidationError{Field: "cursor", Reason: "is not a cursor returned by this list"}
	}
	limit := pagination.Limit(opts.Limit)
	rows, err := db.New(s.db).ListDeliveries(ctx, db.ListDeliveriesParams{
		Status: opts.Status, BeforeID: after.ID, Limit: int32(limit + 1), //nolint:gosec // G115: bounded by pagination.MaxLimit.
	})
	if err != nil {
		return pagination.Page[EmailDelivery]{}, fmt.Errorf("notify: listing e-mail deliveries: %w", err)
	}
	return pagination.Build(rows, limit, func(r db.ListDeliveriesRow) EmailDelivery {
		return EmailDelivery{
			ID: r.ID, UserID: r.UserID, Username: r.Username, Address: r.Address, Subject: r.Subject,
			Status: r.Status, Attempts: int(r.Attempts), LastError: r.LastError, SkipReason: r.SkipReason,
			CreatedAt: r.CreatedAt, SentAt: r.SentAt.Time,
		}
	}, func(r db.ListDeliveriesRow) any { return cursorKey{ID: r.ID} }), nil
}

// SendTest sends a test e-mail to address now, without the job queue (the CLI).
func (s *Service) SendTest(ctx context.Context, address string) error {
	if s.mailer == nil {
		return errors.New("e-mail is not configured: set email.smtp.host")
	}
	return s.mailer.Send(ctx, address, "[TriageX] Test e-mail",
		"This is a test e-mail from TriageX. E-mail notifications are configured correctly.\n")
}
