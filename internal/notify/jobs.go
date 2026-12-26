package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/notify/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// Job kinds.
const (
	// JobEmail sends one e-mail delivery.
	JobEmail = "notify.email"
	// JobDigest sends the daily digests after the digest hour (hourly).
	JobDigest = "notify.digest"
	// JobDeadlines announces approaching and passed deadlines (hourly).
	JobDeadlines = "notify.deadlines"
	// JobCleanup removes old notifications and deliveries (daily).
	JobCleanup = "notify.cleanup"
)

// emailAttempts: with the runner's backoff, a few hours of a mail server outage.
const emailAttempts = 10

// Deadline windows.
const (
	// deadlineLookback: findings that became overdue this long ago are still announced.
	deadlineLookback = 7 * 24 * time.Hour
	// maxWarningDays is the largest warning period of an SLA policy.
	maxWarningDays = 90
	// riskExpiryNotice: risk acceptances that expire within it are announced.
	riskExpiryNotice = 7 * 24 * time.Hour
	deadlineBatch    = 500
	cleanupBatch     = 1000
	digestUsersBatch = 200
)

// JobHandlers returns the handlers of the notification jobs.
func (s *Service) JobHandlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobEmail:     {Run: s.sendEmail, Failed: s.emailFailed},
		JobDigest:    {Run: func(ctx context.Context, _ jobs.Job) error { return s.RunDigest(ctx) }},
		JobDeadlines: {Run: func(ctx context.Context, _ jobs.Job) error { return s.RunDeadlines(ctx) }},
		JobCleanup:   {Run: func(ctx context.Context, _ jobs.Job) error { return s.Cleanup(ctx) }},
	}
}

// emailPayload is the payload of JobEmail.
type emailPayload struct {
	DeliveryID int64 `json:"delivery_id"`
}

// queueEmail renders m for to, stores the delivery and enqueues its job in tx.
func (s *Service) queueEmail(ctx context.Context, tx *sql.Tx, to *person, m *message, now time.Time) error {
	subject, body := s.render.render(m, to.name())
	id, err := db.New(tx).InsertEmailDelivery(ctx, db.InsertEmailDeliveryParams{
		UserID: to.ID, Kind: string(m.Kind), ProductID: sql.NullInt64{Int64: m.ProductID, Valid: m.ProductID != 0},
		Address: to.Email, Subject: subject, Body: body, CreatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("notify: storing an e-mail: %w", err)
	}
	if _, err := s.queue.Enqueue(ctx, tx, JobEmail, emailPayload{DeliveryID: id}, jobs.EnqueueOptions{MaxAttempts: emailAttempts}); err != nil {
		return fmt.Errorf("notify: queueing an e-mail: %w", err)
	}
	return nil
}

// Reasons why a delivery is skipped instead of sent.
const (
	SkipInactive       = "inactive"
	SkipAddressChanged = "address_changed"
	SkipNoAccess       = "no_access"
)

// sendEmail sends one delivery. Before every attempt it checks the recipient again
// (recheck): a delivery whose recipient fails is skipped, not sent and not retried. A
// failed attempt is recorded and retried.
func (s *Service) sendEmail(ctx context.Context, job jobs.Job) error {
	var p emailPayload
	if err := job.Decode(&p); err != nil {
		return err
	}
	q := db.New(s.db)
	d, err := q.GetDeliveryForSending(ctx, p.DeliveryID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // removed by retention
	}
	if err != nil {
		return fmt.Errorf("notify: reading e-mail delivery %d: %w", p.DeliveryID, err)
	}
	if d.Status != "pending" {
		return nil
	}
	reason, err := s.recheck(ctx, q, &d)
	if err != nil {
		return err
	}
	if reason != "" {
		if _, err := q.MarkDeliverySkipped(ctx, db.MarkDeliverySkippedParams{SkipReason: reason, ID: d.ID}); err != nil {
			return fmt.Errorf("notify: skipping e-mail delivery %d: %w", d.ID, err)
		}
		s.log.InfoContext(ctx, "e-mail not sent: the recipient no longer qualifies",
			slog.Int64("delivery", d.ID), slog.String("reason", reason))
		return nil
	}
	if s.mailer == nil {
		return jobs.Permanent(errors.New("e-mail is not configured (email.smtp.host)"))
	}
	if err := s.mailer.Send(ctx, d.Address, d.Subject, d.Body); err != nil {
		if mErr := q.MarkDeliveryAttempt(ctx, db.MarkDeliveryAttemptParams{LastError: errorText(err), ID: d.ID}); mErr != nil {
			s.log.WarnContext(ctx, "recording an e-mail attempt failed", slog.Any("error", mErr))
		}
		return err
	}
	if err := q.MarkDeliverySent(ctx, db.MarkDeliverySentParams{SentAt: sql.NullTime{Time: s.now(), Valid: true}, ID: d.ID}); err != nil {
		// The message is out; a retry would send it twice, so only log.
		s.log.WarnContext(ctx, "recording a sent e-mail failed", slog.Int64("delivery", d.ID), slog.Any("error", err))
	}
	return nil
}

// recheck asks again, right before an attempt, what the fan-out asked when it wrote
// the delivery, which may have been hours ago while the mail server failed: is the
// person still active, is the stored address still theirs, and do they still hold
// the kind's permission on the product's current team (products move between teams)?
// It returns the reason to skip the delivery, or "" to send it. Account notifications
// and digests (no product) need the person checks only; the digest's items were
// checked when it was built.
func (s *Service) recheck(ctx context.Context, q *db.Queries, d *db.GetDeliveryForSendingRow) (string, error) {
	p, err := loadPerson(ctx, q, d.UserID)
	if err != nil {
		return "", err
	}
	if p == nil || !p.Active {
		return SkipInactive, nil
	}
	if !strings.EqualFold(p.Email, d.Address) {
		return SkipAddressChanged, nil
	}
	kind := Kind(d.Kind)
	perm := kind.permission()
	if kind == KindAccountsDisabled || kind == KindIntelProblem || (kind == KindArchived && !d.ProductID.Valid) {
		as, err := s.assignments.AssignmentsOf(ctx, d.UserID)
		if err != nil {
			return "", fmt.Errorf("notify: reading the roles of user %d: %w", d.UserID, err)
		}
		if !s.allowed(as, kind, perm, authz.Global) {
			return SkipNoAccess, nil
		}
		return "", nil
	}
	if !d.ProductID.Valid || perm == "" {
		return "", nil
	}
	if !d.ProductTeamID.Valid {
		return SkipNoAccess, nil
	}
	as, err := s.assignments.AssignmentsOf(ctx, d.UserID)
	if err != nil {
		return "", fmt.Errorf("notify: reading the roles of user %d: %w", d.UserID, err)
	}
	if !s.allowed(as, kind, perm, authz.Product(d.ProductTeamID.Int64, d.ProductID.Int64)) {
		return SkipNoAccess, nil
	}
	return "", nil
}

// emailFailed marks a delivery failed when its job gives up.
func (s *Service) emailFailed(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
	var p emailPayload
	if err := json.Unmarshal(job.Payload, &p); err != nil {
		return nil //nolint:nilerr // A payload that does not decode has no delivery to mark.
	}
	s.log.WarnContext(ctx, "e-mail delivery failed", slog.Int64("delivery", p.DeliveryID), slog.Any("error", cause))
	return db.New(tx).MarkDeliveryFailed(ctx, db.MarkDeliveryFailedParams{LastError: errorText(cause), ID: p.DeliveryID})
}

// errorText is an error message that fits email_deliveries.last_error.
func errorText(err error) string {
	s := err.Error()
	if utf8.RuneCountInString(s) > 2000 {
		s = string([]rune(s)[:2000])
	}
	return s
}

// digestCutoff returns the latest digest time at or before now: items first counted
// before it are due.
func (s *Service) digestCutoff(now time.Time) time.Time {
	cut := time.Date(now.Year(), now.Month(), now.Day(), s.cfg.DigestHour, 0, 0, 0, time.UTC)
	if now.Before(cut) {
		cut = cut.AddDate(0, 0, -1)
	}
	return cut
}

// RunDigest sends the due digests, one transaction per person.
func (s *Service) RunDigest(ctx context.Context) error {
	cutoff := s.digestCutoff(s.now())
	sent := 0
	for {
		users, err := db.New(s.db).ListDigestRecipients(ctx, db.ListDigestRecipientsParams{FirstAt: cutoff, Limit: digestUsersBatch})
		if err != nil {
			return fmt.Errorf("notify: listing digest recipients: %w", err)
		}
		for _, uid := range users {
			n, err := s.digestUser(ctx, uid, cutoff)
			if err != nil {
				return err
			}
			sent += n
		}
		if len(users) < digestUsersBatch {
			break
		}
	}
	if sent > 0 && s.queue != nil {
		s.queue.Notify()
	}
	return nil
}

// digestUser turns a person's due digest items into one notification per product
// they can still see and one e-mail, and returns the number of e-mails queued.
func (s *Service) digestUser(ctx context.Context, userID int64, cutoff time.Time) (int, error) {
	emails := 0
	err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		items, err := q.LockDigestItems(ctx, db.LockDigestItemsParams{UserID: userID, FirstAt: cutoff})
		if err != nil {
			return fmt.Errorf("notify: reading digest items: %w", err)
		}
		if len(items) == 0 {
			return nil
		}
		p, err := loadPerson(ctx, q, userID)
		if err != nil {
			return err
		}
		if p != nil && p.Active {
			as, err := s.assignments.AssignmentsOf(ctx, userID)
			if err != nil {
				return fmt.Errorf("notify: reading the roles of user %d: %w", userID, err)
			}
			now := s.now()
			var mailed []digestProduct
			for _, prod := range groupDigest(items) {
				if !authz.Allows(as, authz.FindingView, authz.Product(prod.teamID, prod.ProductID)) {
					continue
				}
				total := 0
				for _, n := range prod.Items {
					total += n
				}
				params, err := json.Marshal(Params{Product: clean(prod.Product, maxName), Items: prod.Items})
				if err != nil {
					return fmt.Errorf("notify: encoding digest: %w", err)
				}
				if err := q.InsertNotification(ctx, db.InsertNotificationParams{
					UserID: userID, Kind: string(KindDigest), ProductID: sql.NullInt64{Int64: prod.ProductID, Valid: true},
					Count: int32(min(total, 1_000_000)), Params: params, CreatedAt: now,
				}); err != nil {
					return fmt.Errorf("notify: writing a digest notification: %w", err)
				}
				if len(prod.emailItems) > 0 {
					mailed = append(mailed, digestProduct{ProductID: prod.ProductID, Product: clean(prod.Product, maxName), Items: prod.emailItems})
				}
			}
			if len(mailed) > 0 && s.mailer != nil && p.Email != "" {
				if err := s.queueEmail(ctx, tx, p, &message{Kind: KindDigest, Locale: s.locale(p), Digest: mailed}, now); err != nil {
					return err
				}
				emails++
			}
		}
		if err := q.DeleteDigestItems(ctx, db.DeleteDigestItemsParams{UserID: userID, FirstAt: cutoff}); err != nil {
			return fmt.Errorf("notify: deleting digest items: %w", err)
		}
		return nil
	})
	return emails, err
}

// digestGroup is one product of a person's digest.
type digestGroup struct {
	digestProduct
	teamID     int64
	emailItems map[Kind]int
}

// groupDigest groups digest items (ordered by product) per product.
func groupDigest(items []db.LockDigestItemsRow) []*digestGroup {
	var out []*digestGroup
	for _, it := range items {
		if len(out) == 0 || out[len(out)-1].ProductID != it.ProductID {
			out = append(out, &digestGroup{
				digestProduct: digestProduct{ProductID: it.ProductID, Product: it.ProductName, Items: map[Kind]int{}},
				teamID:        it.TeamID, emailItems: map[Kind]int{},
			})
		}
		g := out[len(out)-1]
		g.Items[Kind(it.Kind)] += int(it.Count)
		if it.Email {
			g.emailItems[Kind(it.Kind)] += int(it.Count)
		}
	}
	return out
}

// RunDeadlines announces findings that became due soon or overdue and risk
// acceptances that expire soon, each once per due date.
func (s *Service) RunDeadlines(ctx context.Context) error {
	now := s.now()
	if err := s.dueFindings(ctx, now); err != nil {
		return err
	}
	if err := s.expiringAcceptances(ctx, now); err != nil {
		return err
	}
	for {
		n, err := db.New(s.db).DeleteOldMarks(ctx, db.DeleteOldMarksParams{DueAt: now.Add(-deadlineLookback - 24*time.Hour), Limit: cleanupBatch})
		if err != nil {
			return fmt.Errorf("notify: deleting old deadline marks: %w", err)
		}
		if n < cleanupBatch {
			return nil
		}
	}
}

// deadlineRecipients are the Team Owners and Security Champions, who hear about
// deadlines of findings without an assignee.
var deadlineRecipients = []string{string(authz.RoleTeamOwner), string(authz.RoleSecurityChampion)}

func (s *Service) dueFindings(ctx context.Context, now time.Time) error {
	from := now.Add(-deadlineLookback)
	to := now.AddDate(0, 0, maxWarningDays+1)
	afterDue, afterID := from.Add(-time.Microsecond), int64(0)
	cache := newFanoutCache()
	for {
		rows, err := db.New(s.db).ListDueFindings(ctx, db.ListDueFindingsParams{
			DueFrom: nullTime(from), DueTo: nullTime(to), AfterDue: nullTime(afterDue), AfterID: afterID, Now: nullTime(now), Limit: deadlineBatch,
		})
		if err != nil {
			return fmt.Errorf("notify: reading due findings: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		last := rows[len(rows)-1]
		afterDue, afterID = last.SlaDueAt.Time, last.ID
		if err := s.announceDue(ctx, rows, now, cache); err != nil {
			return err
		}
		if len(rows) < deadlineBatch {
			return nil
		}
	}
}

// announceDue announces the due findings of one page that were not announced for
// their due date yet, and marks them. The query returns only such findings; the
// checks are repeated here so that the rule stays readable in one place.
func (s *Service) announceDue(ctx context.Context, rows []db.ListDueFindingsRow, now time.Time, cache *fanoutCache) error {
	return database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		f := s.newFanoutWith(tx, cache)
		marks := make([]db.UpsertMarkParams, 0, len(rows))
		for i := range rows {
			r := &rows[i]
			due := r.SlaDueAt.Time
			kind, mark := KindSLADueSoon, r.DueSoonMark
			switch {
			case !now.Before(due):
				kind, mark = KindSLAOverdue, r.OverdueMark
			case !now.AddDate(0, 0, int(r.SlaWarningDays)).After(due):
				continue // on track
			}
			if mark.Valid && mark.Time.Equal(due) {
				continue
			}
			marks = append(marks, db.UpsertMarkParams{FindingID: r.ID, Kind: string(kind), DueAt: due})
			var users []int64
			if r.AssigneeID.Valid {
				users = []int64{r.AssigneeID.Int64}
			}
			if err := f.deadline(ctx, kind, r.ID, r.ProductID, users, deadlineRecipients); err != nil {
				return err
			}
		}
		if err := upsertMarks(ctx, tx, marks); err != nil {
			return err
		}
		return f.flush(ctx)
	})
}

// upsertMarks records the announced deadlines of one page in one statement, as
// UpsertMark does row by row (a statement per finding cost a third of the
// first run at 5 million findings). Only IDs, kinds and times are bound.
func upsertMarks(ctx context.Context, tx *sql.Tx, marks []db.UpsertMarkParams) error {
	if len(marks) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("INSERT INTO notification_marks (finding_id, kind, due_at) VALUES ")
	args := make([]any, 0, 3*len(marks))
	for i, m := range marks {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("(?, ?, ?)")
		args = append(args, m.FindingID, m.Kind, m.DueAt)
	}
	b.WriteString(" AS new ON DUPLICATE KEY UPDATE due_at = new.due_at")
	if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("notify: marking deadlines: %w", err)
	}
	return nil
}

// riskRecipients are the Team Owners, who hear about expiring risk acceptances.
var riskRecipients = []string{string(authz.RoleTeamOwner)}

func (s *Service) expiringAcceptances(ctx context.Context, now time.Time) error {
	afterID := int64(0)
	cache := newFanoutCache()
	for {
		rows, err := db.New(s.db).ListExpiringAcceptances(ctx, db.ListExpiringAcceptancesParams{
			Now: nullTime(now), ExpiresUntil: nullTime(now.Add(riskExpiryNotice)), AfterID: afterID, Limit: deadlineBatch,
		})
		if err != nil {
			return fmt.Errorf("notify: reading expiring risk acceptances: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		afterID = rows[len(rows)-1].ID
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			f := s.newFanoutWith(tx, cache)
			seen := map[int64]bool{}
			for _, r := range rows {
				expires := r.ExpiresAt.Time
				if seen[r.FindingID] || (r.Mark.Valid && r.Mark.Time.Equal(expires)) {
					continue
				}
				seen[r.FindingID] = true
				if err := f.q.UpsertMark(ctx, db.UpsertMarkParams{FindingID: r.FindingID, Kind: string(KindRiskExpiring), DueAt: expires}); err != nil {
					return fmt.Errorf("notify: marking a risk acceptance: %w", err)
				}
				users := []int64{r.DecidedBy}
				if r.ApprovedBy.Valid {
					users = append(users, r.ApprovedBy.Int64)
				}
				if err := f.deadline(ctx, KindRiskExpiring, r.FindingID, r.ProductID, users, riskRecipients); err != nil {
					return err
				}
			}
			return f.flush(ctx)
		})
		if err != nil {
			return err
		}
		if len(rows) < deadlineBatch {
			return nil
		}
	}
}

// deadline delivers a deadline of one finding to users, or, when none of them is
// an active person who can see it, to the holders of fallback roles on its product.
// Deliveries are counted per person, product and kind.
func (f *fanout) deadline(ctx context.Context, kind Kind, findingID, productID int64, users []int64, fallback []string) error {
	sub, ok := f.products[productID]
	if !ok {
		var err error
		if sub, err = f.product(ctx, productID, 0); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		f.products[productID] = sub
	}
	sub.findingID = findingID
	reached := false
	for _, uid := range users {
		ok, err := f.reaches(ctx, uid, sub.res)
		if err != nil {
			return err
		}
		if ok {
			reached = true
			if err := f.add(ctx, uid, kind, sub, groupKey{user: uid, product: productID, kind: kind}); err != nil {
				return err
			}
		}
	}
	if reached && kind != KindRiskExpiring {
		return nil
	}
	ids, err := f.fallbackHolders(ctx, sub.res, fallback)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if err := f.add(ctx, uid, kind, sub, groupKey{user: uid, product: productID, kind: kind}); err != nil {
			return err
		}
	}
	return nil
}

// fallbackHolders returns the holders of the fallback roles on a product, read once
// per batch (a query per unassigned finding cost half of the first run at
// 5 million findings).
func (f *fanout) fallbackHolders(ctx context.Context, res authz.Resource, roles []string) ([]int64, error) {
	key := holdersKey{product: res.ProductID, roles: strings.Join(roles, ",")}
	if ids, ok := f.roleHolders[key]; ok {
		return ids, nil
	}
	ids, err := f.q.ListRoleHolders(ctx, db.ListRoleHoldersParams{
		Roles:     roles,
		TeamID:    sql.NullInt64{Int64: res.TeamID, Valid: true},
		ProductID: sql.NullInt64{Int64: res.ProductID, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("notify: listing recipients: %w", err)
	}
	f.roleHolders[key] = ids
	return ids, nil
}

// reaches reports whether a notification about res would reach the person.
func (f *fanout) reaches(ctx context.Context, userID int64, res authz.Resource) (bool, error) {
	p, err := f.person(ctx, userID)
	if err != nil || p == nil || !p.Active {
		return false, err
	}
	as, err := f.assignmentsOf(ctx, userID)
	if err != nil {
		return false, err
	}
	return authz.Allows(as, authz.FindingView, res), nil
}

// Cleanup removes notifications and e-mail deliveries after their retention.
func (s *Service) Cleanup(ctx context.Context) error {
	now := s.now()
	q := db.New(s.db)
	for {
		n, err := q.DeleteOldNotifications(ctx, db.DeleteOldNotificationsParams{CreatedAt: now.Add(-s.cfg.Retention), Limit: cleanupBatch})
		if err != nil {
			return fmt.Errorf("notify: deleting old notifications: %w", err)
		}
		if n < cleanupBatch {
			break
		}
	}
	for {
		n, err := q.DeleteOldDeliveries(ctx, db.DeleteOldDeliveriesParams{CreatedAt: now.Add(-s.cfg.DeliveryRetention), Limit: cleanupBatch})
		if err != nil {
			return fmt.Errorf("notify: deleting old e-mail deliveries: %w", err)
		}
		if n < cleanupBatch {
			return nil
		}
	}
}

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: true} }
