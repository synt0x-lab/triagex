package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/notify/db"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// Dispatcher timing: the outbox is polled every dispatchInterval and up to
// dispatchBatch events are delivered per transaction.
const (
	dispatchInterval = 2 * time.Second
	dispatchBatch    = 200
	// maxMentions bounds the people notified by one comment.
	maxMentions = 20
)

// Finding events of the outbox (finding history types, see package finding).
const (
	eventCommentAdded       = "comment_added"
	eventAssigneeChanged    = "assignee_changed"
	eventProposalCreated    = "proposal_created"
	eventProposalApproved   = "proposal_approved"
	eventProposalRejected   = "proposal_rejected"
	eventProposalSuperseded = "proposal_superseded"
)

// Run delivers outbox events until ctx is canceled. Every server instance runs it;
// instances skip each other's claimed events.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(dispatchInterval)
	defer ticker.Stop()
	for {
		for {
			n, err := s.Dispatch(ctx)
			if err != nil {
				if ctx.Err() == nil {
					s.log.WarnContext(ctx, "delivering notifications failed", slog.Any("error", err))
				}
				break
			}
			if n < dispatchBatch {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Dispatch delivers one batch of outbox events and returns how many it took.
func (s *Service) Dispatch(ctx context.Context) (int, error) {
	n, emails := 0, 0
	err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		rows, err := q.ClaimOutbox(ctx, dispatchBatch)
		if err != nil {
			return fmt.Errorf("notify: claiming outbox events: %w", err)
		}
		n = len(rows)
		if n == 0 {
			return nil
		}
		f := s.newFanout(tx)
		ids := make([]int64, 0, len(rows))
		for i := range rows {
			ids = append(ids, rows[i].ID)
			if err := f.event(ctx, &rows[i]); err != nil {
				return err
			}
		}
		if err := f.flush(ctx); err != nil {
			return err
		}
		emails = f.emails
		if err := q.DeleteOutbox(ctx, ids); err != nil {
			return fmt.Errorf("notify: deleting outbox events: %w", err)
		}
		return nil
	})
	if err == nil && emails > 0 && s.queue != nil {
		s.queue.Notify()
	}
	return n, err
}

// fanout collects the deliveries of one batch of events.
type fanout struct {
	s   *Service
	tx  *sql.Tx
	q   *db.Queries
	now time.Time
	*fanoutCache
	// sentEmails counts the e-mails of the hourly limit, read in this transaction.
	sentEmails map[int64]int
	// Deliveries grouped by key, in order of arrival.
	groups map[groupKey]*delivery
	order  []groupKey
	// approvals already handled (an approval can write several history events).
	decided map[int64]bool
	emails  int
}

// fanoutCache holds what a fan-out reads about people, products and roles: for one
// dispatcher batch, or for a whole deadline run, whose pages are transactions of their
// own (a cache per page re-read the products and their fallback recipients
// for every page, which kept pages open for over a second at 5 million findings). A
// deadline run lasts about a minute; a role changed meanwhile is seen by the next run,
// like a role changed during a dispatcher batch.
type fanoutCache struct {
	people      map[int64]*person
	products    map[int64]subject
	assignments map[int64][]authz.Assignment
	prefs       map[int64]map[Kind]Preference
	roleHolders map[holdersKey][]int64
}

func newFanoutCache() *fanoutCache {
	return &fanoutCache{
		people: map[int64]*person{}, products: map[int64]subject{}, assignments: map[int64][]authz.Assignment{},
		prefs: map[int64]map[Kind]Preference{}, roleHolders: map[holdersKey][]int64{},
	}
}

// holdersKey caches the holders of roles on a product.
type holdersKey struct {
	product int64
	roles   string
}

// person is a recipient or actor.
type person struct {
	ID          int64
	Username    string
	DisplayName string
	Email       string
	Locale      string
	Active      bool
}

func (p *person) name() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return p.Username
}

// groupKey groups events of bulk actions into one notification; events that are
// never grouped carry their outbox ID.
type groupKey struct {
	user, product, actor, event int64
	kind                        Kind
}

// delivery is one notification for one person.
type delivery struct {
	user      *person
	kind      Kind
	mode      Delivery
	email     bool
	productID int64
	findingID int64
	count     int
	params    Params
}

func (s *Service) newFanout(tx *sql.Tx) *fanout { return s.newFanoutWith(tx, newFanoutCache()) }

// newFanoutWith returns a fan-out in tx that shares cache with others.
func (s *Service) newFanoutWith(tx *sql.Tx, cache *fanoutCache) *fanout {
	return &fanout{
		s: s, tx: tx, q: db.New(tx), now: s.now(), fanoutCache: cache, sentEmails: map[int64]int{},
		groups: map[groupKey]*delivery{}, decided: map[int64]bool{},
	}
}

// subject is what a notification is about.
type subject struct {
	findingID int64
	res       authz.Resource
	params    Params
	// count is the number of things the event stands for (0 means 1): versions of a
	// version_archived event.
	count int
}

// event resolves the recipients of one outbox event. Events whose subject no longer
// exists are skipped; database errors fail the batch, which is retried.
func (f *fanout) event(ctx context.Context, r *db.NotificationOutbox) error {
	var details map[string]any
	if err := json.Unmarshal(r.Details, &details); err != nil {
		f.s.log.WarnContext(ctx, "skipping a notification event with invalid details", slog.Int64("id", r.ID), slog.String("event", r.Event))
		return nil //nolint:nilerr // A broken event is skipped, not retried forever.
	}
	err := f.dispatch(ctx, r, details)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

func (f *fanout) dispatch(ctx context.Context, r *db.NotificationOutbox, details map[string]any) error {
	actor := r.ActorID.Int64
	switch r.Event {
	case eventCommentAdded:
		return f.mentions(ctx, r.FindingID.Int64, id(details, "comment_id"))
	case eventAssigneeChanged:
		sub, err := f.finding(ctx, r.FindingID.Int64, actor)
		if err != nil {
			return err
		}
		return f.add(ctx, r.UserID.Int64, KindAssigned, sub,
			groupKey{user: r.UserID.Int64, product: sub.res.ProductID, actor: actor, kind: KindAssigned})
	case eventProposalCreated:
		return f.proposalWaiting(ctx, id(details, "proposal_id"))
	case eventProposalApproved, eventProposalRejected, eventProposalSuperseded:
		return f.proposalDecided(ctx, r, id(details, "proposal_id"))
	case outbox.EventScanHeld:
		return f.held(ctx, r, details)
	case outbox.EventVersionEndOfLife:
		return f.endOfLife(ctx, r, details)
	case outbox.EventVersionArchived:
		return f.versionArchived(ctx, r, details)
	case outbox.EventArchived:
		return f.archived(ctx, r, details)
	case outbox.EventAccountsDisabledInactive:
		return f.accountsDisabled(ctx, details)
	case outbox.EventIntelProblem:
		return f.intelProblem(ctx, r.ID, details)
	case outbox.EventAccountSecurity:
		action, _ := details["action"].(string)
		sub := subject{params: Params{Action: action}}
		if actor != 0 && actor != r.UserID.Int64 {
			if p, err := f.person(ctx, actor); err != nil {
				return err
			} else if p != nil {
				sub.params.Actor = clean(p.name(), maxName)
			}
		}
		return f.add(ctx, r.UserID.Int64, KindAccountSecurity, sub, groupKey{event: r.ID})
	default:
		f.s.log.WarnContext(ctx, "skipping an unknown notification event", slog.Int64("id", r.ID), slog.String("event", r.Event))
		return nil
	}
}

// id returns an ID of decoded event details.
func id(details map[string]any, key string) int64 {
	if v, ok := details[key].(float64); ok {
		return int64(v)
	}
	return 0
}

// finding reads a finding subject with the actor's name.
func (f *fanout) finding(ctx context.Context, findingID, actorID int64) (subject, error) {
	row, err := f.q.GetFindingSubject(ctx, findingID)
	if err != nil {
		return subject{}, readErr(err, "finding")
	}
	sub := subject{
		findingID: row.ID,
		res:       authz.Product(row.TeamID, row.ProductID),
		params: Params{
			Title: clean(row.Title, maxTitle), Severity: row.EffectiveSeverity, Product: clean(row.ProductName, maxName),
		},
	}
	if err := f.setActor(ctx, &sub, actorID); err != nil {
		return subject{}, err
	}
	return sub, nil
}

// product reads a product subject with the actor's name.
func (f *fanout) product(ctx context.Context, productID, actorID int64) (subject, error) {
	row, err := f.q.GetProductSubject(ctx, productID)
	if err != nil {
		return subject{}, readErr(err, "product")
	}
	sub := subject{res: authz.Product(row.TeamID, row.ID), params: Params{Product: clean(row.Name, maxName)}}
	if err := f.setActor(ctx, &sub, actorID); err != nil {
		return subject{}, err
	}
	return sub, nil
}

func (f *fanout) setActor(ctx context.Context, sub *subject, actorID int64) error {
	if actorID == 0 {
		return nil
	}
	p, err := f.person(ctx, actorID)
	if err != nil {
		return err
	}
	if p != nil {
		sub.params.Actor = clean(p.name(), maxName)
	}
	return nil
}

// readErr keeps sql.ErrNoRows (the subject is gone; the event is skipped).
func readErr(err error, what string) error {
	if errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return fmt.Errorf("notify: reading the %s of an event: %w", what, err)
}

// mentionPattern finds @username (user.usernamePattern) at the start of the text
// or after a character that cannot be part of an e-mail address or a name.
var mentionPattern = regexp.MustCompile(`(?:^|[^a-zA-Z0-9._@-])@([a-z0-9][a-z0-9._-]{1,63})`)

// mentionedUsernames returns the distinct usernames mentioned in body, at most limit.
func mentionedUsernames(body string, limit int) []string {
	var out []string
	for _, m := range mentionPattern.FindAllStringSubmatch(body, -1) {
		name := m[1]
		// A sentence may end right after the name: "ask @alice."
		for len(name) > 2 && (name[len(name)-1] == '.' || name[len(name)-1] == '-' || name[len(name)-1] == '_') {
			name = name[:len(name)-1]
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
		if len(out) == limit {
			break
		}
	}
	return out
}

// mentions notifies the people named in a new comment who can see the finding; the
// actor is the comment's author.
func (f *fanout) mentions(ctx context.Context, findingID, commentID int64) error {
	c, err := f.q.GetCommentSubject(ctx, commentID)
	if err != nil {
		return readErr(err, "comment")
	}
	if c.DeletedAt.Valid || c.FindingID != findingID {
		return nil
	}
	names := mentionedUsernames(c.Body, maxMentions)
	if len(names) == 0 {
		return nil
	}
	sub, err := f.finding(ctx, findingID, c.AuthorID)
	if err != nil {
		return err
	}
	sub.params.CommentID = commentID
	people, err := f.q.ListPeopleByUsername(ctx, names)
	if err != nil {
		return fmt.Errorf("notify: reading mentioned people: %w", err)
	}
	for _, p := range people {
		if p.ID == c.AuthorID {
			continue
		}
		if err := f.add(ctx, p.ID, KindMention, sub, groupKey{user: p.ID, event: commentID, kind: KindMention}); err != nil {
			return err
		}
	}
	return nil
}

// rolesWith returns the roles of people that hold one of perms.
func rolesWith(perms ...authz.Permission) []string {
	var out []string
	for _, r := range authz.Roles {
		if r.Machine() {
			continue
		}
		for _, p := range perms {
			if r.Has(p) {
				out = append(out, string(r))
				break
			}
		}
	}
	return out
}

// holders returns the active people holding one of perms in a scope covering res
// (global only for the zero resource).
func (f *fanout) holders(ctx context.Context, res authz.Resource, perms ...authz.Permission) ([]int64, error) {
	ids, err := f.q.ListRoleHolders(ctx, db.ListRoleHoldersParams{
		Roles:     rolesWith(perms...),
		TeamID:    sql.NullInt64{Int64: res.TeamID, Valid: res.TeamID != 0},
		ProductID: sql.NullInt64{Int64: res.ProductID, Valid: res.ProductID != 0},
	})
	if err != nil {
		return nil, fmt.Errorf("notify: listing recipients: %w", err)
	}
	return ids, nil
}

// proposalWaiting notifies the people who may approve a new proposal.
func (f *fanout) proposalWaiting(ctx context.Context, proposalID int64) error {
	p, err := f.q.GetProposalSubject(ctx, proposalID)
	if err != nil {
		return readErr(err, "proposal")
	}
	if p.Status != "pending" || f.s.reviewers == nil {
		return nil
	}
	sub, err := f.finding(ctx, p.FindingID, p.ProposedBy)
	if err != nil {
		return err
	}
	sub.params.ProposalID = proposalID
	ids, err := f.holders(ctx, sub.res, authz.FindingTriage, authz.FindingTriageApprove)
	if err != nil {
		return err
	}
	candidates := make(map[int64][]authz.Assignment, len(ids))
	for _, uid := range ids {
		if uid == p.ProposedBy {
			continue
		}
		as, err := f.assignmentsOf(ctx, uid)
		if err != nil {
			return err
		}
		candidates[uid] = as
	}
	reviewers, err := f.s.reviewers.ProposalReviewers(ctx, proposalID, candidates)
	if err != nil {
		return fmt.Errorf("notify: reviewers of proposal %d: %w", proposalID, err)
	}
	for _, uid := range reviewers {
		key := groupKey{user: uid, product: sub.res.ProductID, actor: p.ProposedBy, kind: KindProposalWaiting}
		if err := f.add(ctx, uid, KindProposalWaiting, sub, key); err != nil {
			return err
		}
	}
	return nil
}

// proposalDecided notifies the proposer of an approval, rejection or supersession.
func (f *fanout) proposalDecided(ctx context.Context, r *db.NotificationOutbox, proposalID int64) error {
	if f.decided[proposalID] {
		return nil
	}
	f.decided[proposalID] = true
	p, err := f.q.GetProposalSubject(ctx, proposalID)
	if err != nil {
		return readErr(err, "proposal")
	}
	actor := r.ActorID.Int64
	if p.ProposedBy == actor {
		return nil
	}
	sub, err := f.finding(ctx, p.FindingID, actor)
	if err != nil {
		return err
	}
	sub.params.ProposalID = proposalID
	switch r.Event {
	case eventProposalApproved:
		sub.params.Outcome = "approved"
	case eventProposalRejected:
		sub.params.Outcome = "rejected"
	default:
		sub.params.Outcome = "superseded"
	}
	return f.add(ctx, p.ProposedBy, KindProposalDecided, sub, groupKey{user: p.ProposedBy, event: r.ID})
}

// held notifies the people who can confirm the held mitigations of a scan, except
// its uploader.
func (f *fanout) held(ctx context.Context, r *db.NotificationOutbox, details map[string]any) error {
	sub, err := f.product(ctx, r.ProductID.Int64, 0)
	if err != nil {
		return err
	}
	sub.params.ScanID = id(details, "scan_id")
	sub.params.Held = int(id(details, "held"))
	ids, err := f.holders(ctx, sub.res, authz.FindingTriage, authz.FindingTriageApprove)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if uid == r.UserID.Int64 {
			continue
		}
		if err := f.add(ctx, uid, KindHeldWaiting, sub, groupKey{user: uid, event: r.ID}); err != nil {
			return err
		}
	}
	return nil
}

// endOfLife notifies the Security Leads (sla_policy.manage in the global scope) of a
// version set to end of life.
func (f *fanout) endOfLife(ctx context.Context, r *db.NotificationOutbox, details map[string]any) error {
	sub, err := f.product(ctx, r.ProductID.Int64, r.ActorID.Int64)
	if err != nil {
		return err
	}
	v, err := f.q.GetVersionSubject(ctx, id(details, "version_id"))
	if err != nil {
		return readErr(err, "version")
	}
	sub.params.Version, sub.params.VersionID, sub.params.Asset = clean(v.Name, maxName), v.ID, clean(v.AssetName, maxName)
	ids, err := f.holders(ctx, authz.Global, authz.SLAPolicyManage)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if uid == r.ActorID.Int64 {
			continue
		}
		if err := f.add(ctx, uid, KindVersionEOL, sub, groupKey{user: uid, event: r.ID}); err != nil {
			return err
		}
	}
	return nil
}

// versionArchived tells the Security Leads, like an end-of-life change, that the
// archiving job archived versions of a product with open findings. The
// events of one product are grouped per person, so one run becomes one notification.
func (f *fanout) versionArchived(ctx context.Context, r *db.NotificationOutbox, details map[string]any) error {
	sub, err := f.product(ctx, r.ProductID.Int64, 0)
	if err != nil {
		return err
	}
	sub.count = int(min(max(id(details, "versions"), 1), 1_000_000))
	sub.params.Open = int(min(max(id(details, "open"), 0), 100_000_000))
	if sub.count == 1 {
		v, err := f.q.GetVersionSubject(ctx, id(details, "version_id"))
		switch {
		case err == nil:
			sub.params.Version, sub.params.VersionID, sub.params.Asset = clean(v.Name, maxName), v.ID, clean(v.AssetName, maxName)
		case !errors.Is(err, sql.ErrNoRows):
			return readErr(err, "version")
		}
	}
	ids, err := f.holders(ctx, authz.Global, authz.SLAPolicyManage)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if err := f.add(ctx, uid, KindVersionArchived, sub,
			groupKey{user: uid, product: sub.res.ProductID, kind: KindVersionArchived}); err != nil {
			return err
		}
	}
	return nil
}

// archived tells the Security Leads, like an end-of-life change, that a person archived
// an asset, product or team whose findings counted until then.
func (f *fanout) archived(ctx context.Context, r *db.NotificationOutbox, details map[string]any) error {
	sub := subject{res: authz.Global}
	var err error
	if r.ProductID.Valid {
		sub, err = f.product(ctx, r.ProductID.Int64, r.ActorID.Int64)
	} else {
		err = f.setActor(ctx, &sub, r.ActorID.Int64)
	}
	if err != nil {
		return err
	}
	sub.params.Object = "product"
	if assetID := id(details, "asset_id"); assetID != 0 {
		a, err := f.q.GetAssetSubject(ctx, assetID)
		if err != nil {
			return readErr(err, "asset")
		}
		sub.params.Object, sub.params.Asset, sub.params.AssetID = "asset", clean(a.Name, maxName), a.ID
	} else if teamID := id(details, "team_id"); teamID != 0 {
		t, err := f.q.GetTeamSubject(ctx, teamID)
		if err != nil {
			return readErr(err, "team")
		}
		sub.params.Object, sub.params.Team, sub.params.TeamID = "team", clean(t.Name, maxName), t.ID
	}
	sub.params.Open = int(min(max(id(details, "findings"), 0), 100_000_000))
	sub.params.Overdue = int(min(max(id(details, "overdue"), 0), 100_000_000))
	ids, err := f.holders(ctx, authz.Global, authz.SLAPolicyManage)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if uid == r.ActorID.Int64 {
			continue
		}
		if err := f.add(ctx, uid, KindArchived, sub, groupKey{user: uid, event: r.ID}); err != nil {
			return err
		}
	}
	return nil
}

// accountsDisabled tells the Security Leads and the instance administrators that
// people were disabled for SSO inactivity; the events of a run are grouped
// per person.
func (f *fanout) accountsDisabled(ctx context.Context, details map[string]any) error {
	sub := subject{
		res:    authz.Global,
		count:  int(min(max(id(details, "accounts"), 1), 1_000_000)),
		params: Params{Days: int(min(max(id(details, "days"), 0), 100_000))},
	}
	ids, err := f.holders(ctx, authz.Global, authz.SLAPolicyManage, authz.UserManage)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		if err := f.add(ctx, uid, KindAccountsDisabled, sub, groupKey{user: uid, kind: KindAccountsDisabled}); err != nil {
			return err
		}
	}
	return nil
}

// intelProblem tells the instance administrators that vulnerability intelligence is
// stale or cannot be downloaded. The details are enumerations, checked here.
func (f *fanout) intelProblem(ctx context.Context, event int64, details map[string]any) error {
	kind, _ := details["kind"].(string)
	problem, _ := details["problem"].(string)
	if (kind != "kev" && kind != "epss") || (problem != "stale" && problem != "download_failing") {
		f.s.log.WarnContext(ctx, "skipping an intelligence notification with unknown details")
		return nil
	}
	sub := subject{
		res:    authz.Global,
		params: Params{Intel: kind, Problem: problem, Days: int(min(max(id(details, "days"), 0), 100_000))},
	}
	ids, err := f.holders(ctx, authz.Global, authz.SettingsManage)
	if err != nil {
		return err
	}
	for _, uid := range ids {
		// One notification per problem: each names its kind and age.
		if err := f.add(ctx, uid, KindIntelProblem, sub, groupKey{user: uid, event: event, kind: KindIntelProblem}); err != nil {
			return err
		}
	}
	return nil
}

// add delivers a notification of kind about sub to the person userID if they are
// active and hold the kind's permission on the subject's product (none for account
// notifications), grouped by key.
func (f *fanout) add(ctx context.Context, userID int64, kind Kind, sub subject, key groupKey) error {
	if userID == 0 {
		return nil
	}
	perm := kind.permission()
	p, err := f.person(ctx, userID)
	if err != nil || p == nil || !p.Active {
		return err
	}
	var as []authz.Assignment
	if perm != "" {
		if as, err = f.assignmentsOf(ctx, userID); err != nil {
			return err
		}
		if !f.s.allowed(as, kind, perm, sub.res) {
			return nil
		}
	}
	pref, err := f.preference(ctx, userID, kind)
	if err != nil {
		return err
	}
	mode := pref.Delivery
	if mode == DeliveryAuto {
		mode = autoDelivery(as, perm, sub.res)
	}
	if mode == DeliveryOff {
		return nil
	}
	key.kind = kind
	weight := max(sub.count, 1)
	if d, ok := f.groups[key]; ok {
		d.count += weight
		d.params.Open += sub.params.Open
		return nil
	}
	f.groups[key] = &delivery{
		user: p, kind: kind, mode: mode, email: pref.Email,
		productID: sub.res.ProductID, findingID: sub.findingID, count: weight, params: sub.params,
	}
	f.order = append(f.order, key)
	return nil
}

// allowed reports whether assignments let a person see a notification of kind about
// res. Held mitigations need finding.triage or finding.triage.approve.
func (s *Service) allowed(as []authz.Assignment, kind Kind, perm authz.Permission, res authz.Resource) bool {
	switch kind {
	case KindHeldWaiting:
		return authz.Allows(as, authz.FindingTriage, res) || authz.Allows(as, authz.FindingTriageApprove, res)
	case KindAccountsDisabled:
		return authz.Allows(as, authz.UserManage, authz.Global) || authz.Allows(as, authz.SLAPolicyManage, authz.Global)
	case KindIntelProblem:
		return authz.Allows(as, authz.SettingsManage, authz.Global)
	}
	return authz.Allows(as, perm, res)
}

// autoDelivery is immediate when a role scoped to the product's team or the product
// itself lets the person act on it, digest when only a global role does:
// immediate notifications about every product would flood that person.
func autoDelivery(as []authz.Assignment, perm authz.Permission, res authz.Resource) Delivery {
	var scoped []authz.Assignment
	for _, a := range as {
		if a.Scope.Type != authz.ScopeGlobal {
			scoped = append(scoped, a)
		}
	}
	for _, p := range []authz.Permission{authz.FindingTriage, authz.FindingTriageApprove, perm} {
		if p != "" && authz.Allows(scoped, p, res) {
			return DeliveryImmediate
		}
	}
	return DeliveryDigest
}

// flush writes the collected deliveries.
func (f *fanout) flush(ctx context.Context) error {
	for _, key := range f.order {
		d := f.groups[key]
		if err := f.deliver(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

// deliver writes one delivery: an in-app notification and an e-mail now, or a digest
// item.
func (f *fanout) deliver(ctx context.Context, d *delivery) error {
	canEmail := f.s.mailer != nil && d.user.Email != ""
	if d.mode == DeliveryDigest && d.productID != 0 {
		return f.upsertDigest(ctx, d, canEmail && d.email)
	}
	params, err := json.Marshal(d.params)
	if err != nil {
		return fmt.Errorf("notify: encoding notification: %w", err)
	}
	if err := f.q.InsertNotification(ctx, db.InsertNotificationParams{
		UserID: d.user.ID, Kind: string(d.kind),
		ProductID: sql.NullInt64{Int64: d.productID, Valid: d.productID != 0},
		FindingID: sql.NullInt64{Int64: d.findingID, Valid: d.findingID != 0},
		Count:     int32(min(d.count, 1_000_000)), //nolint:gosec // G115: bounded.
		Params:    params, CreatedAt: f.now,
	}); err != nil {
		return fmt.Errorf("notify: writing a notification: %w", err)
	}
	// Account security e-mails cannot be turned off and are not limited.
	security := d.kind == KindAccountSecurity
	if !canEmail || (!d.email && !security) {
		return nil
	}
	if !security && d.productID != 0 {
		limited, err := f.overLimit(ctx, d.user.ID)
		if err != nil {
			return err
		}
		if limited {
			// The in-app notification is written; the e-mail waits for the digest.
			return f.upsertDigest(ctx, d, true)
		}
	}
	return f.email(ctx, d.user, &message{
		Kind: d.kind, Locale: f.s.locale(d.user), Count: d.count, FindingID: d.findingID,
		ProductID: d.productID, Params: d.params,
	})
}

// overLimit reports whether the person has had the hourly limit of immediate e-mails.
func (f *fanout) overLimit(ctx context.Context, userID int64) (bool, error) {
	n, ok := f.sentEmails[userID]
	if !ok {
		c, err := f.q.CountRecentEmails(ctx, db.CountRecentEmailsParams{UserID: userID, CreatedAt: f.now.Add(-time.Hour)})
		if err != nil {
			return false, fmt.Errorf("notify: counting e-mails: %w", err)
		}
		n = int(c)
	}
	f.sentEmails[userID] = n
	return n >= f.s.cfg.EmailHourlyLimit, nil
}

// upsertDigest counts a delivery for the person's next digest.
func (f *fanout) upsertDigest(ctx context.Context, d *delivery, email bool) error {
	if err := f.q.UpsertDigestItem(ctx, db.UpsertDigestItemParams{
		UserID: d.user.ID, ProductID: d.productID, Kind: string(d.kind),
		Count: int32(min(d.count, 1_000_000)), Email: email, FirstAt: f.now, //nolint:gosec // G115: bounded.
	}); err != nil {
		return fmt.Errorf("notify: writing a digest item: %w", err)
	}
	return nil
}

// email renders and queues one e-mail.
func (f *fanout) email(ctx context.Context, to *person, m *message) error {
	if err := f.s.queueEmail(ctx, f.tx, to, m, f.now); err != nil {
		return err
	}
	f.sentEmails[to.ID]++
	f.emails++
	return nil
}

// person returns an active or inactive person, nil if the user does not exist or is
// a service account.
func (f *fanout) person(ctx context.Context, userID int64) (*person, error) {
	if p, ok := f.people[userID]; ok {
		return p, nil
	}
	p, err := loadPerson(ctx, f.q, userID)
	if err != nil {
		return nil, err
	}
	f.people[userID] = p
	return p, nil
}

func loadPerson(ctx context.Context, q *db.Queries, userID int64) (*person, error) {
	row, err := q.GetPerson(ctx, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("notify: reading user %d: %w", userID, err)
	}
	if row.Kind != "human" {
		return nil, nil
	}
	return &person{
		ID: row.ID, Username: row.Username, DisplayName: row.DisplayName,
		Email: row.Email.String, Locale: row.Locale.String, Active: !row.DisabledAt.Valid,
	}, nil
}

func (f *fanout) assignmentsOf(ctx context.Context, userID int64) ([]authz.Assignment, error) {
	if as, ok := f.assignments[userID]; ok {
		return as, nil
	}
	as, err := f.s.assignments.AssignmentsOf(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("notify: reading the roles of user %d: %w", userID, err)
	}
	f.assignments[userID] = as
	return as, nil
}

func (f *fanout) preference(ctx context.Context, userID int64, kind Kind) (Preference, error) {
	prefs, ok := f.prefs[userID]
	if !ok {
		var err error
		if prefs, err = loadPreferences(ctx, f.q, userID); err != nil {
			return Preference{}, err
		}
		f.prefs[userID] = prefs
	}
	return prefs[kind], nil
}

// loadPreferences returns the preferences of a person for every kind.
func loadPreferences(ctx context.Context, q *db.Queries, userID int64) (map[Kind]Preference, error) {
	rows, err := q.ListPreferences(ctx, []int64{userID})
	if err != nil {
		return nil, fmt.Errorf("notify: reading preferences: %w", err)
	}
	out := make(map[Kind]Preference, len(Kinds))
	for _, k := range Kinds {
		out[k] = DefaultPreference(k)
	}
	for _, r := range rows {
		k := Kind(r.Kind)
		if !k.Configurable() {
			continue
		}
		p := out[k]
		if r.Delivery.Valid && Delivery(r.Delivery.String).Valid() {
			p.Delivery, p.Default = Delivery(r.Delivery.String), false
		}
		if r.Email.Valid {
			p.Email, p.Default = r.Email.Bool, false
		}
		out[k] = p
	}
	return out, nil
}

// locale is the language of a person's e-mails.
func (s *Service) locale(p *person) string {
	if slices.Contains(Locales, p.Locale) {
		return p.Locale
	}
	return s.cfg.DefaultLocale
}
