package notify

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
)

// Config are the instance settings of notifications.
type Config struct {
	// PublicURL is the address of the UI, the base of links in e-mails (server.public_url).
	PublicURL string
	// MinimalEmail sends only the event and a link (notifications.email_content: minimal).
	MinimalEmail bool
	// EmailHourlyLimit bounds the immediate e-mails per person and hour; further ones
	// go to the digest.
	EmailHourlyLimit int
	// DigestHour is the hour (UTC) after which the daily digest is sent.
	DigestHour int
	// DefaultLocale is the language of e-mails to people who have not chosen one.
	DefaultLocale string
	// Retention of notifications and of e-mail deliveries.
	Retention         time.Duration
	DeliveryRetention time.Duration
}

// Reviewers answers who may approve a proposal under its product's approval policy;
// the finding service implements it.
type Reviewers interface {
	// ProposalReviewers returns, of the candidates (people with their role
	// assignments), those who may approve or reject the pending proposal; none when
	// it is no longer pending.
	ProposalReviewers(ctx context.Context, proposalID int64, candidates map[int64][]authz.Assignment) ([]int64, error)
}

// Service delivers and reads notifications.
type Service struct {
	db          *sql.DB
	authz       authz.Authorizer
	assignments authz.AssignmentSource
	reviewers   Reviewers
	queue       *jobs.Queue
	// mailer is nil when e-mail is not configured.
	mailer Mailer
	cfg    Config
	render renderer
	log    *slog.Logger
	now    func() time.Time
}

// Options configure a Service.
type Options struct {
	DB          *sql.DB
	Authorizer  authz.Authorizer
	Assignments authz.AssignmentSource
	Reviewers   Reviewers
	Queue       *jobs.Queue
	// Mailer is nil when e-mail is off: only in-app notifications are written.
	Mailer Mailer
	Config Config
	Logger *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Defaults of Config.
const (
	defaultEmailHourlyLimit  = 20
	defaultRetention         = 90 * 24 * time.Hour
	defaultDeliveryRetention = 30 * 24 * time.Hour
)

// NewService returns a notification service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	cfg := opts.Config
	if cfg.EmailHourlyLimit <= 0 {
		cfg.EmailHourlyLimit = defaultEmailHourlyLimit
	}
	if cfg.Retention <= 0 {
		cfg.Retention = defaultRetention
	}
	if cfg.DeliveryRetention <= 0 {
		cfg.DeliveryRetention = defaultDeliveryRetention
	}
	if cfg.DefaultLocale == "" {
		cfg.DefaultLocale = LocaleEnglish
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{
		db: opts.DB, authz: opts.Authorizer, assignments: opts.Assignments, reviewers: opts.Reviewers,
		queue: opts.Queue, mailer: opts.Mailer, cfg: cfg, log: log,
		render: renderer{publicURL: trimSlash(cfg.PublicURL), minimal: cfg.MinimalEmail},
		now:    func() time.Time { return now().UTC().Truncate(time.Microsecond) },
	}
}

func trimSlash(s string) string {
	return strings.TrimRight(s, "/")
}

// EmailEnabled reports whether e-mails are sent.
func (s *Service) EmailEnabled() bool { return s.mailer != nil }
