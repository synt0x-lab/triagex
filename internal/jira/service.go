// Package jira connects TriageX to Jira: connections that an Instance
// Admin configures, product mappings to a Jira project, issues created from
// findings, and the synchronization that shows each issue's Jira status on its
// findings and tells Jira when TriageX sees the findings fixed.
//
// Every request to Jira goes through the hardened client of package outbound
// (SSRF protection). Issue creation, synchronization, comments and transitions run
// as jobs; only an administrator's connection test and the lists of projects and
// issue types that a product manager picks from are requested while the person
// waits.
//
// Jira's status is shown, never applied: whether a finding is fixed is decided by
// scans and triage decisions in TriageX.
package jira

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

// PurposeToken is the secrets purpose of a connection's token; the owner is the
// connection ID.
const PurposeToken secrets.Purpose = "jira_token"

// Errors.
var (
	// ErrNotFound: the object does not exist or the caller cannot see it.
	ErrNotFound = errors.New("jira: not found")
)

// ValidationError is invalid input.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string { return "jira: invalid " + e.Field + ": " + e.Reason }

// Conflict reasons.
const (
	ReasonNameTaken          = "name_taken"
	ReasonConnectionInUse    = "connection_in_use"
	ReasonConnectionDisabled = "connection_disabled"
	ReasonNotMapped          = "not_mapped"
	ReasonArchived           = "archived"
	ReasonAlreadyLinked      = "already_linked"
	ReasonTokenRequired      = "token_required"
)

// ConflictError is a conflict with the current state.
type ConflictError struct {
	Reason string
	// IssueKey names the existing issue of already_linked (empty while pending).
	IssueKey string
}

func (e *ConflictError) Error() string { return "jira: conflict: " + e.Reason }

// RemoteError is a failed request to Jira while a person waits, classified for
// them (Reason) without Jira's response or details of the network.
type RemoteError struct {
	Reason string
	// Fields Jira rejected (Reason rejected).
	Fields []string
	err    error
}

func (e *RemoteError) Error() string { return "jira: " + e.Reason + ": " + e.err.Error() }
func (e *RemoteError) Unwrap() error { return e.err }

// Remote error reasons.
const (
	RemoteRefused       = "refused_by_policy"
	RemoteDNS           = "dns"
	RemoteConnect       = "connect"
	RemoteTLS           = "tls"
	RemoteTimeout       = "timeout"
	RemoteRedirect      = "redirect"
	RemoteUnauthorized  = "unauthorized"
	RemoteForbidden     = "forbidden"
	RemoteNotFound      = "not_found"
	RemoteRateLimited   = "rate_limited"
	RemoteRejected      = "rejected"
	RemoteServerError   = "server_error"
	RemoteInvalid       = "invalid_response"
	RemoteInvalidURL    = "invalid_url"
	RemoteUnknownSecret = "token_unreadable"
)

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Secrets    *secrets.Ring
	HTTP       *outbound.Client
	Queue      *jobs.Queue
	Logger     *slog.Logger
	// PublicURL is the base of links from issues back to findings (empty: none).
	PublicURL string
	Now       func() time.Time
}

// Service is the Jira integration.
type Service struct {
	db        *sql.DB
	authz     authz.Authorizer
	ring      *secrets.Ring
	http      *outbound.Client
	queue     *jobs.Queue
	log       *slog.Logger
	audit     *audit.Recorder
	publicURL string
	now       func() time.Time
}

// NewService returns the Jira integration.
func NewService(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.HTTP == nil {
		o.HTTP = outbound.New(outbound.Config{})
	}
	now := func() time.Time { return o.Now().UTC().Truncate(time.Microsecond) }
	return &Service{
		db: o.DB, authz: o.Authorizer, ring: o.Secrets, http: o.HTTP, queue: o.Queue, log: o.Logger,
		audit: audit.NewRecorder(now), publicURL: strings.TrimRight(o.PublicURL, "/"), now: now,
	}
}

// caller returns the ID and username of the person making the request.
func caller(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return auth.Principal{}, authz.ErrUnauthenticated
	}
	return p, nil
}

// record writes an audit event on behalf of the caller in tx.
func (s *Service) record(ctx context.Context, tx *sql.Tx, action, targetType string, targetID int64, details map[string]any) error {
	var actorID int64
	actorName := "system"
	if p, ok := auth.PrincipalFrom(ctx); ok {
		actorID, actorName = p.UserID, p.Username
	}
	target := ""
	if targetID != 0 {
		target = strconv.FormatInt(targetID, 10)
	}
	return s.audit.Record(ctx, tx, audit.Event{
		Action: action, Outcome: audit.OutcomeSuccess, ActorUserID: actorID, ActorName: actorName,
		TargetType: targetType, TargetID: target, Details: details,
	})
}

// site returns the REST client of a connection.
func (s *Service) site(c *db.JiraConnection) (*site, error) {
	if s.ring == nil {
		return nil, secrets.ErrNoKeyRing
	}
	token, err := s.ring.Open(PurposeToken, c.ID, secrets.Sealed{KeyID: c.TokenKeyID, Data: c.TokenCiphertext})
	if err != nil {
		return nil, fmt.Errorf("jira: the token of connection %d: %w", c.ID, err)
	}
	return &site{http: s.http, baseURL: c.BaseUrl, kind: Kind(c.Kind), email: c.AccountEmail, token: string(token)}, nil
}

// classify returns the person-facing reason of a failed request to Jira.
func classify(err error) *RemoteError {
	var re *RemoteError
	if errors.As(err, &re) {
		return re
	}
	out := &RemoteError{Reason: RemoteInvalid, err: err}
	var rerr *remoteError
	if errors.As(err, &rerr) {
		out.Fields = rerr.fields
	}
	var oe *outbound.Error
	switch {
	case errors.Is(err, secrets.ErrUnknownKey), errors.Is(err, secrets.ErrDecrypt), errors.Is(err, secrets.ErrNoKeyRing):
		out.Reason = RemoteUnknownSecret
	case !errors.As(err, &oe):
	case oe.Kind == outbound.KindStatus:
		switch {
		case oe.Status == 401:
			out.Reason = RemoteUnauthorized
		case oe.Status == 403:
			out.Reason = RemoteForbidden
		case oe.Status == 404:
			out.Reason = RemoteNotFound
		case oe.Status == 429:
			out.Reason = RemoteRateLimited
		case oe.Status >= 500:
			out.Reason = RemoteServerError
		default:
			out.Reason = RemoteRejected
		}
	default:
		switch oe.Kind {
		case outbound.KindRefused:
			out.Reason = RemoteRefused
		case outbound.KindDNS:
			out.Reason = RemoteDNS
		case outbound.KindConnect:
			out.Reason = RemoteConnect
		case outbound.KindTLS:
			out.Reason = RemoteTLS
		case outbound.KindTimeout:
			out.Reason = RemoteTimeout
		case outbound.KindRedirect:
			out.Reason = RemoteRedirect
		case outbound.KindInvalidURL:
			out.Reason = RemoteInvalidURL
		}
	}
	return out
}

// remoteMessages describe the remote error reasons for administrators, in the
// connection's and the issue's last error.
var remoteMessages = map[string]string{
	RemoteRefused:       "the address is refused by the outbound policy (integrations.allowed_networks)",
	RemoteDNS:           "the host name does not resolve",
	RemoteConnect:       "the connection failed",
	RemoteTLS:           "the TLS handshake or the certificate failed",
	RemoteTimeout:       "Jira did not answer in time",
	RemoteRedirect:      "Jira answered with a redirect, which is not followed; check the URL",
	RemoteUnauthorized:  "Jira rejected the credentials",
	RemoteForbidden:     "the account lacks a Jira permission",
	RemoteNotFound:      "Jira does not find the object",
	RemoteRateLimited:   "Jira's rate limit was reached",
	RemoteRejected:      "Jira rejected the request",
	RemoteServerError:   "Jira answered with a server error",
	RemoteInvalid:       "Jira's answer was not understood",
	RemoteInvalidURL:    "the URL is not allowed",
	RemoteUnknownSecret: "the token cannot be decrypted with the secrets key ring; enter it again",
}

// describe is the stored text of a failure: the reason's message and the fields Jira
// rejected.
func describe(err error) string {
	re := classify(err)
	msg := remoteMessages[re.Reason]
	if msg == "" {
		msg = re.Reason
	}
	if len(re.Fields) > 0 {
		msg += " (fields: " + strings.Join(re.Fields, ", ") + ")"
	}
	return clip(msg, 500)
}

func nullID(id int64) sql.NullInt64 { return sql.NullInt64{Int64: id, Valid: id != 0} }

func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }

func timeOf(t sql.NullTime) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time
}
