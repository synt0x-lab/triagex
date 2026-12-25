package jira

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

// maxToken bounds API tokens and personal access tokens (Atlassian's are about 200
// characters).
const maxToken = 1024

// Connection is a Jira site configured by an Instance Admin. The token is never
// part of it.
type Connection struct {
	ID                  int64
	Name                string
	BaseURL             string
	Kind                Kind
	AccountEmail        string
	IncludeDescriptions bool
	Enabled             bool
	// AccountName is the display name of the account at the last successful test.
	AccountName string
	LastSyncAt  time.Time
	LastError   string
	LastErrorAt time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func connectionOf(c *db.JiraConnection) Connection {
	return Connection{
		ID: c.ID, Name: c.Name, BaseURL: c.BaseUrl, Kind: Kind(c.Kind), AccountEmail: c.AccountEmail,
		IncludeDescriptions: c.IncludeDescriptions, Enabled: c.Enabled, AccountName: c.AccountName,
		LastSyncAt: timeOf(c.LastSyncAt), LastError: c.LastError, LastErrorAt: timeOf(c.LastErrorAt),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

// ConnectionInput creates or changes a connection.
type ConnectionInput struct {
	Name    string
	BaseURL string
	Kind    Kind
	// AccountEmail is required for Cloud, empty for Data Center.
	AccountEmail string
	// Token is the API token (Cloud) or personal access token (Data Center).
	// Required on create, and on update when the URL, kind or e-mail address
	// changes; empty on update keeps the stored one.
	Token               string
	IncludeDescriptions bool
	Enabled             bool
}

// normalize validates in and returns it normalized.
func (s *Service) normalize(in ConnectionInput) (ConnectionInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 100 || strings.ContainsFunc(in.Name, isControl) {
		return in, &ValidationError{Field: "name", Reason: "must be 1-100 characters without control characters"}
	}
	if !in.Kind.Valid() {
		return in, &ValidationError{Field: "kind", Reason: "must be cloud or data_center"}
	}
	in.BaseURL = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	if len(in.BaseURL) > 500 {
		return in, &ValidationError{Field: "base_url", Reason: "must be at most 500 characters"}
	}
	u, err := s.http.ValidateURL(in.BaseURL)
	if err != nil {
		return in, &ValidationError{Field: "base_url", Reason: "must be an https URL without credentials, query or fragment"}
	}
	in.BaseURL = u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
	in.AccountEmail = strings.TrimSpace(in.AccountEmail)
	switch in.Kind {
	case KindCloud:
		a, err := mail.ParseAddress(in.AccountEmail)
		if err != nil || a.Address != in.AccountEmail || len(in.AccountEmail) > 254 {
			return in, &ValidationError{Field: "account_email", Reason: "must be the e-mail address of the Jira Cloud account"}
		}
	default:
		if in.AccountEmail != "" {
			return in, &ValidationError{Field: "account_email", Reason: "is only used for Jira Cloud"}
		}
	}
	in.Token = strings.TrimSpace(in.Token)
	if len(in.Token) > maxToken || strings.ContainsFunc(in.Token, isControl) || strings.ContainsRune(in.Token, ' ') {
		return in, &ValidationError{Field: "token", Reason: fmt.Sprintf("must be at most %d characters without spaces", maxToken)}
	}
	return in, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// ListConnections returns the connections (integration.manage, global).
func (s *Service) ListConnections(ctx context.Context) ([]Connection, error) {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return nil, err
	}
	rows, err := db.New(s.db).ListConnections(ctx)
	if err != nil {
		return nil, fmt.Errorf("jira: listing connections: %w", err)
	}
	out := make([]Connection, 0, len(rows))
	for i := range rows {
		out = append(out, connectionOf(&rows[i]))
	}
	return out, nil
}

// Connection returns a connection (integration.manage, global).
func (s *Service) Connection(ctx context.Context, id int64) (Connection, error) {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return Connection{}, err
	}
	c, err := db.New(s.db).GetConnection(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, fmt.Errorf("jira: reading connection %d: %w", id, err)
	}
	return connectionOf(&c), nil
}

// CreateConnection adds a connection (integration.manage, global; audited). The
// token is encrypted with the secrets key ring.
func (s *Service) CreateConnection(ctx context.Context, in ConnectionInput) (Connection, error) {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return Connection{}, err
	}
	in, err := s.normalize(in)
	if err != nil {
		return Connection{}, err
	}
	if in.Token == "" {
		return Connection{}, &ValidationError{Field: "token", Reason: "is required"}
	}
	if s.ring == nil {
		return Connection{}, secrets.ErrNoKeyRing
	}
	p, err := caller(ctx)
	if err != nil {
		return Connection{}, err
	}
	var id int64
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		now := s.now()
		// The ciphertext is bound to the connection ID, which exists only after the
		// insert: insert with a placeholder, then seal.
		id, err = q.InsertConnection(ctx, db.InsertConnectionParams{
			Name: in.Name, BaseUrl: in.BaseURL, Kind: string(in.Kind), AccountEmail: in.AccountEmail,
			TokenKeyID: "", TokenCiphertext: []byte{}, IncludeDescriptions: in.IncludeDescriptions,
			Enabled: in.Enabled, CreatedAt: now, CreatedBy: nullID(p.UserID),
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonNameTaken}
		}
		if err != nil {
			return fmt.Errorf("jira: creating a connection: %w", err)
		}
		if err := s.storeToken(ctx, q, id, in.Token, now); err != nil {
			return err
		}
		return s.record(ctx, tx, audit.ActionJiraConnectionCreate, audit.TargetTypeInstance, 0, connectionDetails(id, in, true))
	})
	if err != nil {
		return Connection{}, err
	}
	return s.Connection(ctx, id)
}

func (s *Service) storeToken(ctx context.Context, q *db.Queries, id int64, token string, now time.Time) error {
	sealed, err := s.ring.Seal(PurposeToken, id, []byte(token))
	if err != nil {
		return err
	}
	if err := q.ReplaceConnectionToken(ctx, db.ReplaceConnectionTokenParams{
		TokenKeyID: sealed.KeyID, TokenCiphertext: sealed.Data, UpdatedAt: now, ID: id,
	}); err != nil {
		return fmt.Errorf("jira: storing the token of connection %d: %w", id, err)
	}
	return nil
}

// connectionDetails are the audit details of a connection change: never the token,
// only whether it was set.
func connectionDetails(id int64, in ConnectionInput, tokenSet bool) map[string]any {
	return map[string]any{
		"connection_id": id, "name": in.Name, "base_url": in.BaseURL, "kind": string(in.Kind),
		"account_email": in.AccountEmail, "include_descriptions": in.IncludeDescriptions, "enabled": in.Enabled,
		"token_set": tokenSet,
	}
}

// UpdateConnection changes a connection (integration.manage, global; audited).
//
// The stored token follows only the URL, kind and account it was entered for: a
// change of any of them needs the token again (409 token_required). Otherwise
// whoever may edit a connection could send its token to an address of their choice
// without ever knowing it.
func (s *Service) UpdateConnection(ctx context.Context, id int64, in ConnectionInput) (Connection, error) {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return Connection{}, err
	}
	in, err := s.normalize(in)
	if err != nil {
		return Connection{}, err
	}
	if s.ring == nil && in.Token != "" {
		return Connection{}, secrets.ErrNoKeyRing
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		old, err := q.GetConnectionForUpdate(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("jira: reading connection %d: %w", id, err)
		}
		target := old.BaseUrl != in.BaseURL || old.Kind != string(in.Kind) || old.AccountEmail != in.AccountEmail
		if target && in.Token == "" {
			return &ConflictError{Reason: ReasonTokenRequired}
		}
		now := s.now()
		err = q.UpdateConnection(ctx, db.UpdateConnectionParams{
			Name: in.Name, BaseUrl: in.BaseURL, Kind: string(in.Kind), AccountEmail: in.AccountEmail,
			IncludeDescriptions: in.IncludeDescriptions, Enabled: in.Enabled, UpdatedAt: now, ID: id,
		})
		if database.IsDuplicateKey(err) {
			return &ConflictError{Reason: ReasonNameTaken}
		}
		if err != nil {
			return fmt.Errorf("jira: changing connection %d: %w", id, err)
		}
		if in.Token != "" {
			if err := s.storeToken(ctx, q, id, in.Token, now); err != nil {
				return err
			}
		}
		details := connectionDetails(id, in, in.Token != "")
		details["previous"] = map[string]any{
			"name": old.Name, "base_url": old.BaseUrl, "kind": old.Kind, "account_email": old.AccountEmail,
			"include_descriptions": old.IncludeDescriptions, "enabled": old.Enabled,
		}
		return s.record(ctx, tx, audit.ActionJiraConnectionUpdate, audit.TargetTypeInstance, 0, details)
	})
	if err != nil {
		return Connection{}, err
	}
	return s.Connection(ctx, id)
}

// DeleteConnection removes a connection that no product mapping and no issue uses
// (integration.manage, global; audited). One in use is disabled instead (409
// connection_in_use): its issues keep their links.
func (s *Service) DeleteConnection(ctx context.Context, id int64) error {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return err
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		old, err := q.GetConnectionForUpdate(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("jira: reading connection %d: %w", id, err)
		}
		used, err := q.ConnectionInUse(ctx, db.ConnectionInUseParams{ID: id})
		if err != nil {
			return fmt.Errorf("jira: checking the use of connection %d: %w", id, err)
		}
		if used != 0 {
			return &ConflictError{Reason: ReasonConnectionInUse}
		}
		if err := q.DeleteConnection(ctx, id); err != nil {
			return fmt.Errorf("jira: deleting connection %d: %w", id, err)
		}
		return s.record(ctx, tx, audit.ActionJiraConnectionDelete, audit.TargetTypeInstance, 0, map[string]any{
			"connection_id": id, "name": old.Name, "base_url": old.BaseUrl,
		})
	})
}

// TestConnection asks Jira who the connection's credentials belong to and stores the
// answer or the failure (integration.manage, global). A failure is returned as a
// *RemoteError after it was stored.
func (s *Service) TestConnection(ctx context.Context, id int64) (Connection, error) {
	if err := s.authz.Authorize(ctx, authz.IntegrationManage, authz.Global); err != nil {
		return Connection{}, err
	}
	q := db.New(s.db)
	c, err := q.GetConnection(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Connection{}, ErrNotFound
	}
	if err != nil {
		return Connection{}, fmt.Errorf("jira: reading connection %d: %w", id, err)
	}
	account, err := s.account(ctx, &c)
	if err != nil {
		s.log.WarnContext(ctx, "jira connection test failed", "connection", id, "error", err)
		if sErr := q.SetConnectionError(ctx, db.SetConnectionErrorParams{LastError: describe(err), LastErrorAt: nullTime(s.now()), ID: id}); sErr != nil {
			return Connection{}, fmt.Errorf("jira: recording the test of connection %d: %w", id, sErr)
		}
		return Connection{}, classify(err)
	}
	if err := q.SetConnectionAccount(ctx, db.SetConnectionAccountParams{AccountName: account.DisplayName, ID: id}); err != nil {
		return Connection{}, fmt.Errorf("jira: recording the test of connection %d: %w", id, err)
	}
	return s.Connection(ctx, id)
}

func (s *Service) account(ctx context.Context, c *db.JiraConnection) (Account, error) {
	st, err := s.site(c)
	if err != nil {
		return Account{}, err
	}
	return st.myself(ctx)
}

// RotateSecrets re-encrypts the connection tokens that were not sealed with the
// newest key of ring (triagex secrets rotate). It returns how many it re-encrypted
// and how many it checked.
func RotateSecrets(ctx context.Context, conn *sql.DB, ring *secrets.Ring) (rotated, checked int, err error) {
	q := db.New(conn)
	var after int64
	for {
		rows, err := q.ListConnectionTokens(ctx, db.ListConnectionTokensParams{ID: after, Limit: 200})
		if err != nil {
			return rotated, checked, fmt.Errorf("jira: listing connection tokens: %w", err)
		}
		if len(rows) == 0 {
			return rotated, checked, nil
		}
		for _, r := range rows {
			after = r.ID
			checked++
			old := secrets.Sealed{KeyID: r.TokenKeyID, Data: r.TokenCiphertext}
			if !ring.NeedsRotation(old) {
				continue
			}
			plain, err := ring.Open(PurposeToken, r.ID, old)
			if err != nil {
				return rotated, checked, fmt.Errorf("jira: token of connection %d: %w", r.ID, err)
			}
			sealed, err := ring.Seal(PurposeToken, r.ID, plain)
			if err != nil {
				return rotated, checked, err
			}
			n, err := q.RotateConnectionToken(ctx, db.RotateConnectionTokenParams{
				TokenKeyID: sealed.KeyID, TokenCiphertext: sealed.Data, ID: r.ID, OldKeyID: r.TokenKeyID,
			})
			if err != nil {
				return rotated, checked, fmt.Errorf("jira: storing the token of connection %d: %w", r.ID, err)
			}
			rotated += int(n)
		}
	}
}
