package access

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/synt0x-lab/triagex/internal/access/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

const (
	maxTokenNameLength = 128
	// minTokenLifetime keeps clients from creating tokens that expire before they
	// can be used (and catches expiry times sent in the wrong time zone).
	minTokenLifetime = time.Hour
)

// ListTokens returns the API tokens of a service account the caller manages,
// newest first, including expired ones.
func (s *Service) ListTokens(ctx context.Context, serviceAccountID int64) ([]Token, error) {
	if _, err := s.GetServiceAccount(ctx, serviceAccountID); err != nil {
		return nil, err
	}
	rows, err := db.New(s.db).ListAPITokens(ctx, serviceAccountID)
	if err != nil {
		return nil, fmt.Errorf("access: listing tokens of service account %d: %w", serviceAccountID, err)
	}
	out := make([]Token, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, Token{
			ID:         r.ID,
			Name:       r.Name,
			Hint:       r.Hint,
			CreatedAt:  r.CreatedAt,
			CreatedBy:  UserRef{ID: r.CreatedBy.Int64, Username: r.CreatedByUsername},
			ExpiresAt:  r.ExpiresAt,
			LastUsedAt: r.LastUsedAt.Time,
			LastUsedIP: r.LastUsedIp,
		})
	}
	return out, nil
}

// TokenInput describes a new API token.
type TokenInput struct {
	// Name identifies the token, e.g. the pipeline that uses it. It is unique per
	// service account.
	Name string
	// ExpiresAt is required: at least an hour and at most the configured maximum
	// lifetime ahead.
	ExpiresAt time.Time
}

// CreateToken creates an API token for a service account the caller manages. The
// returned secret is not stored and cannot be retrieved again.
func (s *Service) CreateToken(ctx context.Context, serviceAccountID int64, in TokenInput) (NewToken, error) {
	name, err := normalizeTokenName(in.Name)
	if err != nil {
		return NewToken{}, err
	}
	now := s.now()
	expires := in.ExpiresAt.UTC()
	switch {
	case expires.Before(now.Add(minTokenLifetime)):
		return NewToken{}, &ValidationError{Field: "expires_at", Reason: "must be at least one hour in the future"}
	case expires.After(now.Add(s.tokenMaxLifetime)):
		return NewToken{}, &ValidationError{
			Field:  "expires_at",
			Reason: fmt.Sprintf("must be at most %d days in the future", int(s.tokenMaxLifetime.Hours()/24)),
		}
	}

	var created NewToken
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, err := s.lockServiceAccount(ctx, tx, serviceAccountID)
		if err != nil {
			return err
		}
		secret, hash, hint := auth.NewAPIToken()
		actorID, actorName := caller(ctx)
		id, err := db.New(tx).CreateAPIToken(ctx, db.CreateAPITokenParams{
			UserID:    serviceAccountID,
			Name:      name,
			TokenHash: hash,
			Hint:      hint,
			CreatedAt: now,
			CreatedBy: nullID(actorID),
			ExpiresAt: expires,
		})
		if database.DuplicateKeyName(err) == "uq_api_tokens_name" {
			return &ConflictError{Reason: ReasonTokenNameTaken, Field: "name"}
		}
		if err != nil {
			return fmt.Errorf("access: creating token for service account %d: %w", serviceAccountID, err)
		}
		created = NewToken{
			Token: Token{
				ID: id, Name: name, Hint: hint, CreatedAt: now, ExpiresAt: expires,
				CreatedBy: UserRef{ID: actorID, Username: actorName},
			},
			Secret: secret,
		}
		return s.record(ctx, tx, audit.ActionTokenCreate, audit.TargetTypeToken, id, map[string]any{
			"service_account_id": serviceAccountID,
			"username":           acct.Username,
			"name":               name,
			"hint":               hint,
			"expires_at":         expires,
		})
	})
	return created, err
}

// RevokeToken deletes an API token of a service account the caller manages. It
// stops working immediately.
func (s *Service) RevokeToken(ctx context.Context, serviceAccountID, tokenID int64) error {
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		acct, err := s.lockServiceAccount(ctx, tx, serviceAccountID)
		if err != nil {
			return err
		}
		q := db.New(tx)
		tok, err := q.GetAPITokenForUpdate(ctx, db.GetAPITokenForUpdateParams{ID: tokenID, UserID: serviceAccountID})
		if err != nil {
			return readErr(err, "token", tokenID)
		}
		if _, err := q.DeleteAPIToken(ctx, tokenID); err != nil {
			return fmt.Errorf("access: revoking token %d: %w", tokenID, err)
		}
		return s.record(ctx, tx, audit.ActionTokenRevoke, audit.TargetTypeToken, tokenID, map[string]any{
			"service_account_id": serviceAccountID,
			"username":           acct.Username,
			"name":               tok.Name,
			"hint":               tok.Hint,
		})
	})
}

func normalizeTokenName(s string) (string, error) {
	name := strings.TrimSpace(s)
	if name == "" || utf8.RuneCountInString(name) > maxTokenNameLength {
		return "", &ValidationError{Field: "name", Reason: "must be 1-128 characters"}
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", &ValidationError{Field: "name", Reason: "must not contain control characters"}
	}
	return name, nil
}
