package settings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/synt0x-lab/triagex/internal/settings/db"
)

// MySQLStore persists settings in the instance_settings table.
type MySQLStore struct {
	q *db.Queries
}

// NewMySQLStore returns a store that runs its queries on conn, which may be a
// *sql.DB or a *sql.Tx.
func NewMySQLStore(conn db.DBTX) *MySQLStore {
	return &MySQLStore{q: db.New(conn)}
}

// Get returns the value of the setting with the given key, or ErrNotFound.
func (s *MySQLStore) Get(ctx context.Context, key string) (json.RawMessage, error) {
	value, err := s.q.GetSetting(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, key)
	}
	if err != nil {
		return nil, fmt.Errorf("settings: reading %q: %w", key, err)
	}
	return value, nil
}

// GetForUpdate is Get that also locks the setting until the end of the
// transaction; the store must run on a transaction.
func (s *MySQLStore) GetForUpdate(ctx context.Context, key string) (json.RawMessage, error) {
	value, err := s.q.GetSettingForUpdate(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, key)
	}
	if err != nil {
		return nil, fmt.Errorf("settings: reading %q: %w", key, err)
	}
	return value, nil
}

// List returns all stored settings ordered by key.
func (s *MySQLStore) List(ctx context.Context) ([]Setting, error) {
	rows, err := s.q.ListSettings(ctx)
	if err != nil {
		return nil, fmt.Errorf("settings: listing: %w", err)
	}
	out := make([]Setting, 0, len(rows))
	for _, r := range rows {
		out = append(out, Setting{Key: r.SettingKey, Value: r.SettingValue, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// Set creates the setting or replaces its value. The value must be valid JSON.
func (s *MySQLStore) Set(ctx context.Context, key string, value json.RawMessage) error {
	if !json.Valid(value) {
		return fmt.Errorf("settings: value for %q is not valid JSON", key)
	}
	if err := s.q.UpsertSetting(ctx, db.UpsertSettingParams{SettingKey: key, SettingValue: value}); err != nil {
		return fmt.Errorf("settings: writing %q: %w", key, err)
	}
	return nil
}
