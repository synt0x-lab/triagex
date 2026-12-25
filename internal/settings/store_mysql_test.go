package settings_test

import (
	"encoding/json"
	"testing"

	"github.com/synt0x-lab/triagex/internal/settings"
)

func TestSetRejectsInvalidJSON(t *testing.T) {
	// Validation happens before any query, so no database is needed.
	store := settings.NewMySQLStore(nil)

	for _, value := range []string{``, `{`, `not json`} {
		if err := store.Set(t.Context(), "k", json.RawMessage(value)); err == nil {
			t.Errorf("Set(%q) error = nil, want error", value)
		}
	}
}
