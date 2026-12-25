// Package settings stores instance-wide settings such as version auto-archiving.
// Values are JSON documents; their schema is owned and validated by the feature
// that uses the setting. (The default triage approval policy has a table of its
// own, triage_policies: it needs a revision and an author like product policies.)
package settings

import (
	"encoding/json"
	"errors"
	"time"
)

// ErrNotFound is returned when a setting has never been stored.
var ErrNotFound = errors.New("settings: not found")

// Setting is a stored instance setting.
type Setting struct {
	Key       string
	Value     json.RawMessage
	UpdatedAt time.Time
}
