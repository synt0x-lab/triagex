package jobs

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestPermanent(t *testing.T) {
	t.Parallel()
	base := errors.New("invalid report")
	err := fmt.Errorf("processing scan 1: %w", Permanent(base))
	if !IsPermanent(err) || !errors.Is(err, base) {
		t.Errorf("IsPermanent/Is failed for %v", err)
	}
	if IsPermanent(base) || Permanent(nil) != nil {
		t.Error("plain errors are not permanent")
	}
}

func TestDecodeErrorIsPermanent(t *testing.T) {
	t.Parallel()
	var v struct{ N int }
	if err := (Job{Payload: []byte(`{"N":"x"}`)}).Decode(&v); !IsPermanent(err) {
		t.Errorf("Decode() error = %v, want permanent", err)
	}
}

func TestDefaultBackoff(t *testing.T) {
	t.Parallel()
	for attempt, want := range map[int]time.Duration{1: 10 * time.Second, 2: 20 * time.Second, 4: 80 * time.Second, 20: time.Hour} {
		for range 20 {
			got := DefaultBackoff(attempt)
			if got < want*8/10 || got > want*12/10 {
				t.Errorf("DefaultBackoff(%d) = %v, want %v ±20%%", attempt, got, want)
			}
		}
	}
}

func TestErrorText(t *testing.T) {
	t.Parallel()
	if got := errorText(errors.New("short")); got != "short" {
		t.Errorf("errorText = %q", got)
	}
	long := errorText(errors.New(strings.Repeat("é", 3000)))
	if n := utf8.RuneCountInString(long); n != maxErrorLength || !strings.HasSuffix(long, "…") {
		t.Errorf("errorText length = %d", n)
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	base := errors.New("rate limited")
	err := fmt.Errorf("creating issue: %w", RetryAfter(base, 42*time.Second))
	if retryDelay(err) != 42*time.Second || !errors.Is(err, base) || IsPermanent(err) {
		t.Errorf("RetryAfter: delay %v, is %v, permanent %v", retryDelay(err), errors.Is(err, base), IsPermanent(err))
	}
	if retryDelay(base) != 0 || RetryAfter(nil, time.Second) != nil {
		t.Error("plain errors request no delay")
	}
}

// TestScheduleInterval: by default a job of every minute is enqueued every minute; a
// longer configured interval is kept and warned about.
func TestScheduleInterval(t *testing.T) {
	t.Parallel()
	handlers := map[string]Handler{"a": {}, "b": {}}
	periodic := []Periodic{{Kind: "a", Every: time.Hour}, {Kind: "b", Every: time.Minute}}
	var log strings.Builder
	logger := slog.New(slog.NewTextHandler(&log, nil))

	r := NewRunner(nil, Config{Periodic: periodic, Logger: logger}, handlers)
	if r.cfg.ScheduleInterval != time.Minute || log.Len() != 0 {
		t.Errorf("default: %v, log %q", r.cfg.ScheduleInterval, log.String())
	}
	// A job of every minute is due in every interval the runner enqueues in.
	slots := map[string]bool{}
	start := time.Date(2026, 12, 9, 10, 0, 30, 0, time.UTC)
	for i := range 5 {
		slots[periodic[1].uniqueKey(start.Add(time.Duration(i)*r.cfg.ScheduleInterval))] = true
	}
	if len(slots) != 5 {
		t.Errorf("five schedule ticks enqueue %d one-minute jobs, want 5", len(slots))
	}

	r = NewRunner(nil, Config{Periodic: periodic, Logger: logger, ScheduleInterval: 5 * time.Minute}, handlers)
	if r.cfg.ScheduleInterval != 5*time.Minute || !strings.Contains(log.String(), "less often than their interval") {
		t.Errorf("configured: %v, log %q", r.cfg.ScheduleInterval, log.String())
	}
	log.Reset()
	NewRunner(nil, Config{Periodic: periodic[:1], Logger: logger, ScheduleInterval: 5 * time.Minute}, handlers)
	if log.Len() != 0 {
		t.Errorf("hourly job, 5m schedule: log %q", log.String())
	}
}
