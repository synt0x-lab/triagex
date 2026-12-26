package intel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/intel/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
	"github.com/synt0x-lab/triagex/internal/settings"
)

// Staleness: data older than this is marked stale and announced to Instance Admins
// once, but stays in use: without it, findings would drop in priority silently.
const (
	StaleKEV  = 14 * 24 * time.Hour
	StaleEPSS = 7 * 24 * time.Hour
)

// StaleAfter returns how old the data of a kind may be before it is stale.
func StaleAfter(k Kind) time.Duration {
	if k == KindKEV {
		return StaleKEV
	}
	return StaleEPSS
}

// Applied is the data a kind's findings reflect, for rules that read them.
type Applied struct {
	// Loaded: a load was applied to the findings; without one, no finding is in KEV
	// and none has an EPSS score, because nothing was looked up.
	Loaded bool
	// FileDate is the date of the applied file; zero without a load.
	FileDate time.Time
	// Stale: the applied file is older than StaleAfter.
	Stale bool
}

// AppliedData returns what the findings' KEV and EPSS values rest on: the load each
// kind's findings reflect (not a newer one still being applied), and whether it is
// stale at now. It reads instance data only.
func AppliedData(ctx context.Context, conn db.DBTX, now time.Time) (map[Kind]Applied, error) {
	rows, err := db.New(conn).ListApplied(ctx)
	if err != nil {
		return nil, fmt.Errorf("intel: reading the applied loads: %w", err)
	}
	out := make(map[Kind]Applied, 2)
	for _, r := range rows {
		k := Kind(r.Kind)
		if !r.FileDate.Valid {
			out[k] = Applied{}
			continue
		}
		out[k] = Applied{Loaded: true, FileDate: r.FileDate.Time, Stale: now.Sub(r.FileDate.Time) > StaleAfter(k)}
	}
	return out, nil
}

// Sources of a load.
const (
	SourceUpload   = "upload"
	SourceCLI      = "cli"
	SourceDownload = "download"
)

// downloadSetting is the instance setting that switches the daily download on.
const downloadSetting = "intel.download"

// Errors.
var (
	// ErrImplausible: the file has far fewer entries than the current data, or is
	// older; a truncated or outdated file would silently lower priorities. Loading it
	// anyway needs force.
	ErrImplausible = errors.New("intel: implausible file")
)

// ImplausibleError explains ErrImplausible.
type ImplausibleError struct {
	Reason string
}

func (e *ImplausibleError) Error() string { return "intel: implausible file: " + e.Reason }
func (e *ImplausibleError) Unwrap() error { return ErrImplausible }

// Load is a load of a file.
type Load struct {
	ID          int64
	Kind        Kind
	State       string
	Source      string
	FileDate    time.Time
	FileVersion string
	SHA256      string
	Entries     int
	LoadedBy    int64
	ActorName   string
	CreatedAt   time.Time
	ActivatedAt time.Time
}

// KindStatus is the state of one kind of intelligence.
type KindStatus struct {
	Kind Kind
	// Current is the data in use; nil before the first load.
	Current *Load
	// Applying: a newer load waits for the job that makes it current, or the
	// findings do not reflect the current load yet.
	Applying bool
	// Stale: the current data is older than StaleAfter (by its file date).
	Stale      bool
	StaleAfter time.Duration
	// The daily download.
	DownloadAttemptedAt  time.Time
	DownloadSucceededAt  time.Time
	DownloadError        string
	DownloadFailingSince time.Time
	// Recent loads, newest first.
	Loads []Load
}

// Status is the state of the intelligence.
type Status struct {
	KEV, EPSS       KindStatus
	DownloadEnabled bool
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	Queue      *jobs.Queue
	// HTTP downloads the files when the download is enabled; nil disables it.
	HTTP   *outbound.Client
	Logger *slog.Logger
	Now    func() time.Time
	// urls replaces the official addresses in tests.
	urls *sources
	// switchWait replaces switchWait in tests.
	switchWait time.Duration
	// BulkCVEs, if positive, replaces the number of changed EPSS bands from which
	// the findings are walked in ID order rather than by CVE (1 in tests of that path).
	BulkCVEs int
}

// Service loads and serves the intelligence.
type Service struct {
	db    *sql.DB
	authz authz.Authorizer
	queue *jobs.Queue
	http  *outbound.Client
	log   *slog.Logger
	audit *audit.Recorder
	now   func() time.Time
	urls  sources
	// switchWait bounds how long a switch waits for imports (switchWait).
	switchWait time.Duration
	// bulkCVEs is the number of changed EPSS bands from which the findings are walked
	// in ID order (bulkCVEs).
	bulkCVEs int
}

// NewService returns a Service.
func NewService(o Options) *Service {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	urls := officialSources
	if o.urls != nil {
		urls = *o.urls
	}
	wait := o.switchWait
	if wait <= 0 {
		wait = switchWait
	}
	bulk := o.BulkCVEs
	if bulk <= 0 {
		bulk = bulkCVEs
	}
	return &Service{
		db: o.DB, authz: o.Authorizer, queue: o.Queue, http: o.HTTP, log: log,
		audit: audit.NewRecorder(now), now: now, urls: urls, switchWait: wait, bulkCVEs: bulk,
	}
}

// canRead: everybody who sees findings somewhere sees how fresh the data behind
// their badges is; Instance Admins manage it.
func (s *Service) canRead(ctx context.Context) error {
	scope, err := s.authz.Scope(ctx, authz.FindingView)
	if err != nil || !scope.Empty() {
		return err
	}
	return s.authz.Authorize(ctx, authz.SettingsManage, authz.Global)
}

// Status returns the state of both kinds and of the download.
func (s *Service) Status(ctx context.Context) (Status, error) {
	if err := s.canRead(ctx); err != nil {
		return Status{}, err
	}
	return s.status(ctx)
}

// status reads the state and the loads from one snapshot. In separate reads, the job
// could make a load current in between: the status would then name no current load, or the
// old one, and say that nothing is being applied.
func (s *Service) status(ctx context.Context) (out Status, err error) {
	snapshot := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	err = database.InTxWith(ctx, s.db, snapshot, func(tx *sql.Tx) error {
		out, err = s.readStatus(ctx, tx)
		return err
	})
	return out, err
}

func (s *Service) readStatus(ctx context.Context, tx *sql.Tx) (Status, error) {
	q := db.New(tx)
	states, err := q.GetStates(ctx)
	if err != nil {
		return Status{}, fmt.Errorf("intel: reading the state: %w", err)
	}
	out := Status{}
	if out.DownloadEnabled, err = s.downloadEnabled(ctx, tx); err != nil {
		return Status{}, err
	}
	now := s.now()
	for i := range states {
		st := &states[i]
		ks := KindStatus{
			Kind: Kind(st.Kind), StaleAfter: StaleAfter(Kind(st.Kind)),
			DownloadAttemptedAt: st.DownloadAttemptedAt.Time, DownloadSucceededAt: st.DownloadSucceededAt.Time,
			DownloadError: st.DownloadError, DownloadFailingSince: st.DownloadFailingSince.Time,
			Applying: st.CurrentLoadID != st.FindingsLoadID,
		}
		loads, err := q.ListLoads(ctx, db.ListLoadsParams{Kind: st.Kind, Limit: 10})
		if err != nil {
			return Status{}, fmt.Errorf("intel: reading the loads: %w", err)
		}
		for i := range loads {
			l := loadOf(&loads[i])
			if l.ID == st.CurrentLoadID.Int64 && st.CurrentLoadID.Valid {
				ks.Current = &l
				ks.Stale = now.Sub(l.FileDate) > ks.StaleAfter
			}
			if l.State == "staged" {
				ks.Applying = true
			}
			ks.Loads = append(ks.Loads, l)
		}
		if ks.Current == nil && st.CurrentLoadID.Valid {
			l, err := q.GetLoad(ctx, st.CurrentLoadID.Int64)
			if err != nil {
				return Status{}, fmt.Errorf("intel: reading the current load: %w", err)
			}
			cur := loadOf(&l)
			ks.Current = &cur
			ks.Stale = now.Sub(cur.FileDate) > ks.StaleAfter
		}
		if Kind(st.Kind) == KindKEV {
			out.KEV = ks
		} else {
			out.EPSS = ks
		}
	}
	return out, nil
}

func loadOf(r *db.IntelLoad) Load {
	return Load{
		ID: r.ID, Kind: Kind(r.Kind), State: r.State, Source: r.Source, FileDate: r.FileDate.UTC(),
		FileVersion: r.FileVersion, SHA256: hex.EncodeToString(r.Sha256), Entries: int(r.Entries),
		LoadedBy: r.LoadedBy.Int64, ActorName: r.ActorName, CreatedAt: r.CreatedAt.UTC(), ActivatedAt: r.ActivatedAt.Time.UTC(),
	}
}

// LoadRequest is a file to load.
type LoadRequest struct {
	Kind   Kind
	Data   []byte
	Source string
	// Force loads a file with far fewer entries than the current data, or an older one.
	Force bool
}

// LoadResult is the outcome of a load.
type LoadResult struct {
	Load Load
	// Unchanged: the file is the one already current or waiting; nothing was loaded.
	Unchanged bool
}

// Load validates a KEV or EPSS file and stages it; the intel.apply job makes it
// current and updates the findings. Uploads and the CLI need settings.manage in the
// global scope (the CLI runs as the system). Every load is audited with its SHA-256,
// file date and entries.
func (s *Service) Load(ctx context.Context, req LoadRequest) (LoadResult, error) {
	if err := s.authz.Authorize(ctx, authz.SettingsManage, authz.Global); err != nil {
		return LoadResult{}, err
	}
	return s.load(ctx, req)
}

// parsed is a validated file.
type parsed struct {
	date    time.Time
	version string
	entries int
	kev     *KEVFile
	epss    *EPSSFile
}

func parse(kind Kind, data []byte) (*parsed, error) {
	switch kind {
	case KindKEV:
		f, err := ParseKEV(data)
		if err != nil {
			return nil, err
		}
		return &parsed{date: f.Released, version: f.Version, entries: len(f.Entries), kev: f}, nil
	case KindEPSS:
		f, err := ParseEPSS(data)
		if err != nil {
			return nil, err
		}
		return &parsed{date: f.ScoreDate, version: f.Model, entries: len(f.Scores), epss: f}, nil
	default:
		return nil, fmt.Errorf("intel: unknown kind %q", kind)
	}
}

// insertBatch is the number of rows per insert while a load is written.
const insertBatch = 2000

func (s *Service) load(ctx context.Context, req LoadRequest) (LoadResult, error) {
	sum := sha256.Sum256(req.Data)
	p, err := parse(req.Kind, req.Data)
	if err != nil {
		return LoadResult{}, err
	}
	q := db.New(s.db)
	// The file that is current or waiting already: nothing to do (a daily download
	// of an unchanged catalog).
	recent, err := q.ListLoads(ctx, db.ListLoadsParams{Kind: string(req.Kind), Limit: 10})
	if err != nil {
		return LoadResult{}, fmt.Errorf("intel: reading the loads: %w", err)
	}
	var current *db.IntelLoad
	for i := range recent {
		r := &recent[i]
		if (r.State == "current" || r.State == "staged") && bytes.Equal(r.Sha256, sum[:]) {
			return LoadResult{Load: loadOf(r), Unchanged: true}, nil
		}
		if r.State == "current" {
			current = r
		}
	}
	if current != nil && !req.Force {
		switch {
		case p.entries*2 < int(current.Entries):
			return LoadResult{}, &ImplausibleError{Reason: fmt.Sprintf(
				"%d entries, but the current data has %d: the file looks truncated", p.entries, current.Entries)}
		case p.date.Before(current.FileDate):
			return LoadResult{}, &ImplausibleError{Reason: fmt.Sprintf(
				"the file is of %s, older than the current data of %s", p.date.Format(time.DateOnly), current.FileDate.Format(time.DateOnly))}
		}
	}

	// Uploads by their person; "system" for the CLI (like the other operator
	// commands), "download" for the daily download.
	actorID, actorName := int64(0), req.Source
	switch req.Source {
	case SourceCLI:
		actorName = "system"
	case SourceUpload:
		if pr, ok := auth.PrincipalFrom(ctx); ok {
			actorID, actorName = pr.UserID, pr.Username
		}
	}
	now := s.now()
	id, err := q.InsertLoad(ctx, db.InsertLoadParams{
		Kind: string(req.Kind), Source: req.Source, FileDate: p.date, FileVersion: p.version, Sha256: sum[:],
		Entries:  int32(p.entries), //nolint:gosec // G115: bounded by MaxEPSSRows.
		LoadedBy: sql.NullInt64{Int64: actorID, Valid: actorID != 0}, ActorName: cut(actorName, 64), CreatedAt: now,
	})
	if err != nil {
		return LoadResult{}, fmt.Errorf("intel: recording the load: %w", err)
	}
	// The rows are written in batches, each its own transaction: no transaction of a
	// 420,000-row file holds locks for long. Until the load is staged nobody reads them;
	// a load that stops half-way is discarded by the hourly check.
	if err := s.writeRows(ctx, id, p); err != nil {
		if derr := q.SetLoadState(context.WithoutCancel(ctx), db.SetLoadStateParams{State: "discarded", ID: id}); derr != nil {
			s.log.WarnContext(ctx, "discarding a failed load", "load", id, "error", derr)
		}
		return LoadResult{}, err
	}
	err = database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := db.New(tx).SetLoadState(ctx, db.SetLoadStateParams{State: "staged", ID: id}); err != nil {
			return fmt.Errorf("intel: staging the load: %w", err)
		}
		if s.queue != nil {
			if _, err := s.queue.Enqueue(ctx, tx, JobApply, struct{}{}, jobs.EnqueueOptions{
				UniqueKey: fmt.Sprintf("%s@load:%d", JobApply, id),
			}); err != nil && !errors.Is(err, jobs.ErrDuplicate) {
				return fmt.Errorf("intel: queuing the apply job: %w", err)
			}
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionIntelLoad, Outcome: audit.OutcomeSuccess, ActorUserID: actorID, ActorName: actorName,
			TargetType: audit.TargetTypeInstance,
			Details: map[string]any{
				"kind": req.Kind, "source": req.Source, "sha256": hex.EncodeToString(sum[:]),
				"file_date": p.date.Format(time.RFC3339), "file_version": p.version, "entries": p.entries,
				"forced": req.Force, "load_id": id,
			},
		})
	})
	if err != nil {
		return LoadResult{}, err
	}
	if s.queue != nil {
		s.queue.Notify()
	}
	l, err := q.GetLoad(ctx, id)
	if err != nil {
		return LoadResult{}, fmt.Errorf("intel: reading the load: %w", err)
	}
	return LoadResult{Load: loadOf(&l)}, nil
}

func (s *Service) writeRows(ctx context.Context, id int64, p *parsed) error {
	if p.kev != nil {
		cols := "(load_id, cve, date_added, due_date, ransomware, vendor, product, name, required_action)"
		rows := p.kev.Entries
		for start := 0; start < len(rows); start += insertBatch {
			batch := rows[start:min(start+insertBatch, len(rows))]
			args := make([]any, 0, len(batch)*9)
			for i := range batch {
				e := &batch[i]
				due := sql.NullTime{Time: e.DueDate, Valid: !e.DueDate.IsZero()}
				args = append(args, id, e.CVE, e.DateAdded, due, e.Ransomware, e.Vendor, e.Product, e.Name, e.RequiredAction)
			}
			if err := insertValues(ctx, s.db, "kev_entries", cols, 9, args); err != nil {
				return err
			}
		}
		return nil
	}
	cols := "(load_id, cve, epss, percentile, band)"
	rows := p.epss.Scores
	for start := 0; start < len(rows); start += insertBatch {
		batch := rows[start:min(start+insertBatch, len(rows))]
		args := make([]any, 0, len(batch)*5)
		for _, sc := range batch {
			args = append(args, id, sc.CVE, FormatScore(sc.EPSS), FormatScore(sc.Percentile), FormatBand(Band(sc.EPSS)))
		}
		if err := insertValues(ctx, s.db, "epss_scores", cols, 5, args); err != nil {
			return err
		}
	}
	return nil
}

// insertValues inserts rows of n columns (table and columns are constants).
func insertValues(ctx context.Context, conn *sql.DB, table, cols string, n int, args []any) error {
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", n), ",") + ")"
	rows := len(args) / n
	var b strings.Builder
	b.WriteString("INSERT INTO " + table + " " + cols + " VALUES ")
	for i := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(row)
	}
	if _, err := conn.ExecContext(ctx, b.String(), args...); err != nil {
		return fmt.Errorf("intel: writing %d rows of %s: %w", rows, table, err)
	}
	return nil
}

// downloadValue is the value of the download setting.
type downloadValue struct {
	Enabled bool `json:"enabled"`
}

func (s *Service) downloadEnabled(ctx context.Context, conn db.DBTX) (bool, error) {
	raw, err := settings.NewMySQLStore(conn).Get(ctx, downloadSetting)
	if errors.Is(err, settings.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var v downloadValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return false, fmt.Errorf("intel: reading the download setting: %w", err)
	}
	return v.Enabled, nil
}

// SetDownload switches the daily download on or off (settings.manage, global;
// audited). Switching it on downloads at once.
func (s *Service) SetDownload(ctx context.Context, enabled bool) (Status, error) {
	if err := s.authz.Authorize(ctx, authz.SettingsManage, authz.Global); err != nil {
		return Status{}, err
	}
	if enabled && s.http == nil {
		return Status{}, errors.New("intel: the download has no HTTP client")
	}
	pr, _ := auth.PrincipalFrom(ctx)
	var changed bool
	err := database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		store := settings.NewMySQLStore(tx)
		was := false
		raw, err := store.GetForUpdate(ctx, downloadSetting)
		switch {
		case errors.Is(err, settings.ErrNotFound):
		case err != nil:
			return err
		default:
			var v downloadValue
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("intel: reading the download setting: %w", err)
			}
			was = v.Enabled
		}
		if was == enabled {
			return nil
		}
		changed = true
		value, err := json.Marshal(downloadValue{Enabled: enabled})
		if err != nil {
			return err
		}
		if err := store.Set(ctx, downloadSetting, value); err != nil {
			return err
		}
		if !enabled {
			if err := db.New(tx).ClearDownloadFailure(ctx); err != nil {
				return fmt.Errorf("intel: clearing the download state: %w", err)
			}
		}
		if enabled && s.queue != nil {
			if _, err := s.queue.Enqueue(ctx, tx, JobDownload, struct{}{}, jobs.EnqueueOptions{}); err != nil {
				return err
			}
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionIntelDownloadUpdate, Outcome: audit.OutcomeSuccess, ActorUserID: pr.UserID,
			ActorName: pr.Username, TargetType: audit.TargetTypeInstance,
			Details: map[string]any{"from": was, "to": enabled},
		})
	})
	if err != nil {
		return Status{}, err
	}
	if changed && enabled && s.queue != nil {
		s.queue.Notify()
	}
	return s.status(ctx)
}
