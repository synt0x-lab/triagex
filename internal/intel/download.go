package intel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/synt0x-lab/triagex/internal/intel/db"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

// sources are the addresses the download fetches. They are not configurable: an
// address that someone can change is an address that can point elsewhere.
// Tests replace them.
type sources struct {
	KEV string
	// EPSS is a format with the date (YYYY-MM-DD) of the file: FIRST serves
	// epss_scores-current.csv.gz as a redirect, and the outbound client follows none.
	EPSS string
}

// officialSources are CISA's and FIRST's addresses.
var officialSources = sources{
	KEV:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	EPSS: "https://epss.empiricalsecurity.com/epss_scores-%s.csv.gz",
}

// DownloadTimeout bounds one file's download; the download client's timeout.
const DownloadTimeout = 2 * time.Minute

// MaxDownload is the response size limit of the download client: the largest file
// that may be loaded.
const MaxDownload = MaxFileSize

// Download fetches both files when the download is enabled and loads those that
// changed. A failure is recorded per kind and shown on the settings page; the check
// job tells Instance Admins when it lasts three days.
func (s *Service) Download(ctx context.Context) error {
	enabled, err := s.downloadEnabled(ctx, s.db)
	if err != nil || !enabled || s.http == nil {
		return err
	}
	var failed error
	for _, k := range Kinds {
		if err := s.downloadKind(ctx, k); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	// Failures are recorded and announced; the job itself succeeded.
	if failed != nil {
		s.log.WarnContext(ctx, "intelligence download failed", "error", failed)
	}
	return nil
}

func (s *Service) downloadKind(ctx context.Context, k Kind) error {
	q := db.New(s.db)
	now := s.now()
	data, err := s.fetch(ctx, k, now)
	if err == nil {
		_, err = s.load(ctx, LoadRequest{Kind: k, Data: data, Source: SourceDownload})
	}
	if err != nil {
		msg := describeDownloadError(err)
		if rerr := q.RecordDownloadFailure(ctx, db.RecordDownloadFailureParams{
			At: sql.NullTime{Time: now, Valid: true}, Error: cut(msg, 255), Kind: string(k),
		}); rerr != nil {
			return errors.Join(err, rerr)
		}
		return fmt.Errorf("%s: %w", k, err)
	}
	return q.RecordDownloadSuccess(ctx, db.RecordDownloadSuccessParams{At: sql.NullTime{Time: now, Valid: true}, Kind: string(k)})
}

// fetch downloads a kind's file. EPSS is published once a day: today's file, or
// yesterday's while today's is not out yet.
func (s *Service) fetch(ctx context.Context, k Kind, now time.Time) ([]byte, error) {
	if k == KindKEV {
		return s.get(ctx, s.urls.KEV)
	}
	today := now.UTC()
	data, err := s.get(ctx, fmt.Sprintf(s.urls.EPSS, today.Format(time.DateOnly)))
	var oe *outbound.Error
	if errors.As(err, &oe) && oe.Kind == outbound.KindStatus && oe.Status == http.StatusNotFound {
		return s.get(ctx, fmt.Sprintf(s.urls.EPSS, today.AddDate(0, 0, -1).Format(time.DateOnly)))
	}
	return data, err
}

func (s *Service) get(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := s.http.Do(req) //nolint:bodyclose // ReadBody closes it.
	if err != nil {
		return nil, err
	}
	return s.http.ReadBody(resp)
}

// describeDownloadError says what failed without details of the network (the full
// error is logged).
func describeDownloadError(err error) string {
	var oe *outbound.Error
	var fe *FileError
	var ie *ImplausibleError
	switch {
	case errors.As(err, &fe), errors.As(err, &ie):
		return err.Error()
	case errors.As(err, &oe) && oe.Kind == outbound.KindStatus:
		return fmt.Sprintf("the server answered %d", oe.Status)
	case errors.As(err, &oe):
		return "the download failed: " + string(oe.Kind)
	default:
		return "the download failed"
	}
}
