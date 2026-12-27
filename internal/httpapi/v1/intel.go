package v1

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/intel"
)

// intelBodyLimit bounds an uploaded KEV or EPSS file: the parser's own limit.
const intelBodyLimit = intel.MaxFileSize

// IntelLoad is a load of a KEV or EPSS file.
type IntelLoad struct {
	ID          int64      `json:"id"`
	State       string     `json:"state" enum:"loading,staged,current,replaced,discarded" doc:"loading: rows are being written; staged: waits for the job that makes it current; current: in use; replaced, discarded: no longer used"`
	Source      string     `json:"source" enum:"upload,cli,download"`
	FileDate    time.Time  `json:"file_date" doc:"Date of the data: the KEV catalog's release, the EPSS score date"`
	FileVersion string     `json:"file_version" doc:"The KEV catalog version or the EPSS model version"`
	SHA256      string     `json:"sha256" doc:"SHA-256 of the file as loaded (the gzip file for compressed EPSS)"`
	Entries     int        `json:"entries" doc:"KEV entries or scored CVEs"`
	LoadedBy    string     `json:"loaded_by" doc:"Who loaded it: a username, system for the CLI, download for the daily download"`
	CreatedAt   time.Time  `json:"created_at"`
	ActivatedAt *time.Time `json:"activated_at,omitempty" doc:"When it became current"`
}

// IntelKindStatus is the state of the KEV catalog or of the EPSS scores.
type IntelKindStatus struct {
	Current              *IntelLoad  `json:"current,omitempty" doc:"The data in use; absent before the first load"`
	Applying             bool        `json:"applying" doc:"A newer load waits to become current, or the findings are being updated to the current data"`
	Stale                bool        `json:"stale" doc:"The current data is older than stale_after_days by its file date; it stays in use"`
	StaleAfterDays       int         `json:"stale_after_days"`
	DownloadAttemptedAt  *time.Time  `json:"download_attempted_at,omitempty"`
	DownloadSucceededAt  *time.Time  `json:"download_succeeded_at,omitempty"`
	DownloadError        string      `json:"download_error,omitempty" doc:"Why the last download failed"`
	DownloadFailingSince *time.Time  `json:"download_failing_since,omitempty"`
	Loads                []IntelLoad `json:"loads" nullable:"false" doc:"The latest loads, newest first"`
}

// IntelStatus is the state of the vulnerability intelligence.
type IntelStatus struct {
	KEV             IntelKindStatus `json:"kev"`
	EPSS            IntelKindStatus `json:"epss"`
	DownloadEnabled bool            `json:"download_enabled" doc:"The daily download from CISA and FIRST is on"`
}

// IntelStatusOutput returns the state of the intelligence.
type IntelStatusOutput struct {
	Body IntelStatus
}

// LoadIntelInput is a KEV or EPSS file as the request body.
type LoadIntelInput struct {
	Force   bool   `query:"force" doc:"Load a file with less than half the entries of the current data, or with an older date"`
	RawBody []byte `contentType:"application/octet-stream" doc:"The file as published: the KEV catalog JSON, or the EPSS CSV, plain or gzip-compressed"`
}

// IntelLoadResult is the outcome of a load.
type IntelLoadResult struct {
	Load      IntelLoad `json:"load"`
	Unchanged bool      `json:"unchanged" doc:"The file is the one already current or waiting; nothing was loaded"`
}

// IntelLoadOutput returns the outcome of a load.
type IntelLoadOutput struct {
	Body IntelLoadResult
}

// SetIntelDownloadInput switches the daily download.
type SetIntelDownloadInput struct {
	Body struct {
		Enabled bool `json:"enabled"`
	}
}

func intelLoadOut(l *intel.Load) IntelLoad {
	out := IntelLoad{
		ID: l.ID, State: l.State, Source: l.Source, FileDate: l.FileDate, FileVersion: l.FileVersion,
		SHA256: l.SHA256, Entries: l.Entries, LoadedBy: l.ActorName, CreatedAt: l.CreatedAt,
	}
	if !l.ActivatedAt.IsZero() {
		out.ActivatedAt = &l.ActivatedAt
	}
	return out
}

func intelKindOut(k *intel.KindStatus) IntelKindStatus {
	out := IntelKindStatus{
		Applying: k.Applying, Stale: k.Stale, StaleAfterDays: int(k.StaleAfter / (24 * time.Hour)),
		DownloadAttemptedAt: optionalTime(k.DownloadAttemptedAt), DownloadSucceededAt: optionalTime(k.DownloadSucceededAt),
		DownloadError: k.DownloadError, DownloadFailingSince: optionalTime(k.DownloadFailingSince),
		Loads: make([]IntelLoad, 0, len(k.Loads)),
	}
	if k.Current != nil {
		cur := intelLoadOut(k.Current)
		out.Current = &cur
	}
	for i := range k.Loads {
		out.Loads = append(out.Loads, intelLoadOut(&k.Loads[i]))
	}
	return out
}

func intelStatusOut(s *intel.Status) IntelStatus {
	return IntelStatus{KEV: intelKindOut(&s.KEV), EPSS: intelKindOut(&s.EPSS), DownloadEnabled: s.DownloadEnabled}
}

func intelError(err error) error {
	var (
		fe *intel.FileError
		ie *intel.ImplausibleError
	)
	switch {
	case errors.As(err, &fe):
		msg := fe.Reason
		if fe.Line > 0 {
			msg = fmt.Sprintf("line %d: %s", fe.Line, fe.Reason)
		}
		return invalid("body", msg)
	case errors.As(err, &ie):
		return conflict(map[string]string{
			"implausible": "The file has far fewer entries than the current data, or an older date: " + ie.Reason +
				". Load it with force=true if it is right.",
		}, "implausible", "force")
	default:
		return catalogError(err)
	}
}

func registerIntel(api huma.API, svc *intel.Service) {
	tags := []string{"Vulnerability intelligence"}

	huma.Register(api, huma.Operation{
		OperationID: "get-intel",
		Method:      http.MethodGet,
		Path:        "/intel",
		Summary:     "Get the state of the vulnerability intelligence",
		Description: "The CISA KEV catalog and the FIRST EPSS scores in use, how fresh they are, the latest loads and the daily download. Readable with finding.view anywhere, so that teams know how fresh the data behind the badges is.",
		Tags:        tags,
		Errors:      []int{http.StatusForbidden},
	}, func(ctx context.Context, _ *struct{}) (*IntelStatusOutput, error) {
		st, err := svc.Status(ctx)
		if err != nil {
			return nil, intelError(err)
		}
		return &IntelStatusOutput{Body: intelStatusOut(&st)}, nil
	})

	for _, k := range intel.Kinds {
		name, file := "KEV catalog", "the known_exploited_vulnerabilities.json file of CISA"
		if k == intel.KindEPSS {
			name, file = "EPSS scores", "the epss_scores-YYYY-MM-DD.csv.gz file of FIRST (gzip-compressed or not)"
		}
		huma.Register(api, huma.Operation{
			OperationID: "load-intel-" + string(k),
			Method:      http.MethodPost,
			Path:        "/intel/" + string(k),
			Summary:     "Load the " + name,
			Description: "Validates " + file + " and stages it; a background job makes it current and updates the findings within minutes. " +
				"A file with less than half the entries of the current data, or with an older date, is refused (409) unless force=true. " +
				"Loading the current file again changes nothing (unchanged). Requires settings.manage in the global scope. Audited with the file's SHA-256.",
			Tags:         tags,
			MaxBodyBytes: intelBodyLimit,
			Errors:       []int{http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity},
		}, func(ctx context.Context, in *LoadIntelInput) (*IntelLoadOutput, error) {
			res, err := svc.Load(ctx, intel.LoadRequest{Kind: k, Data: in.RawBody, Source: intel.SourceUpload, Force: in.Force})
			if err != nil {
				return nil, intelError(err)
			}
			return &IntelLoadOutput{Body: IntelLoadResult{Load: intelLoadOut(&res.Load), Unchanged: res.Unchanged}}, nil
		})
	}

	huma.Register(api, huma.Operation{
		OperationID:  "set-intel-download",
		Method:       http.MethodPut,
		Path:         "/intel/download",
		Summary:      "Switch the daily download",
		Description:  "Switches the daily download of the KEV catalog and the EPSS scores from the fixed addresses of CISA and FIRST through the outbound HTTP client; off by default. Switching it on downloads at once. Requires settings.manage in the global scope. Audited.",
		Tags:         tags,
		MaxBodyBytes: accessBodyLimit,
		Errors:       []int{http.StatusForbidden},
	}, func(ctx context.Context, in *SetIntelDownloadInput) (*IntelStatusOutput, error) {
		st, err := svc.SetDownload(ctx, in.Body.Enabled)
		if err != nil {
			return nil, intelError(err)
		}
		return &IntelStatusOutput{Body: intelStatusOut(&st)}, nil
	})
}
