package v1

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/metrics"
)

// TestScanEnumTags keeps the enum tags of the scan types in sync with the importer.
func TestScanEnumTags(t *testing.T) {
	t.Parallel()
	statuses := names(importer.Statuses)
	tests := []struct {
		typ   any
		field string
		want  []string
	}{
		{Scan{}, "Format", names(importer.ScanFormats())},
		{Scan{}, "Status", statuses},
		{ListScansInput{}, "Status", statuses},
		{ScanError{}, "Code", importer.ErrorCodes},
		{ScanReport{}, "DeletedReason", names(importer.DeletionReasons)},
		{ScanTarget{}, "AssetType", names(catalog.AssetTypes)},
		{ScanTarget{}, "VersionKind", names(catalog.VersionKinds)},
		{ScanApplied{}, "Status", []string{string(importer.TargetApplied), string(importer.TargetSuperseded)}},
		{ScanWarning{}, "Code", names(parser.WarningCodes)},
		{ScanWarning{}, "AssetType", names(catalog.AssetTypes)},
		{ScanHeld{}, "Status", names(finding.HeldStatuses)},
		{ListScansInput{}, "Held", names(finding.HeldStatuses)},
		{GateHeld{}, "Status", names(finding.HeldStatuses)},
		{ListScanMitigationsInput{}, "View", []string{string(finding.MitigationsMitigated), string(finding.MitigationsHeld)}},
	}
	for _, tt := range tests {
		typ := reflect.TypeOf(tt.typ)
		f, ok := typ.FieldByName(tt.field)
		if !ok {
			t.Fatalf("%s has no field %s", typ, tt.field)
		}
		if got := strings.Split(f.Tag.Get("enum"), ","); !slices.Equal(got, tt.want) {
			t.Errorf("%s.%s enum = %v, want %v", typ, tt.field, got, tt.want)
		}
	}
}

// TestUploadIsDocumentedButStreamed checks that the upload form appears in the API
// description while the operation itself declares no body that huma would read.
func TestUploadIsDocumentedButStreamed(t *testing.T) {
	t.Parallel()
	_, api := humatest.New(t)
	registerScans(api, nil, UploadConfig{})
	op := api.OpenAPI().Paths["/scans"].Post
	if op == nil || op.RequestBody == nil {
		t.Fatal("upload-scan has no documented request body")
	}
	form := op.RequestBody.Content["multipart/form-data"]
	if form == nil || form.Schema == nil || !slices.Equal(form.Schema.Required, []string{"product", "format", "file"}) {
		t.Fatalf("upload form = %+v", form)
	}
	for name := range uploadFields {
		if form.Schema.Properties[name] == nil {
			t.Errorf("form field %s is not documented", name)
		}
	}
	if form.Schema.Properties["codeowners"] == nil {
		t.Error("the codeowners part is not documented")
	}
	if len(form.Schema.Properties) != len(uploadFields)+2 {
		t.Errorf("documented fields = %d, accepted = %d (+ codeowners and file)", len(form.Schema.Properties), len(uploadFields))
	}
}

func TestScanErrorMapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		code int
	}{
		{importer.ErrNotFound, http.StatusNotFound},
		{authz.ErrForbidden, http.StatusForbidden},
		{authz.ErrUnauthenticated, http.StatusUnauthorized},
		{importer.ErrTooLarge, http.StatusRequestEntityTooLarge},
		{errRequestTooLarge, http.StatusRequestEntityTooLarge},
		{importer.ErrReportDeleted, http.StatusGone},
		{errPartAfterFile, http.StatusUnprocessableEntity},
		{&importer.ValidationError{Field: "format", Reason: "unsupported format"}, http.StatusUnprocessableEntity},
		{&importer.ConflictError{Reason: importer.ReasonArchived}, http.StatusConflict},
		{importer.ErrFullScanForbidden, http.StatusForbidden},
		{importer.ErrOwnUpload, http.StatusForbidden},
		{&importer.ConflictError{Reason: importer.ReasonNotHeld}, http.StatusConflict},
		{&importer.ConflictError{Reason: importer.ReasonImportRunning}, http.StatusConflict},
	}
	for _, tt := range tests {
		var se huma.StatusError
		if !errors.As(scanError(tt.err), &se) || se.GetStatus() != tt.code {
			t.Errorf("scanError(%v) = %v, want status %d", tt.err, scanError(tt.err), tt.code)
		}
	}
	if conflictMessages[importer.ReasonArchived] == "" || conflictMessages[importer.ReasonParentArchived] == "" {
		t.Error("missing conflict messages for archived products")
	}
	for _, reason := range []string{importer.ReasonNotHeld, importer.ReasonImportRunning} {
		if scanConflictMessages[reason] == "" {
			t.Errorf("missing conflict message for %s", reason)
		}
	}
	for _, reason := range []string{importer.ReasonQueueFull, importer.ReasonTooManyUploads, importer.ReasonBusy} {
		if uploadLimitMessages[reason] == "" {
			t.Errorf("missing limit message for %s", reason)
		}
	}
	// The reasons of the 403s are machine-readable.
	for err, reason := range map[error]string{importer.ErrFullScanForbidden: importer.ReasonFullScan, importer.ErrOwnUpload: importer.ReasonOwnUpload} {
		var se *huma.ErrorModel
		if !errors.As(scanError(err), &se) || len(se.Errors) != 1 || se.Errors[0].Value.(map[string]any)["reason"] != reason {
			t.Errorf("scanError(%v) has no reason %s", err, reason)
		}
	}
	other := errors.New("database down")
	if got := scanError(other); !errors.Is(got, other) {
		t.Errorf("unexpected errors must pass through unchanged, got %v", got)
	}
}

// TestLimitErrors: quota and limit errors keep their reason codes and
// Retry-After.
func TestLimitErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		err        error
		status     int
		reason     string
		retryAfter string
	}{
		{"quota", scanError(&importer.QuotaError{Used: 10, Quota: 20}), http.StatusConflict, importer.ReasonQuotaExceeded, ""},
		{"queue", scanError(&importer.LimitError{Reason: importer.ReasonQueueFull, RetryAfter: 30 * time.Second}), http.StatusTooManyRequests, importer.ReasonQueueFull, "30"},
		{"uploads", scanError(&importer.LimitError{Reason: importer.ReasonTooManyUploads, RetryAfter: 1500 * time.Millisecond}), http.StatusTooManyRequests, importer.ReasonTooManyUploads, "2"},
		{"busy", scanError(&importer.LimitError{Reason: importer.ReasonBusy, RetryAfter: time.Millisecond}), http.StatusTooManyRequests, importer.ReasonBusy, "1"},
		{"catalog busy", catalogError(catalog.ErrBusy), http.StatusServiceUnavailable, "busy", "5"},
		{"asset limit", catalogError(&catalog.ConflictError{Reason: catalog.ReasonLimitReached}), http.StatusConflict, catalog.ReasonLimitReached, ""},
		{"comment limit", findingError(&finding.ConflictError{Reason: finding.ReasonLimitReached}), http.StatusConflict, finding.ReasonLimitReached, ""},
		{"query timeout", findingError(finding.ErrQueryTimeout), http.StatusServiceUnavailable, finding.ReasonQueryTimeout, ""},
		{"search busy", findingError(finding.ErrSearchBusy), http.StatusServiceUnavailable, finding.ReasonSearchBusy, "2"},
		{"export too large", exportError(&finding.ExportTooLargeError{MaxRows: 100}), http.StatusUnprocessableEntity, finding.ReasonExportTooLarge, ""},
		{"export busy", exportError(finding.ErrExportBusy), http.StatusTooManyRequests, finding.ReasonExportBusy, "5"},
		{"export query timeout", exportError(finding.ErrQueryTimeout), http.StatusServiceUnavailable, finding.ReasonQueryTimeout, ""},
		{"dashboard timeout", dashboardError(fmt.Errorf("wrapped: %w", metrics.ErrQueryTimeout)), http.StatusServiceUnavailable, metrics.ReasonQueryTimeout, ""},
		{"dashboard busy", dashboardError(metrics.ErrBusy), http.StatusServiceUnavailable, metrics.ReasonBusy, "2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var se huma.StatusError
			if !errors.As(tt.err, &se) || se.GetStatus() != tt.status {
				t.Fatalf("error = %v, want status %d", tt.err, tt.status)
			}
			if !strings.Contains(fmt.Sprint(problemReasons(se)), tt.reason) {
				t.Errorf("reasons = %v, want %s", problemReasons(se), tt.reason)
			}
			var he huma.HeadersError
			got := ""
			if errors.As(tt.err, &he) {
				got = he.GetHeaders().Get("Retry-After")
			}
			if got != tt.retryAfter {
				t.Errorf("Retry-After = %q, want %q", got, tt.retryAfter)
			}
		})
	}
}

// problemReasons returns the reason codes of a problem's details.
func problemReasons(se huma.StatusError) []any {
	var out []any
	if em, ok := se.(*huma.ErrorModel); ok {
		for _, d := range em.Errors {
			if v, ok := d.Value.(map[string]any); ok {
				out = append(out, v["reason"])
			}
		}
	}
	return out
}
