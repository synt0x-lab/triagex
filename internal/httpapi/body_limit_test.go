package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"
)

// streamedBodies are the operations whose handler reads the body itself, as a stream, and
// stops at a limit of its own. Huma does not read these bodies, so MaxBodyBytes is not used.
var streamedBodies = map[string]string{
	"upload-scan":                  "import.max_upload_size and the form fields; TestScanUploadEndToEnd",
	"upload-finding-attachment":    "attachments.max_size and the form; TestAttachmentUploadLimits",
	"upload-draft-attachment":      "attachments.max_size and the form; TestAttachmentUploadLimits",
	"upload-assessment-attachment": "attachments.max_size and the form; TestAttachmentUploadLimits",
}

// TestBodyLimits checks that every operation of the API that takes a body says how large
// it may be. Without a limit, one request could fill the memory of the server. An operation
// that says nothing gets the default of huma, which is far more than most bodies need; that
// fails here too, so that a forgotten limit is noticed.
func TestBodyLimits(t *testing.T) {
	t.Parallel()
	_, api, err := NewRouter(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	byDefault := defaultBodyLimit(t)

	checked, listed := 0, 0
	for _, item := range api.OpenAPI().Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op == nil || op.RequestBody == nil {
				continue
			}
			checked++
			_, streamed := streamedBodies[op.OperationID]
			want := "a positive limit of its own"
			ok := op.MaxBodyBytes > 0 && op.MaxBodyBytes != byDefault
			if streamed {
				listed++
				want, ok = "none: the handler limits the stream (or remove it from streamedBodies)", op.MaxBodyBytes == 0
			}
			if !ok {
				t.Errorf("%s: MaxBodyBytes = %d, want %s", op.OperationID, op.MaxBodyBytes, want)
			}
		}
	}
	if listed != len(streamedBodies) {
		t.Errorf("only %d of the %d operations in streamedBodies exist and take a body; remove the others", listed, len(streamedBodies))
	}
	if checked < 50 {
		t.Fatalf("only %d operations with a body found; is the API registered?", checked)
	}
}

// defaultBodyLimit returns the limit that huma gives an operation that sets none.
func defaultBodyLimit(t *testing.T) int64 {
	t.Helper()
	_, api := humatest.New(t)
	huma.Register(api, huma.Operation{OperationID: "no-limit", Method: http.MethodPost, Path: "/"},
		func(context.Context, *struct{ Body struct{} }) (*struct{}, error) { return &struct{}{}, nil })
	return api.OpenAPI().Paths["/"].Post.MaxBodyBytes
}
