//go:build integration

package httpapi_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/httpapi"
)

// TestAttachmentUploadLimits checks the two limits of an upload, which the handler reads as
// a stream: one for the file, and one for the whole request, so that nobody can send without
// end around a small file. A refused upload leaves no attachment.
func TestAttachmentUploadLimits(t *testing.T) {
	t.Parallel()
	const (
		maxSize   = 1 << 10  // of the file, in this test
		formLimit = 16 << 10 // what a request may have besides the file
	)
	w := newWorld(t, worldOptions{attachmentMaxSize: maxSize})
	cookie := w.newSession(w.assessor)
	attachments := func() (n int) {
		check(t, w.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM attachments").Scan(&n))
		return n
	}

	// A form may begin with lines that belong to no field. They are skipped, but count.
	lines := strings.Repeat(strings.Repeat("x", 62)+"\r\n", (maxSize+formLimit)/64)
	for _, target := range []struct{ name, path string }{
		{"finding", fmt.Sprintf("/findings/%d/attachments", w.newManual(teamA))},
		{"draft", fmt.Sprintf("/drafts/%d/attachments", w.newDraft(teamA, w.teams[teamA].assessmentID))},
		{"assessment", fmt.Sprintf("/assessments/%d/attachments", w.newAssessment(teamA, 0))},
	} {
		for _, tt := range []struct {
			name   string
			before string // the first field
			size   int    // of the file
			want   int
		}{
			{"largest file", "", maxSize, http.StatusCreated},
			{"file too large", "", maxSize + 1, http.StatusRequestEntityTooLarge},
			{"small file in a small form", lines[:1024], 1, http.StatusCreated},
			{"small file in a request that is too large", lines, 1, http.StatusRequestEntityTooLarge},
		} {
			t.Run(target.name+"/"+tt.name, func(t *testing.T) {
				contentType, form := multipartBody(t, formField{name: "file", value: "note.txt", file: bytes.Repeat([]byte("a"), tt.size)})
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpapi.APIPrefix+target.path, strings.NewReader(tt.before+form.String()))
				req.Header.Set("Content-Type", contentType)
				req.AddCookie(cookie)
				before := attachments()
				rec := httptest.NewRecorder()
				w.h.ServeHTTP(rec, req)
				if rec.Code != tt.want {
					t.Errorf("status = %d, want %d; body: %s", rec.Code, tt.want, rec.Body)
				}
				added := 0
				if tt.want == http.StatusCreated {
					added = 1
				}
				if got := attachments() - before; got != added {
					t.Errorf("%d attachments added, want %d", got, added)
				}
			})
		}
	}
}
