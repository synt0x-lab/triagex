package v1

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
)

func TestGetVersion(t *testing.T) {
	t.Parallel()

	_, api := humatest.New(t)
	Register(api, Deps{})

	resp := api.Get("/system/version")
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", resp.Code, resp.Body.String())
	}

	var got Version
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if got.Version != "dev" {
		t.Errorf("version = %q, want %q (no ldflags in tests)", got.Version, "dev")
	}
}
