package v1

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/buildinfo"
)

// Version describes the running server build.
type Version struct {
	Version string `json:"version" doc:"Release version, or \"dev\" for development builds" example:"v0.1.0"`
	Commit  string `json:"commit,omitempty" doc:"Git commit the server was built from" example:"0123456789abcdef0123456789abcdef01234567"`
}

// VersionOutput is the response of the get-version operation.
type VersionOutput struct {
	Body Version
}

func registerSystem(api huma.API) {
	// The Go and build-date details from buildinfo are intentionally omitted:
	// they help attackers fingerprint the runtime without helping users. For the
	// same reason the version is only shown to logged-in users.
	huma.Register(api, huma.Operation{
		OperationID: "get-version",
		Method:      http.MethodGet,
		Path:        "/system/version",
		Summary:     "Get the server version",
		Tags:        []string{"System"},
	}, func(context.Context, *struct{}) (*VersionOutput, error) {
		bi := buildinfo.Get()
		return &VersionOutput{Body: Version{Version: bi.Version, Commit: bi.Commit}}, nil
	})
}
