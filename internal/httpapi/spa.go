package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

const (
	spaIndex = "index.html"
	// spaAssetsDir holds Vite's content-hashed build output, which never changes
	// under the same name and can therefore be cached forever.
	spaAssetsDir      = "assets/"
	cacheImmutable    = "public, max-age=31536000, immutable"
	cacheRevalidate   = "no-cache"
	defaultAssetCType = "application/octet-stream"
)

// spaContentTypes maps file extensions to content types. An explicit table is
// used instead of mime.TypeByExtension, which consults the Windows registry and
// the host's mime.types and can therefore yield wrong types (e.g. text/plain for
// .js), which browsers reject because of X-Content-Type-Options: nosniff.
var spaContentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json",
	".webmanifest": "application/manifest+json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".webp":        "image/webp",
	".woff2":       "font/woff2",
	".txt":         "text/plain; charset=utf-8",
}

type spaFile struct {
	data        []byte
	etag        string
	contentType string
}

// spaHandler serves the embedded single-page application.
//
// Existing files are served directly. Other GET requests for HTML documents
// fall back to index.html so that client-side routes survive a page reload.
// Requests that are clearly not navigations (non-HTML Accept header, paths with
// a file extension, the /api/ namespace) get a 404 instead of the index page,
// so that missing assets and API typos fail loudly.
type spaHandler struct {
	files map[string]spaFile
}

// newSPAHandler loads all files of fsys into memory and precomputes their
// ETags. The build output is small (a few hundred KiB), so this trades a little
// memory for allocation-free, syscall-free serving.
func newSPAHandler(fsys fs.FS) (*spaHandler, error) {
	h := &spaHandler{files: make(map[string]spaFile)}

	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isPublicPath(name) {
			return nil
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		ctype, ok := spaContentTypes[path.Ext(name)]
		if !ok {
			ctype = defaultAssetCType
		}
		h.files[name] = spaFile{
			data:        data,
			etag:        `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`,
			contentType: ctype,
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("loading web UI assets: %w", err)
	}
	if _, ok := h.files[spaIndex]; !ok {
		return nil, errors.New("loading web UI assets: index.html not found")
	}
	return h, nil
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	// path.Clean on a rooted path removes any ".." segments.
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = spaIndex
	}

	if f, ok := h.files[name]; ok {
		h.serve(w, r, name, f)
		return
	}

	if isNavigation(r, name) {
		h.serve(w, r, spaIndex, h.files[spaIndex])
		return
	}
	http.NotFound(w, r)
}

func (h *spaHandler) serve(w http.ResponseWriter, r *http.Request, name string, f spaFile) {
	hdr := w.Header()
	hdr.Set("Content-Type", f.contentType)
	hdr.Set("ETag", f.etag)
	if strings.HasPrefix(name, spaAssetsDir) {
		hdr.Set("Cache-Control", cacheImmutable)
	} else {
		// index.html references the current hashed assets, so it (and the few
		// unhashed files such as the favicon) must be revalidated on every load.
		hdr.Set("Cache-Control", cacheRevalidate)
	}
	// ServeContent handles If-None-Match, HEAD and range requests. The zero
	// modtime disables Last-Modified handling: embedded files have no mtime.
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(f.data))
}

// isNavigation reports whether a request for a non-existent file is a browser
// navigation to a client-side route.
func isNavigation(r *http.Request, name string) bool {
	if name == "api" || strings.HasPrefix(name, "api/") {
		return false
	}
	if path.Ext(name) != "" {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// isPublicPath excludes dotfiles such as the dist/.gitkeep placeholder.
func isPublicPath(name string) bool {
	for seg := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}
