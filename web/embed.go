// Package web embeds the built web UI (a React single-page application) into the
// Go binary. The sources live next to this file; `task web:build` (run by
// `task build`) writes the production build to dist/.
package web

import (
	"embed"
	"io/fs"
)

// dist always contains at least the committed placeholder dist/.gitkeep, so that
// the package compiles without a frontend build (backend-only development, CI
// jobs without Node.js).
//
//go:embed all:dist
var dist embed.FS

// Dist returns the built web UI rooted at dist/, or nil if this binary was built
// without it.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // Unreachable: "dist" is a valid, embedded path.
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}
