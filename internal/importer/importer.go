// Package importer is the import pipeline: upload → parse → resolve asset and
// version → deduplicate → persist.
//
// The parsers are in the subpackage parser and its format packages.
package importer

import (
	"slices"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/burp"
	"github.com/synt0x-lab/triagex/internal/importer/parser/cyclonedx"
	"github.com/synt0x-lab/triagex/internal/importer/parser/nessus"
	"github.com/synt0x-lab/triagex/internal/importer/parser/sarif"
	"github.com/synt0x-lab/triagex/internal/importer/parser/spdx"
	"github.com/synt0x-lab/triagex/internal/importer/parser/trivy"
	"github.com/synt0x-lab/triagex/internal/importer/parser/zap"
)

// Parsers returns the registry of all supported report formats.
func Parsers() *parser.Registry {
	return parser.NewRegistry(sarif.Parser{}, trivy.Parser{}, zap.JSONParser{}, zap.XMLParser{}, burp.Parser{}, nessus.Parser{},
		cyclonedx.Parser{}, spdx.Parser{})
}

// ScanFormats are the formats of scans: those of the parsers, and manual scans,
// which have no report. Sorted.
func ScanFormats() []parser.Format {
	out := append(Parsers().Formats(), parser.FormatManual)
	slices.Sort(out)
	return out
}
