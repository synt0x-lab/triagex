package importer

import (
	"slices"
	"testing"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

func TestParsers(t *testing.T) {
	t.Parallel()
	got := Parsers().Formats()
	want := []parser.Format{parser.FormatBurpXML, parser.FormatCycloneDX, parser.FormatNessus, parser.FormatSARIF, parser.FormatSPDX, parser.FormatTrivy, parser.FormatZAPJSON, parser.FormatZAPXML}
	if !slices.Equal(got, want) {
		t.Errorf("formats = %v, want %v", got, want)
	}
}
