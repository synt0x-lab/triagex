package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPortedLicenses checks that the license of every piece of ported code exists and
// is recognized and allowed.
func TestPortedLicenses(t *testing.T) {
	for _, p := range ported {
		text, err := os.ReadFile(filepath.Join("..", "..", p.license))
		if err != nil {
			t.Fatal(err)
		}
		c := component{
			Kind: "ported code", Name: p.name, Version: p.version,
			Files: []file{{Name: filepath.Base(p.license), Text: string(text)}},
		}
		if problems := check(&c); len(problems) > 0 {
			t.Errorf("%s: %v", p.name, problems)
		}
		if len(c.Licenses) != 1 || c.Licenses[0] != "BSD-2-Clause" {
			t.Errorf("%s: licenses %v, want BSD-2-Clause", p.name, c.Licenses)
		}
	}
}
