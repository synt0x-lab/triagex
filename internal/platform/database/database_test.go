package database

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/synt0x-lab/triagex/internal/config"
)

func TestDSNSecureDefaults(t *testing.T) {
	t.Parallel()

	cfg := config.Default().Database
	cfg.Password = "p@ss:word/"

	dsn := DSN(cfg)

	for _, want := range []string{
		"parseTime=true",
		"collation=utf8mb4_0900_ai_ci",
		"tls=preferred",
		"STRICT_ALL_TABLES",
		"clientFoundRows=true",
		"@tcp(localhost:3306)/triagex",
	} {
		if !strings.Contains(dsn, want) {
			t.Errorf("DSN missing %q: %s", want, dsn)
		}
	}
	if strings.Contains(dsn, "multiStatements=true") {
		t.Errorf("DSN must not enable multiStatements: %s", dsn)
	}
}

func TestContainsPattern(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"":         "%%",
		"pay":      "%pay%",
		"100%":     `%100\%%`,
		"a_b":      `%a\_b%`,
		`back\sl`:  `%back\\sl%`,
		`\%_mixed`: `%\\\%\_mixed%`,
	}
	for in, want := range tests {
		if got := ContainsPattern(in); got != want {
			t.Errorf("ContainsPattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPrefixPattern(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"":              "%",
		"pkg:npm/":      "pkg:npm/%",
		"pkg:npm/a_b%c": `pkg:npm/a\_b\%c%`,
	}
	for in, want := range tests {
		if got := PrefixPattern(in); got != want {
			t.Errorf("PrefixPattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMigrationsEmbedded(t *testing.T) {
	t.Parallel()

	files, err := fs.Glob(Migrations(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no embedded migrations found")
	}
}
