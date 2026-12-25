package config

import "testing"

func TestByteSize(t *testing.T) {
	t.Parallel()
	tests := map[string]ByteSize{
		"1024":       1024,
		"0":          0,
		"512KiB":     512 * KiB,
		"256MiB":     256 * MiB,
		"256 mb":     256 * MiB,
		"1GiB":       GiB,
		"2G":         2 * GiB,
		" 10 B ":     10,
		"100KB":      100 * KiB,
		"3m":         3 * MiB,
		"8589934592": 8 * GiB,
	}
	for in, want := range tests {
		var got ByteSize
		if err := got.UnmarshalText([]byte(in)); err != nil || got != want {
			t.Errorf("UnmarshalText(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "MiB", "-1", "1.5GiB", "1TB", "lots", "99999999999GiB"} {
		var got ByteSize
		if err := got.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("UnmarshalText(%q) = %d; want an error", bad, got)
		}
	}
	for b, want := range map[ByteSize]string{256 * MiB: "256MiB", GiB: "1GiB", 1536: "1536B", 3 * KiB: "3KiB", 0: "0B"} {
		if got := b.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int64(b), got, want)
		}
	}
}

func TestLoadImportSettingsFromEnv(t *testing.T) {
	t.Parallel()
	cfg, err := Load(LoadOptions{Environ: environ(
		"TRIAGEX_IMPORT__MAX_UPLOAD_SIZE=64MiB",
		"TRIAGEX_IMPORT__MAX_REPORT_SIZE=2147483648",
		"TRIAGEX_JOBS__WORKERS=4",
		"TRIAGEX_STORAGE__PATH=/var/lib/triagex",
	)})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Import.MaxUploadSize != 64*MiB || cfg.Import.MaxReportSize != 2*GiB || cfg.Jobs.Workers != 4 || cfg.Storage.Path != "/var/lib/triagex" {
		t.Errorf("import/jobs/storage = %+v %+v %+v", cfg.Import, cfg.Jobs, cfg.Storage)
	}
	def := Default()
	if def.Import.MaxUploadSize != 256*MiB || def.Import.MaxReportSize != GiB {
		t.Errorf("defaults changed: %+v", def.Import)
	}
	if _, err := Load(LoadOptions{Environ: environ("TRIAGEX_IMPORT__MAX_UPLOAD_SIZE=huge")}); err == nil {
		t.Error("invalid size accepted")
	}
}
