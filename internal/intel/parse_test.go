package intel

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"time"
)

// kevDoc is a catalog in the form CISA publishes it (fields as of 2026-12).
const kevDoc = `{
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.08",
    "dateReleased": "2026-12-08T17:37:16.9325Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": "Apache Log4j2 contains a vulnerability where JNDI features do not protect against attacker-controlled JNDI-related endpoints.",
            "requiredAction": "For all affected software assets for which updates exist, apply updates per vendor instructions.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://logging.apache.org/log4j/2.x/security.html",
            "cwes": ["CWE-20", "CWE-400", "CWE-502"]
        },
        {
            "cveID": "CVE-2026-145693",
            "vendorProject": "Microsoft",
            "product": "Exchange Server",
            "vulnerabilityName": "Microsoft Exchange Server Cross-site Scripting Vulnerability",
            "dateAdded": "2026-12-07",
            "shortDescription": "…",
            "requiredAction": "Apply mitigations per vendor instructions.",
            "dueDate": "2026-12-28",
            "knownRansomwareCampaignUse": "Unknown",
            "forensicTriage": "No",
            "notes": "",
            "cwes": []
        }
    ]
}`

func TestParseKEV(t *testing.T) {
	f, err := ParseKEV([]byte(kevDoc))
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != "2026.12.08" || !f.Released.Equal(time.Date(2026, 12, 8, 17, 37, 16, 932500000, time.UTC)) || len(f.Entries) != 2 {
		t.Fatalf("file = %+v", f)
	}
	e := f.Entries[0]
	if e.CVE != "CVE-2021-44228" || !e.Ransomware || e.Vendor != "Apache" || e.Product != "Log4j2" ||
		!e.DateAdded.Equal(time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)) || !e.DueDate.Equal(time.Date(2021, 12, 24, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("entry = %+v", e)
	}
	if f.Entries[1].Ransomware || f.Entries[1].CVE != "CVE-2026-145693" {
		t.Errorf("second entry = %+v", f.Entries[1])
	}
}

func TestParseKEVRejects(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"not json":       func(string) string { return "<html>" },
		"count mismatch": func(s string) string { return strings.Replace(s, `"count": 2`, `"count": 3`, 1) },
		"no count":       func(s string) string { return strings.Replace(s, `"count": 2,`, ``, 1) },
		"bad cve":        func(s string) string { return strings.Replace(s, "CVE-2021-44228", "CVE-21-1", 1) },
		"duplicate":      func(s string) string { return strings.Replace(s, "CVE-2026-145693", "CVE-2021-44228", 1) },
		"bad date added": func(s string) string { return strings.Replace(s, "2021-12-10", "10/12/2021", 1) },
		"bad released":   func(s string) string { return strings.Replace(s, "2026-12-08T17:37:16.9325Z", "yesterday", 1) },
		"no entries": func(string) string {
			return `{"catalogVersion":"x","dateReleased":"2026-12-08T00:00:00Z","count":0,"vulnerabilities":[]}`
		},
		"wrong type":      func(s string) string { return strings.Replace(s, `"count": 2`, `"count": "2"`, 1) },
		"vulns not array": func(string) string { return `{"catalogVersion":"x","dateReleased":"2026-12-08T00:00:00Z","count":0}` },
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKEV([]byte(mutate(kevDoc)))
			var fe *FileError
			if !errors.As(err, &fe) || fe.Kind != KindKEV {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestCut(t *testing.T) {
	if got := cut("a\x00b\tc\xff  ", 10); got != "a b c�" {
		t.Errorf("cut = %q", got)
	}
	if got := cut(strings.Repeat("é", 300), 255); len([]rune(got)) != 255 {
		t.Errorf("cut length = %d", len([]rune(got)))
	}
}

// epssDoc is the start of a real EPSS file (2026-12-08).
const epssDoc = "#model_version:v2026.06.15,score_date:2026-12-08T12:00:19Z\n" +
	"cve,epss,percentile\n" +
	"CVE-1999-0001,0.04753,0.92157\n" +
	"CVE-1999-0002,0.27858,0.98148\n" +
	"CVE-2021-44228,0.94358,0.99962\n" +
	"CVE-2024-0001,0.1,0.5\n" +
	"CVE-2024-0002,4e-05,4e-05\n"

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestParseEPSS(t *testing.T) {
	for name, data := range map[string][]byte{"plain": []byte(epssDoc), "gzip": gz(t, epssDoc)} {
		t.Run(name, func(t *testing.T) {
			f, err := ParseEPSS(data)
			if err != nil {
				t.Fatal(err)
			}
			if f.Model != "v2026.06.15" || !f.ScoreDate.Equal(time.Date(2026, 12, 8, 12, 0, 19, 0, time.UTC)) || len(f.Scores) != 5 {
				t.Fatalf("file = %+v", f)
			}
			want := []EPSSScore{
				{"CVE-1999-0001", 4753, 92157},
				{"CVE-1999-0002", 27858, 98148},
				{"CVE-2021-44228", 94358, 99962},
				{"CVE-2024-0001", 10000, 50000},
				{"CVE-2024-0002", 4, 4}, // real files write the smallest scores with an exponent
			}
			for i, w := range want {
				if f.Scores[i] != w {
					t.Errorf("score %d = %+v, want %+v", i, f.Scores[i], w)
				}
			}
		})
	}
	// The older comment form.
	old := strings.Replace(epssDoc, "2026-12-08T12:00:19Z", "2025-03-15T00:00:00+0000", 1)
	if f, err := ParseEPSS([]byte(old)); err != nil || !f.ScoreDate.Equal(time.Date(2025, 3, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("old form: %+v, %v", f, err)
	}
}

func TestParseEPSSRejects(t *testing.T) {
	for name, data := range map[string]string{
		"empty":         "",
		"no comment":    "cve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"no score date": "#model_version:v1\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n",
		"bad header":    "#score_date:2026-12-08\ncve,score\nCVE-1999-0001,0.1\n",
		"no rows":       "#score_date:2026-12-08\ncve,epss,percentile\n",
		"bad cve":       "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1,0.1,0.2\n",
		"out of range":  "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,1.5,0.2\n",
		"negative":      "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,-0.1,0.2\n",
		"hexadecimal":   "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,0x1p-4,0.2\n",
		"infinity":      "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,Inf,0.2\n",
		"nan":           "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,NaN,0.2\n",
		"duplicate":     "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\nCVE-1999-0001,0.1,0.2\n",
		"short row":     "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,0.1\n",
		"long line":     "#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,0.1," + strings.Repeat("1", 5000) + "\n",
		"broken gzip":   "\x1f\x8b\x08\x00broken",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseEPSS([]byte(data))
			var fe *FileError
			if !errors.As(err, &fe) || fe.Kind != KindEPSS {
				t.Errorf("err = %v", err)
			}
		})
	}
	// A truncated gzip stream (a download cut short) is refused, not loaded in part.
	full := gz(t, epssDoc+strings.Repeat("CVE-2025-1000,0.1,0.2\n", 1)+"CVE-2025-1001,0.1,0.2\n")
	if _, err := ParseEPSS(full[:len(full)-10]); err == nil {
		t.Error("a truncated gzip file was accepted")
	}
}

func TestBand(t *testing.T) {
	for _, c := range []struct{ epss, band int32 }{
		{0, 0},
		{999, 0},
		{1000, 1},
		{4753, 4},
		{9999, 9},
		{10000, 10},
		{14999, 10},
		{15000, 15},
		{27858, 25},
		{50000, 50},
		{94358, 90},
		{99999, 95},
		{100000, 100},
	} {
		if got := Band(c.epss); got != c.band {
			t.Errorf("Band(%d) = %d, want %d", c.epss, got, c.band)
		}
	}
	// Every band is a value Band can return, so that a filter on it is exact.
	for _, b := range Bands {
		v := b * 1000
		if Band(v) != b {
			t.Errorf("band %d is not the floor of its own score", b)
		}
	}
}

func TestParseBand(t *testing.T) {
	for in, want := range map[string]int32{"0": 0, "0.05": 5, "0.1": 10, "0.10": 10, "0.25": 25, "1": 100, "1.00": 100} {
		if got, ok := ParseBand(in); !ok || got != want {
			t.Errorf("ParseBand(%q) = %d, %v", in, got, ok)
		}
	}
	for _, in := range []string{"0.12", "0.051", "1.5", "-0.1", "x", "", "0.333", "5e-1", "0x1p-1", "NaN", ".5", "+0.5", " 0.5", "0.50 "} {
		if _, ok := ParseBand(in); ok {
			t.Errorf("ParseBand(%q) accepted", in)
		}
	}
	if FormatBand(5) != "0.05" || FormatBand(100) != "1.00" || FormatScore(4753) != "0.04753" || FormatScore(100000) != "1.00000" {
		t.Error("formatting")
	}
}

func FuzzParseEPSS(f *testing.F) {
	f.Add([]byte(epssDoc))
	f.Add([]byte("#score_date:2026-12-08\ncve,epss,percentile\nCVE-1999-0001,0.1,0.2\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := ParseEPSS(data)
		if err != nil {
			return
		}
		for _, s := range file.Scores {
			if s.EPSS < 0 || s.EPSS > EPSSScale || s.Percentile < 0 || s.Percentile > EPSSScale || !ValidCVE(s.CVE) {
				t.Fatalf("invalid score accepted: %+v", s)
			}
		}
	})
}

func FuzzParseKEV(f *testing.F) {
	f.Add([]byte(kevDoc))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := ParseKEV(data)
		if err != nil {
			return
		}
		for i := range file.Entries {
			e := &file.Entries[i]
			if !ValidCVE(e.CVE) || len([]rune(e.Name)) > kevTextSize || len([]rune(e.RequiredAction)) > kevActionSize {
				t.Fatalf("invalid entry accepted: %+v", e)
			}
		}
	})
}
