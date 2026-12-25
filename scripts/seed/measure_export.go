package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
)

// measureExport times exports of the findings list on the seeded database
// through the real handler: a local HTTP server streams each export to a client that
// discards it. It reports the time to the first byte and to the last, the size, and
// the peak heap of the process while the export ran. Every export is audited, so the
// audit key ring must be installed.
func measureExport(ctx context.Context, db *sql.DB, out io.Writer) error {
	products, total, err := smallestProducts(ctx, db, finding.DefaultExportMaxRows)
	if err != nil {
		return err
	}
	var bigProduct int64
	var bigCount int
	if err := db.QueryRowContext(ctx,
		"SELECT product_id, COUNT(*) FROM findings GROUP BY product_id ORDER BY COUNT(*) DESC LIMIT 1").Scan(&bigProduct, &bigCount); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d products with %d findings (smallest first); largest product %d with %d findings\n\n",
		len(products), total, bigProduct, bigCount)

	svc := finding.NewService(finding.Options{DB: db, Authorizer: authz.System{}, QueryTimeout: 10 * time.Second})
	router := chi.NewMux()
	api := humachi.New(router, huma.DefaultConfig("measure", "0"))
	api.UseMiddleware(func(hctx huma.Context, next func(huma.Context)) {
		next(huma.WithContext(hctx, auth.WithPrincipal(hctx.Context(), auth.Principal{UserID: 1, Username: "measure"})))
	})
	v1.Register(api, v1.Deps{Findings: svc, Export: v1.ExportConfig{PublicURL: "https://triagex.example.com"}})
	server := httptest.NewServer(router)
	defer server.Close()

	productQuery := url.Values{}
	for _, id := range products {
		productQuery.Add("product_id", strconv.FormatInt(id, 10))
	}
	big := "product_id=" + strconv.FormatInt(bigProduct, 10)
	cases := []struct{ name, query string }{
		{"global, no filter (refused)", "output=csv"},
		{"largest product (refused unless small)", "output=csv&" + big},
		{"largest product, critical", "output=csv&severity=critical&" + big},
		{"100k over many products, CSV, -severity", "output=csv&" + productQuery.Encode()},
		{"100k over many products, CSV, id", "output=csv&sort=id&" + productQuery.Encode()},
		{"100k over many products, JSON, -severity", "output=json&" + productQuery.Encode()},
		{"100k over many products, CSV, active", "output=csv&triage=active&" + productQuery.Encode()},
	}
	fmt.Fprintf(out, "%-45s %6s %8s %10s %10s %8s %12s\n", "case", "status", "lines", "first byte", "total", "MB", "peak heap MB")
	for _, c := range cases {
		res, err := timeExport(ctx, server.URL+"/findings/export?"+c.query)
		if err != nil {
			return fmt.Errorf("%s: %w", c.name, err)
		}
		fmt.Fprintf(out, "%-45s %6d %8d %10s %10s %8.1f %12.1f\n", c.name, res.status, res.lines,
			res.firstByte.Round(time.Millisecond), res.total.Round(time.Millisecond),
			float64(res.bytes)/1e6, float64(res.peakHeap)/1e6)
	}
	return nil
}

// smallestProducts returns products, fewest findings first, until max findings: the
// largest export the limit allows, spread over many products.
func smallestProducts(ctx context.Context, db *sql.DB, maxFindings int) ([]int64, int, error) {
	rows, err := db.QueryContext(ctx, "SELECT product_id, COUNT(*) FROM findings GROUP BY product_id ORDER BY COUNT(*), product_id")
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var products []int64
	total := 0
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, 0, err
		}
		if total+n > maxFindings {
			break
		}
		products, total = append(products, id), total+n
	}
	return products, total, rows.Err()
}

type exportTiming struct {
	status           int
	firstByte, total time.Duration
	bytes            int64
	// lines counts the line breaks: the rows of a CSV export plus its header.
	lines    int
	peakHeap uint64
}

// lineCounter counts the line breaks written to it.
type lineCounter struct{ n int }

func (c *lineCounter) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			c.n++
		}
	}
	return len(p), nil
}

// timeExport downloads an export, sampling the heap of the process meanwhile.
func timeExport(ctx context.Context, target string) (exportTiming, error) {
	runtime.GC()
	var peak atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		var m runtime.MemStats
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			select {
			case <-done:
				return
			case <-tick.C:
			}
		}
	})
	defer func() {
		close(done)
		wg.Wait()
	}()

	var res exportTiming
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return res, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	res.status = resp.StatusCode
	var first [1]byte
	n, err := io.ReadFull(resp.Body, first[:])
	res.firstByte = time.Since(start)
	if err != nil && n == 0 && !errors.Is(err, io.EOF) {
		return res, err
	}
	var lines lineCounter
	rest, err := io.Copy(&lines, resp.Body)
	if err != nil {
		return res, err
	}
	res.total, res.bytes, res.lines, res.peakHeap = time.Since(start), int64(n)+rest, lines.n, peak.Load()
	return res, nil
}
