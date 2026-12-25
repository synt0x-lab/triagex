//go:build integration

package httpapi_test

import (
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	v1 "github.com/synt0x-lab/triagex/internal/httpapi/v1"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestMeasureLoginTiming measures how long the login takes on every path that answers
// 401, for the comparison with a wrong password. It is a manual helper, not a check:
// wall-clock times would make a test flaky. TestLoginFailuresCostTheSame (package auth)
// is the check. Run it alone on an idle machine:
//
//	TRIAGEX_MEASURE_LOGIN=500 go test -tags integration -run TestMeasureLoginTiming -v ./internal/httpapi
func TestMeasureLoginTiming(t *testing.T) {
	samples, _ := strconv.Atoi(os.Getenv("TRIAGEX_MEASURE_LOGIN"))
	if samples < 1 {
		t.Skip("a manual measurement: set TRIAGEX_MEASURE_LOGIN to the samples per path")
	}
	db := dbtest.OpenMigrated(t)
	ctx := t.Context()
	idp := oidctest.New(t)
	cfg := config.Default().Auth
	cfg.OIDC.Issuer, cfg.OIDC.ClientID, cfg.OIDC.ClientSecret, cfg.OIDC.AllowHTTP = idp.URL, oidctest.ClientID, oidctest.ClientSecret, true
	// The limits are out of reach, so that no path turns into another one.
	cfg.LoginMaxFailures, cfg.ClientMaxFailures, cfg.SprayAlertFailures = math.MaxInt32, math.MaxInt32, math.MaxInt32
	// The clock stands still, so that the spraying detector runs once, in the warm-up.
	now := time.Now()
	svc := auth.NewService(auth.Options{
		DB: db, Config: cfg, Secrets: dbtest.Secrets(), PublicURL: "https://triagex.test", Now: func() time.Time { return now },
	})
	h, _, err := httpapi.NewRouter(httpapi.Options{Logger: slog.New(slog.DiscardHandler), Auth: svc, Cookie: v1.SessionCookie{Secure: true}})
	if err != nil {
		t.Fatal(err)
	}

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"person", "locked", "disabled", "nopassword", "linked"} {
		if _, err := svc.CreateUser(ctx, auth.NewUser{Username: name, DisplayName: name, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE users SET locked_until = ? WHERE username = 'locked'", now.Add(24*time.Hour))
	exec("UPDATE users SET disabled_at = ? WHERE username = 'disabled'", now)
	exec("UPDATE users SET password_hash = NULL WHERE username = 'nopassword'")
	exec("INSERT INTO users (kind, username, display_name) VALUES ('service', 'robot', 'Robot')")
	exec("INSERT INTO user_identities (user_id, issuer, subject, group_names, created_at) SELECT id, ?, 's-1', '[]', NOW(6) FROM users WHERE username = 'linked'", idp.URL)

	paths := []struct{ name, username, password string }{
		{"wrong password", "person", "not the password"},
		{"unknown user", "nobody", password},
		{"invalid username", "no such name!", password},
		{"locked", "locked", password},
		{"disabled", "disabled", password},
		{"no password", "nopassword", password},
		{"service account", "robot", password},
		{"SSO, right password", "linked", password},
		{"SSO, wrong password", "linked", "not the password"},
	}
	login := func(path int) time.Duration {
		body := fmt.Sprintf(`{"username":%q,"password":%q}`, paths[path].username, paths[path].password)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, httpapi.APIPrefix+"/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		start := time.Now()
		h.ServeHTTP(rec, req)
		took := time.Since(start)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %s", paths[path].name, rec.Code, rec.Body)
		}
		return took
	}

	t.Logf("first login of an unknown user after a start: %.2f ms, the second: %.2f ms", ms(login(1)), ms(login(1)))
	order := make([]int, 0, samples*len(paths))
	for i := range paths {
		for range 10 {
			login(i)
		}
		order = append(order, slices.Repeat([]int{i}, samples)...)
	}
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	times := make([][]time.Duration, len(paths))
	for _, i := range order {
		times[i] = append(times[i], login(i))
	}
	for i := range times {
		slices.Sort(times[i])
	}
	quantile := func(i int, q float64) float64 { return ms(times[i][int(q*float64(samples-1))]) }
	t.Logf("%-20s %8s %8s %8s %10s %8s", "path (ms)", "q1", "median", "q3", "difference", "slower")
	for i, p := range paths {
		// slower is how often a login of this path takes longer than one with a wrong
		// password: 50 % when the paths cannot be told apart.
		slower := 0
		for _, d := range times[i] {
			n, _ := slices.BinarySearch(times[0], d)
			slower += n
		}
		t.Logf("%-20s %8.3f %8.3f %8.3f %+10.3f %7.1f%%", p.name, quantile(i, 0.25), quantile(i, 0.5), quantile(i, 0.75),
			quantile(i, 0.5)-quantile(0, 0.5), 100*float64(slower)/float64(samples*samples))
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
