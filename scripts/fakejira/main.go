// Command fakejira serves the fake Jira of the tests (internal/jira/jiratest) as a
// program, for the end-to-end tests: over TLS with a certificate of its
// own certificate authority, which it writes to a file for the server's
// integrations.ca_file, in Data Center or Cloud mode. A plain HTTP admin endpoint,
// for the test script only, lists the issues with their comments and injects faults.
//
//	fakejira -addr :8443 -admin :8095 -hosts fakejira,localhost -ca-out /var/lib/fakejira/ca.pem
//
// Admin endpoint (JSON):
//
//	GET  /healthz                 200 once the CA file is written
//	GET  /issues                  the issues in the order of creation
//	GET  /requests                the requests received (method and path)
//	POST /fail     {"path": "<regexp>", "status": 504, "after": true}
//	                              the next matching request fails; with after, it is
//	                              carried out first (the effect happened, the client
//	                              does not know it)
//	POST /delete   {"key": "SEC-1"}
//	POST /status   {"key": "SEC-1", "status": "In Progress", "assignee": "Dev"}
//
// Credentials: jiratest.Email and jiratest.Token. Never expose it beyond a test.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fakejira:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", ":8443", "address of the fake Jira (TLS)")
	admin := flag.String("admin", ":8095", "address of the admin endpoint (plain HTTP)")
	kind := flag.String("kind", "data_center", "data_center or cloud")
	strict := flag.Bool("strict", true, "refuse searches that name an unknown issue ID, like some Data Center versions")
	hosts := flag.String("hosts", "fakejira,localhost", "comma-separated names and addresses of the certificate")
	caOut := flag.String("ca-out", "", "file to write the certificate authority to (PEM)")
	health := flag.String("healthcheck", "", "check the admin endpoint at this URL and exit (for the container)")
	flag.Parse()

	if *health != "" {
		return healthcheck(*health)
	}
	if *kind != "data_center" && *kind != "cloud" {
		return fmt.Errorf("-kind must be data_center or cloud, not %q", *kind)
	}
	caPEM, leaf, err := certificates(strings.Split(*hosts, ","))
	if err != nil {
		return err
	}

	fake := jiratest.NewUnstarted(*kind == "cloud")
	fake.StrictSearch = *strict
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return err
	}
	_ = fake.Listener.Close()
	fake.Listener = ln
	fake.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf}}
	fake.StartTLS()
	defer fake.Close()

	var ready atomic.Bool
	if *caOut != "" {
		if err := writeFile(*caOut, caPEM); err != nil {
			return err
		}
	}
	ready.Store(true)

	srv := &http.Server{Addr: *admin, Handler: adminHandler(fake, &ready), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	slog.Info("fake Jira started", slog.String("kind", *kind), slog.String("addr", *addr), slog.String("admin", *admin))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// certificates returns a new certificate authority (PEM) and a server certificate
// for hosts signed by it. Both live for a week and exist only in memory and the CA
// file.
func certificates(hosts []string) ([]byte, tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakejira test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	if ca, err = x509.ParseCertificate(caDER); err != nil {
		return nil, tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: hosts[0]},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return caPEM, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// writeFile replaces path atomically, so that a reader never sees half a file.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ca-*.pem")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func healthcheck(url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check: HTTP %d", resp.StatusCode)
	}
	return nil
}

// issueView is an issue as the admin endpoint lists it.
type issueView struct {
	ID          string   `json:"id"`
	Key         string   `json:"key"`
	Project     string   `json:"project"`
	IssueType   string   `json:"issue_type"`
	Summary     string   `json:"summary"`
	Description string   `json:"description"`
	Status      string   `json:"status"`
	Assignee    string   `json:"assignee"`
	Comments    []string `json:"comments"`
}

var statuses = map[string]jiratest.Status{
	jiratest.ToDo.Name: jiratest.ToDo, jiratest.InProgress.Name: jiratest.InProgress, jiratest.Done.Name: jiratest.Done,
}

func adminHandler(fake *jiratest.Server, ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("GET /issues", func(w http.ResponseWriter, _ *http.Request) {
		out := []issueView{}
		for _, is := range fake.Issues() { //nolint:gocritic // a copy per issue of a test tool does not matter
			out = append(out, issueView{
				ID: is.ID, Key: is.Key, Project: is.Project, IssueType: is.IssueType, Summary: is.Summary,
				Description: is.Description, Status: is.Status.Name, Assignee: is.Assignee,
				Comments: append([]string{}, is.Comments...),
			})
		}
		slices.SortFunc(out, func(a, b issueView) int { return strings.Compare(a.ID, b.ID) })
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /requests", func(w http.ResponseWriter, _ *http.Request) {
		type request struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		}
		out := []request{}
		for _, r := range fake.Requests() {
			out = append(out, request{Method: r.Method, Path: r.Path})
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /fail", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Path   string `json:"path"`
			Status int    `json:"status"`
			After  bool   `json:"after"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		if _, err := regexp.Compile(in.Path); err != nil || in.Status < 400 || in.Status > 599 {
			http.Error(w, "path must be a regexp and status 4xx or 5xx", http.StatusBadRequest)
			return
		}
		if in.After {
			fake.FailAfter(in.Path, in.Status)
		} else {
			fake.Fail(in.Path, in.Status, "")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /delete", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key string `json:"key"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		fake.Delete(in.Key)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /status", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Key      string `json:"key"`
			Status   string `json:"status"`
			Assignee string `json:"assignee"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		st, ok := statuses[in.Status]
		if !ok {
			http.Error(w, "unknown status", http.StatusBadRequest)
			return
		}
		fake.SetStatus(in.Key, st, in.Assignee)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(v); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("writing a response", slog.Any("error", err))
	}
}
