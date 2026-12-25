package jira

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

func testSite(t *testing.T, cloud bool) (*site, *jiratest.Server) {
	t.Helper()
	srv := jiratest.New(t, cloud)
	s := &site{http: outbound.New(srv.ClientConfig()), baseURL: srv.URL, kind: KindDataCenter, token: jiratest.Token}
	if cloud {
		s.kind, s.email = KindCloud, jiratest.Email
	}
	return s, srv
}

func TestClientBothKinds(t *testing.T) {
	t.Parallel()
	for _, cloud := range []bool{true, false} {
		st, srv := testSite(t, cloud)
		ctx := t.Context()
		acc, err := st.myself(ctx)
		if err != nil || acc.DisplayName != "TriageX Bot" {
			t.Fatalf("cloud=%v myself = %+v, %v", cloud, acc, err)
		}
		ps, err := st.projects(ctx)
		if err != nil || len(ps) != 2 || ps[0].Key != "OPS" || ps[1].Key != "SEC" {
			t.Fatalf("cloud=%v projects = %+v, %v", cloud, ps, err)
		}
		types, err := st.issueTypes(ctx, "SEC")
		if err != nil || len(types) != 2 || types[0].Name != "Bug" || len(types[0].Statuses) != 3 {
			t.Fatalf("cloud=%v issue types = %+v, %v", cloud, types, err)
		}
		c, err := st.createIssue(ctx, newIssue{Project: "SEC", IssueTypeID: "1", Summary: "s", Description: "d"})
		if err != nil || c.Key != "SEC-1" {
			t.Fatalf("cloud=%v create = %+v, %v", cloud, c, err)
		}
		srv.SetStatus("SEC-1", jiratest.InProgress, "Grace")
		found, err := st.search(ctx, []string{c.ID, "99999"})
		if err != nil || len(found) != 1 || found[0].StatusCategory != "indeterminate" || found[0].Assignee != "Grace" {
			t.Fatalf("cloud=%v search = %+v, %v", cloud, found, err)
		}
		if err := st.comment(ctx, c.ID, "hello"); err != nil {
			t.Fatal(err)
		}
		moved, err := st.transitionTo(ctx, c.ID, "done")
		if err != nil || !moved || srv.Issues()["SEC-1"].Status != jiratest.Done {
			t.Fatalf("cloud=%v transition = %v, %v", cloud, moved, err)
		}
		moved, err = st.transitionTo(ctx, c.ID, "Closed")
		if err != nil || moved {
			t.Fatalf("cloud=%v transition to an unknown status = %v, %v", cloud, moved, err)
		}
		if _, ok, err := st.issue(ctx, "99999"); ok || err != nil {
			t.Fatalf("cloud=%v missing issue: %v, %v", cloud, ok, err)
		}
	}
}

func TestClientErrors(t *testing.T) {
	t.Parallel()
	st, srv := testSite(t, true)
	ctx := t.Context()

	wrong := *st
	wrong.token = "wrong"
	_, err := wrong.myself(ctx)
	if classify(err).Reason != RemoteUnauthorized {
		t.Errorf("wrong token: %v", err)
	}

	_, err = st.createIssue(ctx, newIssue{Project: "NOPE", IssueTypeID: "1", Summary: "s"})
	if re := classify(err); re.Reason != RemoteRejected || strings.Join(re.Fields, ",") != "project" {
		t.Errorf("rejected issue: %+v", re)
	}

	srv.Fail("/myself", http.StatusTooManyRequests, "30")
	_, err = st.myself(ctx)
	var oe *outbound.Error
	if !errors.As(err, &oe) || oe.RetryAfter != 30*time.Second || classify(err).Reason != RemoteRateLimited {
		t.Errorf("rate limit: %v", err)
	}
	if jobs.IsPermanent(jobError(err)) {
		t.Errorf("a rate-limited job is not retried: %v", err)
	}
	_, err = st.createIssue(ctx, newIssue{Project: "NOPE", IssueTypeID: "1", Summary: "s"})
	if !jobs.IsPermanent(jobError(err)) {
		t.Errorf("a rejected issue is retried: %v", err)
	}

	// The fake listens on loopback: without the allowlist, the policy refuses it.
	strict := *st
	strict.http = outbound.New(outbound.Config{RootCAs: srv.ClientConfig().RootCAs})
	_, err = strict.myself(ctx)
	if classify(err).Reason != RemoteRefused {
		t.Errorf("loopback without allowlist: %v", err)
	}
	if !strings.Contains(describe(err), "integrations.allowed_networks") {
		t.Errorf("describe = %q", describe(err))
	}
}

func TestStrictSearchFallsBack(t *testing.T) {
	t.Parallel()
	st, srv := testSite(t, false)
	srv.StrictSearch = true
	c, err := st.createIssue(t.Context(), newIssue{Project: "OPS", IssueTypeID: "2", Summary: "s"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.search(t.Context(), []string{c.ID, "99999"})
	if status(err) != http.StatusBadRequest {
		t.Fatalf("strict search: %v, want 400", err)
	}
}
