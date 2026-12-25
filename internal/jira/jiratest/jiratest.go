// Package jiratest is a fake Jira for tests: the parts of the REST API
// version 2 that TriageX uses, for Cloud (basic authentication, enhanced search) and
// Data Center (bearer tokens, classic search). It runs over TLS on loopback, so that
// tests reach it through the hardened outbound client with a loopback allowlist.
package jiratest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

// Credentials the fake accepts.
const (
	Email = "bot@example.com"
	Token = "test-jira-token"
)

// Status is a workflow status of the fake.
type Status struct {
	Name     string
	Category string // new, indeterminate or done
}

// Workflow statuses of every issue type.
var (
	ToDo       = Status{"To Do", "new"}
	InProgress = Status{"In Progress", "indeterminate"}
	Done       = Status{"Done", "done"}
)

// Issue is an issue of the fake.
type Issue struct {
	ID          string
	Key         string
	Project     string
	IssueType   string
	Summary     string
	Description string
	Status      Status
	Assignee    string
	Comments    []string
}

// Request is a request the fake received.
type Request struct {
	Method string
	Path   string
	Body   string
}

// Server is the fake Jira.
type Server struct {
	*httptest.Server
	// Cloud selects basic authentication and the enhanced search.
	Cloud bool

	mu sync.Mutex
	// token is the accepted token; echo: see Echo.
	token  string
	echo   bool
	issues map[string]*Issue
	nextID int
	// counters numbers the issues of each project; Jira never reuses a key.
	counters map[string]int
	requests []Request
	failures []failure
	// StrictSearch refuses searches that name an unknown ID (400), like some
	// Data Center versions.
	StrictSearch bool
}

type failure struct {
	path       *regexp.Regexp
	status     int
	retryAfter string
	// after: the request is carried out first, then answered with status, like a
	// gateway that gave up waiting (504) or lost the answer (502).
	after bool
}

// New starts a fake Jira of the kind (cloud or data_center) for a test, closed when
// the test ends.
func New(t *testing.T, cloud bool) *Server {
	t.Helper()
	s := Start(cloud)
	t.Cleanup(s.Close)
	return s
}

// Start starts a fake Jira of the kind outside a test (measurements, the end-to-end
// fake); the caller closes it.
func Start(cloud bool) *Server {
	s := NewUnstarted(cloud)
	s.StartTLS()
	return s
}

// NewUnstarted returns a fake Jira that is not started yet: the caller may replace
// its listener and TLS configuration, then calls StartTLS (scripts/fakejira).
func NewUnstarted(cloud bool) *Server {
	s := &Server{Cloud: cloud, token: Token, issues: map[string]*Issue{}, nextID: 10000, counters: map[string]int{}}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	return s
}

// ClientConfig is the outbound configuration that reaches the fake: its certificate
// and a loopback allowlist.
func (s *Server) ClientConfig() outbound.Config {
	return outbound.Config{
		AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
		RootCAs:         s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
}

// SetToken changes the token the fake accepts (Token until then).
func (s *Server) SetToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = token
}

// Echo makes every request without the right credentials fail with a text that repeats
// the credentials it had, as a careless proxy may.
func (s *Server) Echo() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.echo = true
}

// Fail makes the next request whose path matches pattern fail with status (and a
// Retry-After header when retryAfter is set).
func (s *Server) Fail(pattern string, status int, retryAfter string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, failure{path: regexp.MustCompile(pattern), status: status, retryAfter: retryAfter})
}

// FailAfter makes the next request whose path matches pattern succeed in the fake,
// but be answered with status: the effect happened, the client does not know it.
func (s *Server) FailAfter(pattern string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, failure{path: regexp.MustCompile(pattern), status: status, after: true})
}

// Requests returns the requests received so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Issues returns copies of the issues, by key.
func (s *Server) Issues() map[string]Issue {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]Issue, len(s.issues))
	for _, is := range s.issues {
		c := *is
		c.Comments = slices.Clone(is.Comments)
		out[is.Key] = c
	}
	return out
}

// SetStatus changes the status and assignee of an issue.
func (s *Server) SetStatus(key string, st Status, assignee string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if is := s.byKey(key); is != nil {
		is.Status, is.Assignee = st, assignee
	}
}

// Delete removes an issue.
func (s *Server) Delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if is := s.byKey(key); is != nil {
		delete(s.issues, is.ID)
	}
}

func (s *Server) byKey(key string) *Issue {
	for _, is := range s.issues {
		if is.Key == key {
			return is
		}
	}
	return nil
}

var (
	reIssueTypes  = regexp.MustCompile(`^/rest/api/2/issue/createmeta/([A-Z0-9_]+)/issuetypes$`)
	reStatuses    = regexp.MustCompile(`^/rest/api/2/project/([A-Z0-9_]+)/statuses$`)
	reProject     = regexp.MustCompile(`^/rest/api/2/project/([A-Z0-9_]+)$`)
	reIssue       = regexp.MustCompile(`^/rest/api/2/issue/(\d+|[A-Z][A-Z0-9_]*-\d+)$`)
	reComment     = regexp.MustCompile(`^/rest/api/2/issue/(\d+)/comment$`)
	reTransitions = regexp.MustCompile(`^/rest/api/2/issue/(\d+)/transitions$`)
	reJQLIDs      = regexp.MustCompile(`^id in \(([0-9,]+)\)$`)
)

// projects of the fake: SEC with the issue types Bug (1) and Task (2), and OPS.
var projects = []map[string]string{{"id": "100", "key": "SEC", "name": "Security"}, {"id": "101", "key": "OPS", "name": "Operations"}}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, Request{Method: r.Method, Path: r.URL.Path, Body: string(body)})
	for i, f := range s.failures {
		if !f.path.MatchString(r.URL.Path) {
			continue
		}
		s.failures = slices.Delete(s.failures, i, i+1)
		if f.after {
			s.handle(httptest.NewRecorder(), r, body)
		}
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		http.Error(w, `{"errorMessages":["injected failure"]}`, f.status)
		return
	}
	s.handle(w, r, body)
}

// handle answers an authenticated request; s.mu is held.
func (s *Server) handle(w http.ResponseWriter, r *http.Request, body []byte) {
	if !s.authorized(r) {
		if s.echo {
			http.Error(w, "refused "+r.Header.Get("Authorization"), http.StatusUnauthorized)
			return
		}
		http.Error(w, `{"errorMessages":["unauthorized"]}`, http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet && r.Header.Get("X-Atlassian-Token") != "no-check" {
		http.Error(w, "XSRF check failed", http.StatusForbidden)
		return
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/rest/api/2/myself":
		writeJSON(w, map[string]string{"displayName": "TriageX Bot"})
	case r.Method == http.MethodGet && path == "/rest/api/2/project" && !s.Cloud:
		writeJSON(w, projects)
	case r.Method == http.MethodGet && path == "/rest/api/2/project/search" && s.Cloud:
		writeJSON(w, map[string]any{"values": projects, "isLast": true})
	case r.Method == http.MethodGet && reProject.MatchString(path):
		key := reProject.FindStringSubmatch(path)[1]
		for _, p := range projects {
			if p["key"] == key {
				writeJSON(w, p)
				return
			}
		}
		http.Error(w, `{"errorMessages":["No project"]}`, http.StatusNotFound)
	case r.Method == http.MethodGet && reIssueTypes.MatchString(path):
		types := []map[string]any{
			{"id": "1", "name": "Bug", "subtask": false},
			{"id": "2", "name": "Task", "subtask": false},
			{"id": "3", "name": "Sub-task", "subtask": true},
		}
		if s.Cloud {
			writeJSON(w, map[string]any{"issueTypes": types})
		} else {
			writeJSON(w, map[string]any{"values": types})
		}
	case r.Method == http.MethodGet && reStatuses.MatchString(path):
		statuses := []map[string]any{{"name": ToDo.Name}, {"name": InProgress.Name}, {"name": Done.Name}}
		writeJSON(w, []map[string]any{{"id": "1", "statuses": statuses}, {"id": "2", "statuses": statuses}})
	case r.Method == http.MethodPost && path == "/rest/api/2/issue":
		s.create(w, body)
	case r.Method == http.MethodPost && (s.Cloud && path == "/rest/api/2/search/jql" || !s.Cloud && path == "/rest/api/2/search"):
		s.search(w, body)
	case r.Method == http.MethodGet && reIssue.MatchString(path):
		idOrKey := reIssue.FindStringSubmatch(path)[1]
		is := s.issues[idOrKey]
		if is == nil {
			is = s.byKey(idOrKey)
		}
		if is == nil {
			http.Error(w, `{"errorMessages":["Issue does not exist"]}`, http.StatusNotFound)
			return
		}
		writeJSON(w, issueJSON(is))
	case r.Method == http.MethodPost && reComment.MatchString(path):
		is := s.issues[reComment.FindStringSubmatch(path)[1]]
		var c struct {
			Body string `json:"body"`
		}
		if is == nil || json.Unmarshal(body, &c) != nil {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		is.Comments = append(is.Comments, c.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]string{"id": strconv.Itoa(len(is.Comments))})
	case reTransitions.MatchString(path):
		s.transitions(w, r.Method, s.issues[reTransitions.FindStringSubmatch(path)[1]], body)
	default:
		http.Error(w, `{"errorMessages":["not found"]}`, http.StatusNotFound)
	}
}

func (s *Server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if s.Cloud {
		return h == "Basic "+base64.StdEncoding.EncodeToString([]byte(Email+":"+s.token))
	}
	return h == "Bearer "+s.token
}

func (s *Server) create(w http.ResponseWriter, body []byte) {
	var in struct {
		Fields struct {
			Project struct {
				Key string `json:"key"`
			} `json:"project"`
			IssueType struct {
				ID string `json:"id"`
			} `json:"issuetype"`
			Summary     string `json:"summary"`
			Description string `json:"description"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		http.Error(w, `{"errorMessages":["bad json"]}`, http.StatusBadRequest)
		return
	}
	f := in.Fields
	switch {
	case f.Project.Key != "SEC" && f.Project.Key != "OPS":
		http.Error(w, `{"errors":{"project":"valid project is required"}}`, http.StatusBadRequest)
		return
	case f.IssueType.ID != "1" && f.IssueType.ID != "2":
		http.Error(w, `{"errors":{"issuetype":"valid issue type is required"}}`, http.StatusBadRequest)
		return
	case f.Summary == "" || len([]rune(f.Summary)) > 255 || strings.ContainsAny(f.Summary, "\r\n"):
		http.Error(w, `{"errors":{"summary":"invalid summary"}}`, http.StatusBadRequest)
		return
	}
	is := s.add(f.Project.Key, f.IssueType.ID, f.Summary, f.Description)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]string{"id": is.ID, "key": is.Key, "self": "https://jira.invalid/rest/api/2/issue/" + is.ID})
}

// Add creates an issue in the fake as a person would in Jira (Bug, To Do).
func (s *Server) Add(project, summary string) Issue {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.add(project, "1", summary, "")
}

func (s *Server) add(project, issueType, summary, description string) *Issue {
	s.nextID++
	s.counters[project]++
	is := &Issue{
		ID: strconv.Itoa(s.nextID), Key: fmt.Sprintf("%s-%d", project, s.counters[project]), Project: project,
		IssueType: issueType, Summary: summary, Description: description, Status: ToDo,
	}
	s.issues[is.ID] = is
	return is
}

func (s *Server) search(w http.ResponseWriter, body []byte) {
	var in struct {
		JQL        string `json:"jql"`
		MaxResults int    `json:"maxResults"`
	}
	if err := json.Unmarshal(body, &in); err != nil || !reJQLIDs.MatchString(in.JQL) {
		http.Error(w, `{"errorMessages":["unsupported JQL"]}`, http.StatusBadRequest)
		return
	}
	issues := []map[string]any{}
	for _, id := range strings.Split(reJQLIDs.FindStringSubmatch(in.JQL)[1], ",") {
		is := s.issues[id]
		if is == nil {
			if s.StrictSearch {
				http.Error(w, `{"errorMessages":["An issue with id '`+id+`' does not exist"]}`, http.StatusBadRequest)
				return
			}
			continue
		}
		issues = append(issues, issueJSON(is))
	}
	writeJSON(w, map[string]any{"issues": issues})
}

func (s *Server) transitions(w http.ResponseWriter, method string, is *Issue, body []byte) {
	if is == nil {
		http.Error(w, "{}", http.StatusNotFound)
		return
	}
	all := map[string]Status{"11": ToDo, "21": InProgress, "31": Done}
	if method == http.MethodGet {
		list := []map[string]any{}
		for _, id := range []string{"11", "21", "31"} {
			if all[id] != is.Status {
				list = append(list, map[string]any{"id": id, "name": "Move to " + all[id].Name, "to": map[string]string{"name": all[id].Name}})
			}
		}
		writeJSON(w, map[string]any{"transitions": list})
		return
	}
	var in struct {
		Transition struct {
			ID string `json:"id"`
		} `json:"transition"`
	}
	if json.Unmarshal(body, &in) != nil {
		in.Transition.ID = ""
	}
	st, ok := all[in.Transition.ID]
	if !ok {
		http.Error(w, `{"errorMessages":["invalid transition"]}`, http.StatusBadRequest)
		return
	}
	is.Status = st
	w.WriteHeader(http.StatusNoContent)
}

func issueJSON(is *Issue) map[string]any {
	fields := map[string]any{
		"project": map[string]string{"key": is.Project},
		"status":  map[string]any{"name": is.Status.Name, "statusCategory": map[string]string{"key": is.Status.Category}},
	}
	if is.Assignee != "" {
		fields["assignee"] = map[string]string{"displayName": is.Assignee}
	}
	if is.Status.Category == "done" {
		fields["resolution"] = map[string]string{"name": "Done"}
	}
	return map[string]any{"id": is.ID, "key": is.Key, "fields": fields}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) //nolint:errchkjson // The fake's answers are maps and slices of strings.
}
