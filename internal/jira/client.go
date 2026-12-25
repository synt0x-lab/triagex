package jira

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/platform/outbound"
)

// Kind is the kind of a Jira site.
type Kind string

// Kinds.
const (
	// KindCloud is Jira Cloud: basic authentication with an account's e-mail address
	// and API token.
	KindCloud Kind = "cloud"
	// KindDataCenter is Jira Data Center or Server: a bearer personal access token.
	KindDataCenter Kind = "data_center"
)

// Kinds lists the kinds.
var Kinds = []Kind{KindCloud, KindDataCenter}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return slices.Contains(Kinds, k) }

// Limits of what TriageX reads from Jira.
const (
	maxProjects   = 1000
	projectPage   = 50
	maxIssueTypes = 200
	// searchBatch is the number of issues read by one search.
	searchBatch = 100
)

// site is a Jira site with credentials: the REST client of one connection. It uses
// version 2 of the REST API on both kinds: Cloud still serves it, and it takes plain
// text (wiki markup) where version 3 needs the Atlassian document format.
type site struct {
	http    *outbound.Client
	baseURL string
	kind    Kind
	email   string
	token   string
}

// remoteError is a failed Jira call: the classified transport error and, for
// rejected requests, the names of the fields Jira complained about.
type remoteError struct {
	op     string
	err    *outbound.Error
	fields []string
}

func (e *remoteError) Error() string {
	if len(e.fields) > 0 {
		return fmt.Sprintf("jira: %s: %v (fields %s)", e.op, e.err, strings.Join(e.fields, ", "))
	}
	return fmt.Sprintf("jira: %s: %v", e.op, e.err)
}

func (e *remoteError) Unwrap() error { return e.err }

// status returns the HTTP status of a failed call, 0 when there was none.
func status(err error) int {
	var oe *outbound.Error
	if errors.As(err, &oe) && oe.Kind == outbound.KindStatus {
		return oe.Status
	}
	return 0
}

// call sends a request to path (below the base URL) with an optional JSON body and
// decodes a JSON response into out (nil: ignore the body).
func (s *site) call(ctx context.Context, op, method, path string, query url.Values, body, out any) error {
	target := s.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader = http.NoBody
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("jira: %s: encoding the request: %w", op, err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return &remoteError{op: op, err: &outbound.Error{Kind: outbound.KindInvalidURL, Err: err}}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TriageX")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Jira Cloud refuses state-changing requests that look like browser requests
	// without this header (XSRF check).
	req.Header.Set("X-Atlassian-Token", "no-check")
	switch s.kind {
	case KindCloud:
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(s.email+":"+s.token)))
	default:
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.http.Do(req) //nolint:bodyclose // ReadBody closes it.
	if err != nil {
		var oe *outbound.Error
		if !errors.As(err, &oe) {
			oe = &outbound.Error{Kind: outbound.KindResponse, Err: err}
		}
		re := &remoteError{op: op, err: oe}
		if oe.Kind == outbound.KindStatus && oe.Status == http.StatusBadRequest {
			re.fields = errorFields(oe.Body)
		}
		return re
	}
	data, err := s.http.ReadBody(resp)
	if err != nil {
		var oe *outbound.Error
		errors.As(err, &oe)
		return &remoteError{op: op, err: oe}
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &remoteError{op: op, err: &outbound.Error{Kind: outbound.KindResponse, Sent: true, Err: errors.New("the response is not the expected JSON")}}
	}
	return nil
}

// errorFields returns the names of the fields in a Jira error response
// ({"errorMessages": [...], "errors": {"field": "message"}}), sorted, at most 10.
// Only the names are kept: the messages are Jira's text.
func errorFields(body []byte) []string {
	var e struct {
		Errors map[string]json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(body, &e) != nil {
		return nil
	}
	out := make([]string, 0, len(e.Errors))
	for k := range e.Errors {
		if len(k) <= 64 && fieldName.MatchString(k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out[:min(len(out), 10)]
}

// Account is the technical account of a connection.
type Account struct {
	DisplayName string
}

// myself returns the account the credentials belong to.
func (s *site) myself(ctx context.Context) (Account, error) {
	var out struct {
		DisplayName string `json:"displayName"`
	}
	if err := s.call(ctx, "reading the account", http.MethodGet, "/rest/api/2/myself", nil, nil, &out); err != nil {
		return Account{}, err
	}
	return Account{DisplayName: clip(out.DisplayName, 255)}, nil
}

// Project is a Jira project the account can see.
type Project struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// projects returns the projects the account can see, sorted by key, at most maxProjects.
func (s *site) projects(ctx context.Context) ([]Project, error) {
	if s.kind == KindDataCenter {
		var out []Project
		if err := s.call(ctx, "listing projects", http.MethodGet, "/rest/api/2/project", nil, nil, &out); err != nil {
			return nil, err
		}
		return cleanProjects(out), nil
	}
	var all []Project
	for start := 0; start < maxProjects; start += projectPage {
		var page struct {
			Values []Project `json:"values"`
			IsLast bool      `json:"isLast"`
		}
		q := url.Values{"startAt": {strconv.Itoa(start)}, "maxResults": {strconv.Itoa(projectPage)}, "orderBy": {"key"}}
		if err := s.call(ctx, "listing projects", http.MethodGet, "/rest/api/2/project/search", q, nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Values...)
		if page.IsLast || len(page.Values) == 0 {
			break
		}
	}
	return cleanProjects(all), nil
}

func cleanProjects(ps []Project) []Project {
	out := make([]Project, 0, min(len(ps), maxProjects))
	for _, p := range ps {
		if !projectKey.MatchString(p.Key) {
			continue
		}
		out = append(out, Project{Key: p.Key, Name: clip(p.Name, 255)})
		if len(out) == maxProjects {
			break
		}
	}
	slices.SortFunc(out, func(a, b Project) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// projectName returns the name of a project the account can see (404 otherwise).
func (s *site) projectName(ctx context.Context, key string) (string, error) {
	var out Project
	if err := s.call(ctx, "reading a project", http.MethodGet, "/rest/api/2/project/"+url.PathEscape(key), nil, nil, &out); err != nil {
		return "", err
	}
	return clip(out.Name, 255), nil
}

// IssueType is an issue type of a project, with the statuses of its workflow.
type IssueType struct {
	ID       string
	Name     string
	Statuses []string
}

type rawIssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Subtask bool   `json:"subtask"`
}

// issueTypes returns the issue types (without sub-tasks) that issues of the project
// can be created with, each with the statuses of its workflow.
func (s *site) issueTypes(ctx context.Context, project string) ([]IssueType, error) {
	var meta struct {
		// Cloud names the list issueTypes, Data Center values.
		IssueTypes []rawIssueType `json:"issueTypes"`
		Values     []rawIssueType `json:"values"`
	}
	path := "/rest/api/2/issue/createmeta/" + url.PathEscape(project) + "/issuetypes"
	if err := s.call(ctx, "listing issue types", http.MethodGet, path, url.Values{"maxResults": {strconv.Itoa(maxIssueTypes)}}, nil, &meta); err != nil {
		return nil, err
	}
	var statuses []struct {
		ID       string `json:"id"`
		Statuses []struct {
			Name string `json:"name"`
		} `json:"statuses"`
	}
	if err := s.call(ctx, "listing statuses", http.MethodGet, "/rest/api/2/project/"+url.PathEscape(project)+"/statuses", nil, nil, &statuses); err != nil {
		return nil, err
	}
	byType := map[string][]string{}
	for _, t := range statuses {
		for _, st := range t.Statuses {
			if name := clip(st.Name, 255); name != "" && !slices.Contains(byType[t.ID], name) {
				byType[t.ID] = append(byType[t.ID], name)
			}
		}
	}
	out := []IssueType{}
	for _, t := range append(meta.IssueTypes, meta.Values...) {
		if t.Subtask || !remoteID.MatchString(t.ID) || slices.ContainsFunc(out, func(o IssueType) bool { return o.ID == t.ID }) {
			continue
		}
		out = append(out, IssueType{ID: t.ID, Name: clip(t.Name, 255), Statuses: byType[t.ID]})
		if len(out) == maxIssueTypes {
			break
		}
	}
	return out, nil
}

// newIssue is an issue to create.
type newIssue struct {
	Project     string
	IssueTypeID string
	Summary     string
	Description string
}

// created is the result of creating an issue.
type created struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// createIssue creates an issue.
func (s *site) createIssue(ctx context.Context, in newIssue) (created, error) {
	body := map[string]any{"fields": map[string]any{
		"project":     map[string]string{"key": in.Project},
		"issuetype":   map[string]string{"id": in.IssueTypeID},
		"summary":     in.Summary,
		"description": in.Description,
	}}
	var out created
	if err := s.call(ctx, "creating an issue", http.MethodPost, "/rest/api/2/issue", nil, body, &out); err != nil {
		return created{}, err
	}
	if !remoteID.MatchString(out.ID) || !issueKey.MatchString(out.Key) {
		return created{}, &remoteError{op: "creating an issue", err: &outbound.Error{
			Kind: outbound.KindResponse, Sent: true, Err: errors.New("the response has no issue ID and key"),
		}}
	}
	return out, nil
}

// remoteIssue is what TriageX keeps of an issue.
type remoteIssue struct {
	ID             string
	Key            string
	Project        string
	Status         string
	StatusCategory string
	Assignee       string
	Resolution     string
}

type rawIssue struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Project struct {
			Key string `json:"key"`
		} `json:"project"`
		Status *struct {
			Name           string `json:"name"`
			StatusCategory struct {
				Key string `json:"key"`
			} `json:"statusCategory"`
		} `json:"status"`
		Assignee *struct {
			DisplayName string `json:"displayName"`
		} `json:"assignee"`
		Resolution *struct {
			Name string `json:"name"`
		} `json:"resolution"`
	} `json:"fields"`
}

// issueFields are the fields read by searches.
var issueFields = []string{"status", "assignee", "resolution", "project"}

func (r *rawIssue) issue() (remoteIssue, bool) {
	if !remoteID.MatchString(r.ID) || !issueKey.MatchString(r.Key) {
		return remoteIssue{}, false
	}
	out := remoteIssue{ID: r.ID, Key: r.Key, Project: r.Fields.Project.Key}
	if st := r.Fields.Status; st != nil {
		out.Status = clip(st.Name, 255)
		switch st.StatusCategory.Key {
		case "new", "indeterminate", "done":
			out.StatusCategory = st.StatusCategory.Key
		}
	}
	if a := r.Fields.Assignee; a != nil {
		out.Assignee = clip(a.DisplayName, 255)
	}
	if res := r.Fields.Resolution; res != nil {
		out.Resolution = clip(res.Name, 255)
	}
	if !projectKey.MatchString(out.Project) {
		out.Project = ""
	}
	return out, true
}

// search returns the issues with the given IDs (at most searchBatch) that the
// account can see. A missing ID is simply not in the result on Cloud; Data Center
// may refuse the whole query (400), and the caller then reads them one by one.
func (s *site) search(ctx context.Context, ids []string) ([]remoteIssue, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if len(ids) > searchBatch {
		return nil, fmt.Errorf("jira: searching %d issues, at most %d", len(ids), searchBatch)
	}
	for _, id := range ids {
		if !remoteID.MatchString(id) {
			return nil, fmt.Errorf("jira: invalid issue ID %q", id)
		}
	}
	jql := "id in (" + strings.Join(ids, ",") + ")"
	body := map[string]any{"jql": jql, "fields": issueFields, "maxResults": searchBatch}
	path := "/rest/api/2/search"
	if s.kind == KindCloud {
		// The enhanced search; Cloud removed /search (2025).
		path = "/rest/api/2/search/jql"
	}
	var out struct {
		Issues []rawIssue `json:"issues"`
	}
	if err := s.call(ctx, "searching issues", http.MethodPost, path, nil, body, &out); err != nil {
		return nil, err
	}
	issues := make([]remoteIssue, 0, len(out.Issues))
	for i := range out.Issues {
		if is, ok := out.Issues[i].issue(); ok {
			issues = append(issues, is)
		}
	}
	return issues, nil
}

// issue reads one issue; ok is false when Jira does not find it (404).
func (s *site) issue(ctx context.Context, id string) (remoteIssue, bool, error) {
	var raw rawIssue
	q := url.Values{"fields": {strings.Join(issueFields, ",")}}
	err := s.call(ctx, "reading an issue", http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(id), q, nil, &raw)
	if status(err) == http.StatusNotFound {
		return remoteIssue{}, false, nil
	}
	if err != nil {
		return remoteIssue{}, false, err
	}
	is, ok := raw.issue()
	if !ok {
		return remoteIssue{}, false, &remoteError{op: "reading an issue", err: &outbound.Error{
			Kind: outbound.KindResponse, Sent: true, Err: errors.New("the response has no issue ID and key"),
		}}
	}
	return is, true, nil
}

// comment adds a comment to an issue.
func (s *site) comment(ctx context.Context, id, body string) error {
	return s.call(ctx, "adding a comment", http.MethodPost, "/rest/api/2/issue/"+url.PathEscape(id)+"/comment", nil,
		map[string]string{"body": body}, nil)
}

// transitionTo moves an issue to the status named status, if one of its available
// transitions leads there. It reports whether it moved the issue, and found=false
// when no transition leads to the status.
func (s *site) transitionTo(ctx context.Context, id, status string) (found bool, err error) {
	var out struct {
		Transitions []struct {
			ID string `json:"id"`
			To struct {
				Name string `json:"name"`
			} `json:"to"`
		} `json:"transitions"`
	}
	path := "/rest/api/2/issue/" + url.PathEscape(id) + "/transitions"
	if err := s.call(ctx, "listing transitions", http.MethodGet, path, nil, nil, &out); err != nil {
		return false, err
	}
	for _, t := range out.Transitions {
		if strings.EqualFold(strings.TrimSpace(t.To.Name), status) && remoteID.MatchString(t.ID) {
			return true, s.call(ctx, "moving the issue", http.MethodPost, path, nil,
				map[string]any{"transition": map[string]string{"id": t.ID}}, nil)
		}
	}
	return false, nil
}
