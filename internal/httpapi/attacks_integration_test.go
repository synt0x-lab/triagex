//go:build integration

package httpapi_test

import (
	"maps"
	"net/http"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-chi/chi/v5"
	"github.com/synt0x-lab/gohardenx/access"
	"github.com/synt0x-lab/gohardenx/adapters/chiroute"
	"github.com/synt0x-lab/gohardenx/attack"

	"github.com/synt0x-lab/triagex/internal/authz"
)

// TestAttacks attacks a part of TriageX with gohardenx (https://github.com/synt0x-lab/gohardenx).
//
// TriageX collects the findings of security scanners. Teams own the products, and only
// the team and a few people with a role in the whole instance see its findings. The test
// says who may use a route (rules); gohardenx then signs in as each person, tries what
// the rules forbid, and sends what a hostile website or a careless client could send.
//
// It then takes one defense out at a time and attacks again. If no attack succeeds on one
// of the routes named here, the test fails: it would not notice if the defense got lost.
//
// What this adds to the other tests of this package: cross-origin requests to an upload,
// body limits of the login and of comments, and no-store on a downloaded file. CORS,
// method override and GET requests that write are attacked too, to guard against later
// changes. The access rules, the security headers and no-store in general have tests of
// their own, above all TestAuthorizationMatrix, which covers every operation. They are
// here because an attack needs to know who may do what.
func TestAttacks(t *testing.T) {
	t.Parallel()
	attack.ProveRoutes(t, attackSpec,
		proof(crossOriginCheck, uploadFile),
		proof(bodyLimit, login, addComment),
		proof(noStore, getFinding, downloadFile, listFilters),
		proof(securityHeaders, webPage),
		proof(commentRole, addComment),
		proof(filterOwner, updateFilter, deleteFilter),
	)
}

// proof says that without defense, an attack on each of the routes must succeed.
func proof(defense string, routes ...string) attack.Proof {
	return attack.Proof{Defence: defense, Routes: routes} //nolint:misspell // The name of the field.
}

// The defenses that TestAttacks takes out, see attackSpec.
const (
	crossOriginCheck = "cross-origin check"
	bodyLimit        = "body limit"
	noStore          = "no-store"
	securityHeaders  = "security headers"
	commentRole      = "role for comments"
	filterOwner      = "owner of a saved filter"
)

// The attacked routes, as the router names them.
const (
	webPage      = "GET /"
	login        = "POST /api/v1/auth/login"
	getSession   = "GET /api/v1/auth/session"
	listFindings = "GET /api/v1/findings"
	getFinding   = "GET /api/v1/findings/{id}"
	listEvents   = "GET /api/v1/findings/{id}/events"
	addComment   = "POST /api/v1/findings/{id}/comments"
	editComment  = "PATCH /api/v1/comments/{id}"
	listFiles    = "GET /api/v1/findings/{id}/attachments"
	uploadFile   = "POST /api/v1/findings/{id}/attachments"
	downloadFile = "GET /api/v1/attachments/{id}/download"
	listFilters  = "GET /api/v1/saved-filters"
	createFilter = "POST /api/v1/saved-filters"
	updateFilter = "PUT /api/v1/saved-filters/{id}"
	deleteFilter = "DELETE /api/v1/saved-filters/{id}"
)

// attackSpec builds the application on a fresh database, without the defense off, and
// describes it to gohardenx. Only this test takes defenses out: by a handler around the
// router, by a setting of the router, or by a service that it replaces.
func attackSpec(t *testing.T, off string) attack.Spec {
	opts := worldOptions{ui: fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>Attacked page</title>")}}}
	if off == commentRole {
		opts.authorizer = func(a authz.Authorizer) authz.Authorizer {
			return leaky{Authorizer: a, perms: []authz.Permission{authz.FindingComment}}
		}
	}
	w := newWorld(t, opts)
	target := w.h
	switch off {
	case "", commentRole:
	case crossOriginCheck: // without these headers, the check takes a request for one that no browser sent
		target = changeRequests(w.h, func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Del("Sec-Fetch-Site")
		})
	case bodyLimit:
		w.api.OpenAPI().Paths["/auth/login"].Post.MaxBodyBytes = -1
		w.api.OpenAPI().Paths["/findings/{id}/comments"].Post.MaxBodyBytes = -1
	case noStore:
		target = dropHeaders(w.h, "Cache-Control")
	case securityHeaders:
		target = dropHeaders(w.h, "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy", "X-Content-Type-Options")
	case filterOwner: // whoever is signed in changes a filter as its owner
		target = changeRequests(w.h, w.actAsFilterOwner)
	default:
		t.Fatalf("unknown defense %q", off)
	}

	// The people. alice and amy have the same role in the same team, so what separates
	// them is only who wrote or saved something. bob is their equal in another team.
	a, b := authz.TeamScope(w.teams[teamA].id), authz.TeamScope(w.teams[teamB].id)
	people := attackers{w: w, ids: map[string]int64{}}
	actors := []attack.Actor{
		people.add("alice", "member", authz.RoleTeamMember, a),
		people.add("amy", "member", authz.RoleTeamMember, a),
		people.add("vic", "viewer", authz.RoleTeamViewer, a),
		people.add("bob", "other team", authz.RoleTeamMember, b),
		people.add("lea", "security lead", authz.RoleSecurityLead, authz.GlobalScope),
	}

	// The rules. Every finding here belongs to the team of alice, amy and vic. Whoever is
	// not named, and a visitor without a login, must be refused.
	// TestAuthorizationMatrix also checks that another team cannot tell a finding from a
	// missing one; gohardenx compares the two only for objects with an owner.
	readers := access.Roles("member", "viewer", "security lead")
	writers := access.Roles("member", "security lead")
	rules := access.Rules{
		webPage:    access.Public,
		login:      access.Public,
		getSession: access.SignedIn,

		listFindings: access.SignedIn, // everybody gets a list, but only of what they may see
		getFinding:   readers.On("finding"),
		listEvents:   readers.On("comment"),
		addComment:   writers.On("comment"),
		// Only the author edits a comment. Colleagues see it anyway, so they may learn
		// that it exists.
		editComment: access.Owner("comment").WithRole("member").Param("id", "comment", "commentId").RevealsExistence(),

		listFiles:    readers.On("file"),
		uploadFile:   writers.On("finding"),
		downloadFile: readers.On("file").Param("id", "file", "fileId"),

		// Saved filters are private: for everybody else they do not exist.
		listFilters:  access.Owner("filter"),
		createFilter: access.SignedIn,
		updateFilter: access.Owner("filter"),
		deleteFilter: access.Owner("filter"),
	}

	routes, err := chiroute.Routes(w.h.(chi.Routes))
	check(t, err)
	return attack.Spec{
		Target:     attack.Handler(target).WithHTTPS().WithHost("triagex.test"),
		Routes:     routes,
		LeftOut:    leftOut(t, w.api, rules),
		LoginCheck: getSession,
		Actors:     actors,
		Rules:      rules,
		Requests:   attackRequests(t),
		// How to make a fresh object, and which route shows it. attack.Marker or the
		// marker given to New is a text that only this object contains.
		Objects: map[string]attack.Object{
			"finding": {New: people.newFinding, Read: getFinding, ReadAs: "lea"},
			"file":    {New: people.newFile, Read: listFiles, ReadAs: "lea"},
			"comment": {New: people.newComment, Read: listEvents, Owners: []string{"alice", "amy"}},
			"filter":  {New: people.newFilter, Read: listFilters, Missing: attack.Params{"id": missing}},
		},
	}
}

// attackRequests holds what a valid request needs besides its address. Shows is a text
// that only a successful answer has. MaxBody lies a little above the limit of the route:
// the application must stop reading there.
func attackRequests(t *testing.T) map[string]attack.Request {
	fileType, file := multipartBody(t, formField{name: "file", value: "evidence.txt", file: []byte("Evidence")})
	comment := attack.JSON(map[string]string{"body": attack.Marker})
	filter := attack.JSON(map[string]string{"name": attack.Marker, "query": "triage=active"})
	return map[string]attack.Request{
		webPage:      {Params: attack.Params{attack.Tail: "findings"}, Header: map[string]string{"Accept": "text/html"}, Shows: "Attacked page"},
		login:        {Body: attack.JSON(map[string]string{"username": "alice", "password": password}), Shows: `"authenticated"`, MaxBody: 10 << 10},
		getSession:   {Shows: `"permissions":`},
		listFindings: {Query: map[string]string{"q": attack.Marker}, Shows: `"items":`},
		addComment:   {Body: comment, MaxBody: 70 << 10},
		editComment:  {Body: comment, MaxBody: 70 << 10},
		uploadFile:   {Body: attack.Body{ContentType: fileType, Data: file.String()}, Shows: `"file_name":"evidence.txt"`},
		createFilter: {Body: filter, Shows: `"scope":"personal"`},
		updateFilter: {Body: filter},
	}
}

// leftOut names every route without a rule, with the reason why it is not attacked. A new
// route must not get into this list by itself, or nobody would notice that it has no rule:
//
//   - Routes outside the API are written down one by one. A new one is in no group, so
//     TestAttacks fails (GHX-RULE-01).
//   - Operations of the API are taken from the fixtures of TestAuthorizationMatrix. A new
//     one without a fixture is in no group either, so TestAttacks fails, and so does the
//     matrix. With a fixture, the matrix says who may use it, and it needs no rule here.
func leftOut(t *testing.T, api huma.API, rules access.Rules) []attack.LeftOut {
	routes := map[string][]string{ // by reason
		"public and without data of users (TestHealthEndpoints)": {"GET /healthz", "GET /readyz"},
		"the public description of the API": {
			"GET /api/v1/openapi.json", "GET /api/v1/openapi.yaml",
			"GET /api/v1/openapi-3.0.json", "GET /api/v1/openapi-3.0.yaml", "GET /api/v1/schemas/{schema}",
		},
	}
	fixtures := operations(&world{t: t})
	for route, operationID := range apiRoutes(api) {
		fixture := fixtures[operationID]
		if _, attacked := rules[route]; attacked || fixture == nil {
			continue
		}
		reason := "TestAuthorizationMatrix sends it as every kind of principal; it checks access only"
		if fixture.noSuccess != "" {
			reason = "TestAuthorizationMatrix sends it, but nobody succeeds there: " + fixture.noSuccess
		}
		routes[reason] = append(routes[reason], route)
	}
	var groups []attack.LeftOut
	for _, reason := range slices.Sorted(maps.Keys(routes)) {
		groups = append(groups, attack.LeftOut{Reason: reason, Routes: slices.Sorted(slices.Values(routes[reason]))})
	}
	return groups
}
