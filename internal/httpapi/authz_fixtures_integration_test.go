//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
)

// The fixtures of the authorization matrix: for every operation of the API, the
// requests of a principal against own, foreign and missing objects. Requests that
// change an object get an object of their own (fresh), so that every request
// meets the same state whatever ran before it.

// idFn returns the object of a variant: shared or fresh, for p, in team.
type idFn func(p *principal, team int) int64

// bodyFn returns the JSON body of a request on ref; n is unique per request
// (shared by the foreign and missing variants, so that their bodies differ only in
// ref).
type bodyFn func(ref string, n int) string

// objects returns the own, foreign and missing variants of an operation whose
// object is named by path (with %s for the reference) or the body.
func (w *world) objects(method, path string, id idFn, body bodyFn) func(*principal) []variant {
	return func(p *principal) []variant {
		own, foreign := strconv.FormatInt(id(p, teamA), 10), strconv.FormatInt(id(p, teamB), 10)
		n1, n2 := w.next(), w.next()
		return []variant{
			w.variant("own", teamA, own, method, path, body, n1),
			w.variant("foreign", teamB, foreign, method, path, body, n2),
			w.variant("missing", noTeam, strconv.Itoa(missingID), method, path, body, n2),
		}
	}
}

func (w *world) variant(name string, team int, ref, method, path string, body bodyFn, n int) variant {
	v := variant{name: name, team: team, ref: ref, req: request{method: method, path: path}}
	if strings.Contains(path, "%s") {
		v.req.path = fmt.Sprintf(path, ref)
	}
	if body != nil {
		v.req.body = []byte(body(ref, n))
	}
	return v
}

// teamObjects is objects for bodies that name other objects of the variant's team
// (an asset, a version, a product); the missing variant gets the own team's body.
func (w *world) teamObjects(method, path string, id idFn, body func(team, n int) string) func(*principal) []variant {
	return func(p *principal) []variant {
		own, foreign := strconv.FormatInt(id(p, teamA), 10), strconv.FormatInt(id(p, teamB), 10)
		n1, n2 := w.next(), w.next()
		forTeam := func(team int) bodyFn { return func(_ string, n int) string { return body(team, n) } }
		return []variant{
			w.variant("own", teamA, own, method, path, forTeam(teamA), n1),
			w.variant("foreign", teamB, foreign, method, path, forTeam(teamB), n2),
			w.variant("missing", noTeam, strconv.Itoa(missingID), method, path, forTeam(teamA), n2),
		}
	}
}

// single returns the one variant of an operation without object.
func (w *world) single(method, path string, body func(p *principal, n int) string) func(*principal) []variant {
	return func(p *principal) []variant {
		v := variant{name: "-", team: noTeam, req: request{method: method, path: path}}
		if body != nil {
			v.req.body = []byte(body(p, w.next()))
		}
		return []variant{v}
	}
}

// raw returns the single variant of an operation whose body is a file.
func (w *world) raw(method, path, contentType, body string) func(*principal) []variant {
	return func(*principal) []variant {
		return []variant{{name: "-", team: noTeam, req: request{method: method, path: path, body: []byte(body), contentType: contentType}}}
	}
}

// intelKEV and intelEPSS are small KEV and EPSS files.
const (
	intelKEV = `{"catalogVersion": "2026.12.08", "dateReleased": "2026-12-08T12:00:00Z", "count": 1, "vulnerabilities": [
		{"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "RCE",
		 "dateAdded": "2021-12-10", "shortDescription": "x", "requiredAction": "Update.", "dueDate": "2021-12-24",
		 "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": []}]}`
	intelEPSS = "#model_version:v2026.06.15,score_date:2026-12-08T12:00:00Z\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99962\n"
)

// list returns the variants of a list: unfiltered ("-") and filtered by an own,
// foreign and missing parent (filtered has %s for the parent ID).
func (w *world) list(unfiltered, filtered string, parent func(*teamWorld) int64) func(*principal) []variant {
	objects := w.objects(http.MethodGet, filtered, func(_ *principal, team int) int64 { return parent(w.teams[team]) }, nil)
	return func(p *principal) []variant {
		return append([]variant{{name: "-", team: noTeam, req: request{method: http.MethodGet, path: unfiltered}}}, objects(p)...)
	}
}

// withAxis adds the variants <axis>:foreign and <axis>:missing: an own object (from
// id) whose request references another team's object (ref(teamB)) or a missing one.
func (w *world) withAxis(base func(*principal) []variant, name, method, path string, id idFn, ref func(team int) string, body func(ref string) string) func(*principal) []variant {
	return func(p *principal) []variant {
		out := base(p)
		for _, v := range []struct {
			suffix, ref string
			team        int
		}{{"foreign", ref(teamB), teamB}, {"missing", strconv.Itoa(missingID), noTeam}} {
			obj := strconv.FormatInt(id(p, teamA), 10)
			out = append(out, variant{
				name: name + ":" + v.suffix, team: v.team, ref: v.ref, subject: obj,
				req: request{method: method, path: fmt.Sprintf(path, obj), body: []byte(body(v.ref))},
			})
		}
		return out
	}
}

// shared returns a shared object of each team.
func (w *world) shared(f func(*teamWorld) int64) idFn {
	return func(_ *principal, team int) int64 { return f(w.teams[team]) }
}

// fresh returns a new object per request.
func fresh(f func(team int) int64) idFn {
	return func(_ *principal, team int) int64 { return f(team) }
}

// author is the person whose own objects (comments, saved filters, proposals) a
// principal works on; anonymous requests use the proposer's.
func (w *world) author(p *principal, team int) int64 {
	if p.user != 0 {
		return p.user
	}
	return w.proposer[team]
}

// operations returns the fixtures of every operation.
func operations(w *world) map[string]*operation {
	freshFinding := fresh(func(team int) int64 { return w.finding(team, nil) })
	sharedFinding := w.shared(func(tw *teamWorld) int64 { return tw.findingID })
	sharedProduct := w.shared(func(tw *teamWorld) int64 { return tw.productID })
	sharedComponent := w.shared(func(tw *teamWorld) int64 { return tw.componentID })
	sharedVersion := w.shared(func(tw *teamWorld) int64 { return tw.versionID })
	proposal := fresh(func(team int) int64 { return w.newProposal(team, w.proposer[team], w.finding(team, nil)) })
	expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	member := func(team int) string { return strconv.FormatInt(w.teams[team].member, 10) }

	ops := map[string]*operation{
		// System and authentication.
		"get-version": {build: w.single(http.MethodGet, "/system/version", nil)},
		"login": {build: w.single(http.MethodPost, "/auth/login", func(*principal, int) string {
			return fmt.Sprintf(`{"username":"member-a","password":%q}`, password)
		})},
		"get-session": {build: w.single(http.MethodGet, "/auth/session", nil)},
		"logout": {build: func(*principal) []variant {
			return []variant{{name: "-", team: noTeam, req: request{method: http.MethodPost, path: "/auth/logout", freshSession: true}}}
		}},
		// The new password is the current one, which is refused: the
		// matrix keeps its passwords and sessions.
		"change-password": {build: w.single(http.MethodPost, "/auth/password", func(*principal, int) string {
			return fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, password, password)
		}), noSuccess: "the new password is the current one (422 unchanged), so that the matrix keeps its passwords"},
		// Multi-factor authentication: the own factor of the caller. The
		// successful flows need codes of an authenticator app and are covered by the
		// MFA integration tests.
		"login-mfa": {build: w.single(http.MethodPost, "/auth/login/mfa", func(*principal, int) string {
			return `{"code":"000000"}`
		}), noSuccess: "needs the challenge cookie of a login and a code (MFA integration tests)"},
		"get-mfa": {build: w.single(http.MethodGet, "/auth/mfa", nil)},
		"start-totp-enrollment": {build: w.single(http.MethodPost, "/auth/mfa/totp", func(*principal, int) string {
			return fmt.Sprintf(`{"current_password":%q}`, password)
		})},
		"confirm-totp-enrollment": {build: w.single(http.MethodPost, "/auth/mfa/totp/confirm", func(*principal, int) string {
			return `{"code":"000000"}`
		}), noSuccess: "needs a code for the key of a started enrollment (MFA integration tests)"},
		"regenerate-recovery-codes": {build: w.single(http.MethodPost, "/auth/mfa/recovery-codes", func(*principal, int) string {
			return fmt.Sprintf(`{"current_password":%q,"code":"000000"}`, password)
		}), noSuccess: "the matrix principals have no factor (409 not_enrolled; MFA integration tests)"},
		"delete-mfa": {build: w.single(http.MethodDelete, "/auth/mfa", func(*principal, int) string {
			return fmt.Sprintf(`{"current_password":%q,"code":"000000"}`, password)
		}), noSuccess: "the matrix principals have no factor (409 not_enrolled; MFA integration tests)"},
		// Single sign-on: the matrix runs without an identity provider; the
		// flows are covered by TestSingleSignOnEndToEnd and the auth integration tests.
		"get-auth-config": {build: w.single(http.MethodGet, "/auth/config", nil)},
		"sso-start": {
			build:     w.single(http.MethodGet, "/auth/oidc/start", nil),
			noSuccess: "single sign-on is not configured in the matrix (404; TestSingleSignOnEndToEnd)",
		},
		"sso-callback": {
			build:     w.single(http.MethodGet, "/auth/oidc/callback?code=x&state=y", nil),
			noSuccess: "single sign-on is not configured in the matrix (404; TestSingleSignOnEndToEnd)",
		},
		"list-group-mappings": {build: w.single(http.MethodGet, "/settings/group-mappings", nil)},
		"create-group-mapping": {build: w.objects(http.MethodPost, "/settings/group-mappings", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(ref string, n int) string {
			return fmt.Sprintf(`{"group":"matrix-%d","role":"team_viewer","scope_type":"team","scope_id":%s}`, n, ref)
		}), noSuccess: "single sign-on is not configured in the matrix (409 sso_disabled; TestSingleSignOnEndToEnd)"},
		"delete-group-mapping": {build: w.objects(http.MethodDelete, "/settings/group-mappings/%s", fresh(w.newGroupMapping), nil), class: classGlobal},
		"link-user-identity": {build: w.objects(http.MethodPut, "/users/%s/identity", fresh(w.newPerson), func(_ string, n int) string {
			return fmt.Sprintf(`{"subject":"matrix-%d"}`, n)
		}), class: classGlobal, noSuccess: "single sign-on is not configured in the matrix (409 sso_disabled; TestSingleSignOnEndToEnd)"},
		"unlink-user-identity": {
			build: w.objects(http.MethodDelete, "/users/%s/identity", fresh(w.newPerson), nil), class: classGlobal,
			noSuccess: "single sign-on is not configured in the matrix (409 sso_disabled; TestSingleSignOnEndToEnd)",
		},
		"get-auth-settings": {build: w.single(http.MethodGet, "/settings/auth", nil)},
		// The value the world runs with, so that the requests change nothing.
		"update-auth-settings": {build: w.single(http.MethodPut, "/settings/auth", func(*principal, int) string {
			return `{"mfa":"optional"}`
		})},
		// Automatic version archiving: configuration every caller may read;
		// the update keeps the default, so that the matrix archives nothing.
		"get-version-archiving": {build: w.single(http.MethodGet, "/settings/version-archiving", nil)},
		"update-version-archiving": {build: w.single(http.MethodPut, "/settings/version-archiving", func(*principal, int) string {
			return `{"mode":"dry_run","branch_days":30,"release_days":0}`
		})},
		"preview-version-archiving": {build: w.single(http.MethodGet, "/settings/version-archiving/preview", nil)},
		"set-product-archiving": {build: w.objects(http.MethodPut, "/products/%s/version-archiving", w.shared(func(tw *teamWorld) int64 { return tw.productID }), func(_ string, n int) string {
			return fmt.Sprintf(`{"branch_days":%d}`, 30+n%100)
		})},

		// Teams.
		"list-teams": {build: w.single(http.MethodGet, "/teams", nil), list: "team"},
		"create-team": {build: w.single(http.MethodPost, "/teams", func(_ *principal, n int) string {
			return fmt.Sprintf(`{"slug":"new-team-%d","name":"New team %d"}`, n, n)
		})},
		"get-team":    {build: w.objects(http.MethodGet, "/teams/%s", w.shared(func(tw *teamWorld) int64 { return tw.id }), nil)},
		"update-team": {build: w.objects(http.MethodPatch, "/teams/%s", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(string, int) string { return `{"description":"Changed by the matrix"}` })},
		"delete-team": {
			build:     w.objects(http.MethodDelete, "/teams/%s", w.shared(func(tw *teamWorld) int64 { return tw.id }), nil),
			noSuccess: "the fixture teams are not empty: an authorized deletion answers 409 not_empty",
		},

		// Products.
		"list-products": {build: w.list("/products", "/products?team_id=%s", func(tw *teamWorld) int64 { return tw.id }), list: "product"},
		"create-product": {build: w.objects(http.MethodPost, "/products", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(ref string, n int) string {
			return fmt.Sprintf(`{"team_id":%s,"slug":"new-product-%d","name":"New product %d"}`, ref, n, n)
		})},
		"get-product": {build: w.objects(http.MethodGet, "/products/%s", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		// The report quota needs catalog.manage in the global scope, and so does
		// lowering the criticality, tried on a fresh product (medium) each.
		"update-product": {build: func(p *principal) []variant {
			product := w.shared(func(tw *teamWorld) int64 { return tw.productID })
			vs := w.objects(http.MethodPatch, "/products/%s", product, func(string, int) string {
				return `{"description":"Changed by the matrix","tags":["` + matrixTag + `"]}`
			})(p)
			quota := func(_ string, n int) string { return fmt.Sprintf(`{"report_quota":%d}`, 1<<30+n) }
			for _, team := range []int{teamA, teamB} {
				ref := strconv.FormatInt(product(p, team), 10)
				name := map[int]string{teamA: "own-quota", teamB: "foreign-quota"}[team]
				vs = append(vs, w.variant(name, team, ref, http.MethodPatch, "/products/%s", quota, w.next()))
			}
			lower := func(string, int) string { return `{"criticality":"low"}` }
			for _, team := range []int{teamA, teamB} {
				id, _ := w.newProduct(team)
				name := map[int]string{teamA: "own-lower", teamB: "foreign-lower"}[team]
				vs = append(vs, w.variant(name, team, strconv.FormatInt(id, 10), http.MethodPatch, "/products/%s", lower, w.next()))
			}
			return vs
		}},
		"delete-product":            {build: w.objects(http.MethodDelete, "/products/%s", fresh(func(team int) int64 { id, _ := w.newProduct(team); return id }), nil)},
		"get-product-triage-policy": {build: w.objects(http.MethodGet, "/products/%s/triage-policy", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"set-product-triage-policy": {build: w.objects(http.MethodPut, "/products/%s/triage-policy", fresh(func(team int) int64 { id, _ := w.newProduct(team); return id }), func(string, int) string {
			return fmt.Sprintf(`{"document":%s,"revision":0}`, w.policyDocument)
		})},
		// The fixture products have no policy: an authorized deletion changes nothing.
		"delete-product-triage-policy": {build: w.objects(http.MethodDelete, "/products/%s/triage-policy", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"get-product-sla-policy":       {build: w.objects(http.MethodGet, "/products/%s/sla-policy", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		// Remediation views.
		"get-product-remediation": {build: w.objects(http.MethodGet, "/products/%s/remediation", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"get-version-remediation": {build: w.objects(http.MethodGet, "/versions/%s/remediation", w.shared(func(tw *teamWorld) int64 { return tw.versionID }), nil)},
		"set-product-sla-policy": {build: w.objects(http.MethodPut, "/products/%s/sla-policy", fresh(func(team int) int64 { id, _ := w.newProduct(team); return id }), func(string, int) string {
			return fmt.Sprintf(`{"document":%s,"revision":0}`, w.slaDocument)
		})},
		// Like the triage policy: an authorized deletion changes nothing but requests a recompute.
		"delete-product-sla-policy": {build: w.objects(http.MethodDelete, "/products/%s/sla-policy", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},

		// Assets and versions.
		"list-assets": {build: w.list("/assets", "/assets?product_id=%s", func(tw *teamWorld) int64 { return tw.productID }), list: "asset"},
		"create-asset": {build: w.objects(http.MethodPost, "/assets", w.shared(func(tw *teamWorld) int64 { return tw.productID }), func(ref string, n int) string {
			return fmt.Sprintf(`{"product_id":%s,"type":"repository","identifier":"https://github.com/acme/new-%d"}`, ref, n)
		})},
		"get-asset": {build: w.objects(http.MethodGet, "/assets/%s", w.shared(func(tw *teamWorld) int64 { return tw.assetID }), nil)},
		// Lowering the effective criticality needs catalog.manage in the global scope,
		// tried on a fresh asset (inheriting medium) each.
		"update-asset": {build: func(p *principal) []variant {
			vs := w.objects(http.MethodPatch, "/assets/%s", w.shared(func(tw *teamWorld) int64 { return tw.assetID }), func(string, int) string {
				return `{"environment":"staging","tags":["` + matrixTag + `"]}`
			})(p)
			lower := func(string, int) string { return `{"criticality":"low"}` }
			for _, team := range []int{teamA, teamB} {
				name := map[int]string{teamA: "own-lower", teamB: "foreign-lower"}[team]
				vs = append(vs, w.variant(name, team, strconv.FormatInt(w.newAsset(team), 10), http.MethodPatch, "/assets/%s", lower, w.next()))
			}
			return vs
		}},
		"delete-asset":        {build: w.objects(http.MethodDelete, "/assets/%s", fresh(w.newAsset), nil)},
		"list-asset-versions": {build: w.objects(http.MethodGet, "/assets/%s/versions", w.shared(func(tw *teamWorld) int64 { return tw.assetID }), nil), list: "version"},
		"create-asset-version": {build: w.objects(http.MethodPost, "/assets/%s/versions", w.shared(func(tw *teamWorld) int64 { return tw.assetID }), func(_ string, n int) string {
			return fmt.Sprintf(`{"name":"release-%d"}`, n)
		})},
		"get-asset-version":    {build: w.objects(http.MethodGet, "/versions/%s", w.shared(func(tw *teamWorld) int64 { return tw.versionID }), nil)},
		"update-asset-version": {build: w.objects(http.MethodPatch, "/versions/%s", w.shared(func(tw *teamWorld) int64 { return tw.version2ID }), func(string, int) string { return `{"kind":"release"}` })},
		"delete-asset-version": {build: w.objects(http.MethodDelete, "/versions/%s", fresh(func(team int) int64 { return w.newVersion(team, w.teams[team].assetID) }), nil)},

		// People and access. People are instance-wide: own and foreign are people with
		// a role in team A and team B.
		"list-users": {build: w.single(http.MethodGet, "/users", nil)},
		"create-user": {build: w.single(http.MethodPost, "/users", func(_ *principal, n int) string {
			return fmt.Sprintf(`{"username":"new-user-%d","display_name":"New user %d","password":%q}`, n, n, password)
		})},
		"get-user": {build: w.objects(http.MethodGet, "/users/%s", w.shared(func(tw *teamWorld) int64 { return tw.member }), nil), class: classGlobal},
		"update-user": {build: w.objects(http.MethodPatch, "/users/%s", fresh(w.newPerson), func(string, int) string {
			return `{"display_name":"Renamed by the matrix"}`
		}), class: classGlobal},
		"reset-user-password": {build: w.objects(http.MethodPost, "/users/%s/password", fresh(w.newPerson), func(string, int) string {
			return fmt.Sprintf(`{"password":%q}`, password)
		}), class: classGlobal},
		"reset-user-mfa":        {build: w.objects(http.MethodDelete, "/users/%s/mfa", fresh(w.newPerson), nil), class: classGlobal},
		"list-roles":            {build: w.single(http.MethodGet, "/roles", nil)},
		"list-role-assignments": {build: w.list("/role-assignments", "/role-assignments?team_id=%s", func(tw *teamWorld) int64 { return tw.id }), list: "role_assignment"},
		"create-role-assignment": {build: w.objects(http.MethodPost, "/role-assignments", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(ref string, _ int) string {
			return fmt.Sprintf(`{"user_id":%d,"role":"team_viewer","scope_type":"team","scope_id":%s}`, w.newPerson(-1), ref)
		})},
		"delete-role-assignment": {build: w.objects(http.MethodDelete, "/role-assignments/%s", fresh(w.newAssignment), nil)},

		// Service accounts and tokens.
		"list-service-accounts": {build: w.list("/service-accounts", "/service-accounts?team_id=%s", func(tw *teamWorld) int64 { return tw.id }), list: "service_account"},
		"create-service-account": {build: w.objects(http.MethodPost, "/service-accounts", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(ref string, n int) string {
			return fmt.Sprintf(`{"username":"new-sa-%d","display_name":"New SA %d","team_id":%s}`, n, n, ref)
		})},
		"get-service-account": {
			build:          w.objects(http.MethodGet, "/service-accounts/%s", w.shared(func(tw *teamWorld) int64 { return tw.saID }), nil),
			leadCannotRead: "service accounts are seen by those who manage them (service_account.manage), which the security lead does not",
		},
		"update-service-account": {build: w.objects(http.MethodPatch, "/service-accounts/%s", w.shared(func(tw *teamWorld) int64 { return tw.saID }), func(string, int) string {
			return `{"display_name":"Renamed by the matrix"}`
		})},
		"delete-service-account": {build: w.objects(http.MethodDelete, "/service-accounts/%s", fresh(func(team int) int64 { return w.newServiceAccount(team, "") }), nil)},
		"list-api-tokens":        {build: w.objects(http.MethodGet, "/service-accounts/%s/tokens", w.shared(func(tw *teamWorld) int64 { return tw.saID }), nil)},
		"create-api-token": {build: w.objects(http.MethodPost, "/service-accounts/%s/tokens", w.shared(func(tw *teamWorld) int64 { return tw.saID }), func(_ string, n int) string {
			return fmt.Sprintf(`{"name":"matrix-%d","expires_at":%q}`, n, expires)
		})},
		"delete-api-token": {build: w.tokenVariants()},

		// Audit log.
		"list-audit-events": {build: w.single(http.MethodGet, "/audit-events", nil)},

		// Scans.
		"upload-scan": {build: w.uploadVariants()},
		"list-scans":  {build: w.list("/scans", "/scans?product_id=%s", func(tw *teamWorld) int64 { return tw.productID }), list: "scan"},
		"get-scan":    {build: w.objects(http.MethodGet, "/scans/%s", w.shared(func(tw *teamWorld) int64 { return tw.scanID }), nil)},
		// Reports with secrets need scan.report.read_sensitive; hidden ones
		// still answer like the missing scan.
		"download-scan-report": {build: func(p *principal) []variant {
			vs := w.objects(http.MethodGet, "/scans/%s/report", w.shared(func(tw *teamWorld) int64 { return tw.scanID }), nil)(p)
			for _, team := range []int{teamA, teamB} {
				ref := strconv.FormatInt(w.teams[team].secretScanID, 10)
				name := map[int]string{teamA: "own-secrets", teamB: "foreign-secrets"}[team]
				vs = append(vs, w.variant(name, team, ref, http.MethodGet, "/scans/%s/report", nil, w.next()))
			}
			return vs
		}},
		"gate-scan": {build: w.objects(http.MethodGet, "/scans/%s/gate?rule=active:high", w.shared(func(tw *teamWorld) int64 { return tw.scanID }), nil)},
		// Held mitigations: finding.triage or finding.triage.approve, never
		// the uploader (the team's service account).
		"list-scan-mitigations":    {build: w.objects(http.MethodGet, "/scans/%s/mitigations?view=held", w.shared(func(tw *teamWorld) int64 { return tw.heldScanID }), nil)},
		"confirm-held-mitigations": {build: w.objects(http.MethodPost, "/scans/%s/held-mitigations/confirm", fresh(w.heldScan), nil)},
		"discard-held-mitigations": {build: w.objects(http.MethodPost, "/scans/%s/held-mitigations/discard", fresh(w.heldScan), nil)},

		// Findings.
		// Components: a component only the team's SBOM lists, and versions.
		"search-components":         {build: w.single(http.MethodGet, "/components?q=lib", nil), list: "component"},
		"get-component":             {build: w.objects(http.MethodGet, "/components/%s", sharedComponent, nil)},
		"list-component-versions":   {build: w.objects(http.MethodGet, "/components/%s/versions", sharedComponent, nil)},
		"list-version-components":   {build: w.objects(http.MethodGet, "/versions/%s/components", sharedVersion, nil)},
		"export-version-components": {build: w.objects(http.MethodGet, "/versions/%s/components/export", sharedVersion, nil)},
		"list-findings":             {build: w.list("/findings", "/findings?product_id=%s", func(tw *teamWorld) int64 { return tw.productID }), list: "finding"},
		"get-finding":               {build: w.objects(http.MethodGet, "/findings/%s", sharedFinding, nil)},
		// Exports: finding.export, only the products where it is held. The
		// JSON items carry the team markers (product and asset names) of a leak.
		"export-findings": {build: w.list("/findings/export?output=json", "/findings/export?output=json&product_id=%s", func(tw *teamWorld) int64 { return tw.productID })},
		// Groups show titles of findings: the team markers catch a leak.
		// Without a product, asset or version the request is refused (422).
		"group-findings":        {build: w.list("/findings/groups?by=rule", "/findings/groups?by=rule&product_id=%s", func(tw *teamWorld) int64 { return tw.productID })},
		"list-assignable-users": {build: w.objects(http.MethodGet, "/findings/%s/assignable-users", sharedFinding, nil)},
		"list-finding-events":   {build: w.objects(http.MethodGet, "/findings/%s/events", sharedFinding, nil)},
		"add-finding-comment": {build: w.objects(http.MethodPost, "/findings/%s/comments", sharedFinding, func(_ string, n int) string {
			return fmt.Sprintf(`{"body":"Matrix comment %d"}`, n)
		})},
		"set-finding-assignee": {build: w.withAxis(
			func(p *principal) []variant {
				vs := w.objects(http.MethodPut, "/findings/%s/assignee", freshFinding, nil)(p)
				for i, team := range []int{teamA, teamB, teamA} {
					vs[i].req.body = []byte(fmt.Sprintf(`{"user_id":%s,"revision":0}`, member(team)))
				}
				return vs
			},
			"user", http.MethodPut, "/findings/%s/assignee", freshFinding, member,
			func(ref string) string { return fmt.Sprintf(`{"user_id":%s,"revision":0}`, ref) },
		)},
		"decide-finding": {build: w.withAxis(w.withAxis(
			w.objects(http.MethodPost, "/findings/%s/decisions", freshFinding, func(string, int) string { return `{"state":"confirmed","revision":0}` }),
			"dup", http.MethodPost, "/findings/%s/decisions", freshFinding,
			func(team int) string { return strconv.FormatInt(w.teams[team].findingID, 10) },
			func(ref string) string {
				return fmt.Sprintf(`{"state":"duplicate","duplicate_of":%s,"revision":0}`, ref)
			},
		), "versions", http.MethodPost, "/findings/%s/decisions", freshFinding,
			func(team int) string { return strconv.FormatInt(w.teams[team].versionID, 10) },
			func(ref string) string {
				return fmt.Sprintf(`{"state":"confirmed","version_scope":"versions","version_ids":[%s],"revision":0}`, ref)
			},
		)},
		"propose-triage-change": {build: w.withAxis(
			w.objects(http.MethodPost, "/findings/%s/proposals", freshFinding, func(string, int) string {
				return `{"kind":"decision","state":"false_positive","justification":"Test code","revision":0}`
			}),
			"dup", http.MethodPost, "/findings/%s/proposals", freshFinding,
			func(team int) string { return strconv.FormatInt(w.teams[team].findingID, 10) },
			func(ref string) string {
				return fmt.Sprintf(`{"kind":"decision","state":"duplicate","duplicate_of":%s,"revision":0}`, ref)
			},
		)},
		"set-severity-override": {build: w.objects(http.MethodPut, "/findings/%s/severity-override", freshFinding, func(string, int) string {
			return `{"severity":"low","justification":"Not reachable","revision":0}`
		})},
		"remove-severity-override": {build: w.objects(http.MethodDelete, "/findings/%s/severity-override?revision=0&justification=matrix", freshFinding, nil)},
		"bulk-decide-findings": {build: w.objects(http.MethodPost, "/findings/bulk/decisions", freshFinding, func(ref string, _ int) string {
			return fmt.Sprintf(`{"state":"confirmed","mode":"auto","items":[{"id":%s,"revision":0}]}`, ref)
		})},
		"bulk-assign-findings": {build: func(p *principal) []variant {
			vs := w.objects(http.MethodPost, "/findings/bulk/assignee", freshFinding, nil)(p)
			for i, team := range []int{teamA, teamB, teamA} {
				vs[i].req.body = []byte(fmt.Sprintf(`{"user_id":%s,"items":[{"id":%s,"revision":0}]}`, member(team), vs[i].ref))
			}
			// The user axis: an own finding assigned to team B's member or to nobody known.
			for _, u := range []struct {
				suffix, ref string
				team        int
			}{{"foreign", member(teamB), teamB}, {"missing", strconv.Itoa(missingID), noTeam}} {
				own := id(freshFinding(p, teamA))
				vs = append(vs, variant{name: "user:" + u.suffix, team: u.team, ref: u.ref, subject: own, req: request{
					method: http.MethodPost, path: "/findings/bulk/assignee",
					body: []byte(fmt.Sprintf(`{"user_id":%s,"items":[{"id":%s,"revision":0}]}`, u.ref, own)),
				}})
			}
			return vs
		}},
		"bulk-comment-findings": {build: w.objects(http.MethodPost, "/findings/bulk/comments", sharedFinding, func(ref string, n int) string {
			return fmt.Sprintf(`{"body":"Matrix comment %d","finding_ids":[%s]}`, n, ref)
		})},
		"edit-finding-comment": {build: w.objects(http.MethodPatch, "/comments/%s", w.ownComment(), func(_ string, n int) string {
			return fmt.Sprintf(`{"body":"Edited %d"}`, n)
		})},
		"delete-finding-comment": {build: w.objects(http.MethodDelete, "/comments/%s", w.ownComment(), nil)},

		// Attachments: uploads need finding.comment or a triage permission;
		// files are seen with finding.view; the uploader deletes their own pending
		// file with finding.view alone (an uploader who lost the right to comment
		// can still clean up), a comment's file with finding.comment; purges need
		// finding.triage in the global scope.
		"upload-finding-attachment": {build: w.attachmentUploadVariants()},
		"list-finding-attachments":  {build: w.objects(http.MethodGet, "/findings/%s/attachments", sharedFinding, nil), list: "attachment"},
		"download-attachment":       {build: w.objects(http.MethodGet, "/attachments/%s/download", w.shared(func(tw *teamWorld) int64 { return tw.attachmentID }), nil)},
		"preview-attachment":        {build: w.objects(http.MethodGet, "/attachments/%s/preview", w.shared(func(tw *teamWorld) int64 { return tw.imageID }), nil)},
		"delete-attachment": {build: w.objects(http.MethodDelete, "/attachments/%s", func(p *principal, team int) int64 {
			return w.newAttachment(team, w.author(p, team), "own.txt", []byte("pending"), false)
		}, nil)},
		"purge-attachment": {build: w.objects(http.MethodPost, "/attachments/%s/purge", func(_ *principal, team int) int64 {
			return w.newAttachment(team, w.teams[team].member, "leak.txt", []byte("password"), true)
		}, func(string, int) string { return `{"reason":"Shows a password"}` })},

		// Manual findings: entered with finding.create, changed with
		// finding.create, retested with finding.triage; read with finding.view.
		"score-cvss": {build: w.single(http.MethodPost, "/cvss/score", func(*principal, int) string {
			return `{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`
		})},
		"create-manual-finding": {build: w.objects(http.MethodPost, "/findings", w.shared(func(tw *teamWorld) int64 { return tw.assetID }), func(ref string, n int) string {
			return fmt.Sprintf(`{"kind":"vulnerability","title":"Entered %d","severity":"high","asset_id":%s}`, n, ref)
		})},
		"get-manual-finding": {build: w.objects(http.MethodGet, "/findings/%s/manual", w.shared(func(tw *teamWorld) int64 { return tw.manualID }), nil)},
		"update-manual-finding": {build: w.objects(http.MethodPatch, "/findings/%s/manual", fresh(w.newManual), func(_ string, n int) string {
			return fmt.Sprintf(`{"kind":"vulnerability","title":"Edited %d","severity":"medium","revision":0}`, n)
		})},
		"retest-finding": {build: w.teamObjects(http.MethodPost, "/findings/%s/retests", fresh(w.newManual), func(team, _ int) string {
			return fmt.Sprintf(`{"version_id":%d,"result":"fixed","note":"Retested"}`, w.teams[team].versionID)
		})},

		// Assessments: seen with finding.view on any of their products or
		// as a listed tester; managed with assessment.manage on all of them; drafts
		// are read and written by listed testers with finding.create and by managers,
		// and published by managers. Every draft fixture is in a new assessment that
		// lists the principal as a tester where it sees the team (newTesterDraft).
		"list-assessments": {build: w.list("/assessments", "/assessments?product_id=%s", func(tw *teamWorld) int64 { return tw.productID }), list: "assessment"},
		"create-assessment": {build: w.objects(http.MethodPost, "/assessments", sharedProduct, func(ref string, n int) string {
			return fmt.Sprintf(`{"name":"Assessment %d","type":"pentest","status":"planned","product_ids":[%s]}`, n, ref)
		})},
		"get-assessment": {build: w.objects(http.MethodGet, "/assessments/%s", w.shared(func(tw *teamWorld) int64 { return tw.assessmentID }), nil)},
		"update-assessment": {build: w.teamObjects(http.MethodPut, "/assessments/%s", fresh(func(team int) int64 { return w.newAssessment(team, 0) }), func(team, n int) string {
			return fmt.Sprintf(`{"name":"Changed %d","type":"audit","status":"reporting","product_ids":[%d],"revision":0}`, n, w.teams[team].productID)
		})},
		"delete-assessment":        {build: w.objects(http.MethodDelete, "/assessments/%s", fresh(func(team int) int64 { return w.newAssessment(team, 0) }), nil)},
		"list-assessment-findings": {build: w.objects(http.MethodGet, "/assessments/%s/findings", w.shared(func(tw *teamWorld) int64 { return tw.assessmentID }), nil), list: "finding"},
		"list-drafts": {build: w.objects(http.MethodGet, "/assessments/%s/drafts", func(p *principal, team int) int64 {
			return w.draftAssessment[w.newTesterDraft(p, team)]
		}, nil), list: "draft"},
		"create-draft": {build: w.teamObjects(http.MethodPost, "/assessments/%s/drafts", func(p *principal, team int) int64 {
			return w.newAssessment(team, w.tester(p, team))
		}, func(team, n int) string {
			return fmt.Sprintf(`{"kind":"weakness","title":"Draft %d","severity":"low","asset_id":%d}`, n, w.teams[team].assetID)
		})},
		"get-draft": {build: w.objects(http.MethodGet, "/drafts/%s", w.newTesterDraft, nil)},
		"update-draft": {build: w.teamObjects(http.MethodPut, "/drafts/%s", w.newTesterDraft, func(team, n int) string {
			return fmt.Sprintf(`{"kind":"vulnerability","title":"Draft edited %d","severity":"high","asset_id":%d,"revision":0}`, n, w.teams[team].assetID)
		})},
		"delete-draft": {build: w.objects(http.MethodDelete, "/drafts/%s", w.newTesterDraft, nil)},
		// The path names the assessment, the body its draft.
		"publish-drafts": {build: w.objects(http.MethodPost, "/assessments/%s/publish", func(p *principal, team int) int64 {
			return w.draftAssessment[w.newTesterDraft(p, team)]
		}, func(ref string, _ int) string {
			id, _ := strconv.ParseInt(ref, 10, 64)
			draft := int64(missingID)
			for d, a := range w.draftAssessment {
				if a == id {
					draft = d
				}
			}
			return fmt.Sprintf(`{"draft_ids":[%d]}`, draft)
		})},
		// Files of drafts and assessments: draft files with the draft,
		// assessment files uploaded by managers and seen with the assessment.
		"upload-draft-attachment": {build: w.fileUploadVariants("/drafts/%s/attachments", w.newTesterDraft)},
		"list-draft-attachments": {build: w.objects(http.MethodGet, "/drafts/%s/attachments", func(p *principal, team int) int64 {
			d := w.newTesterDraft(p, team)
			w.newDraftFile(team, d)
			return d
		}, nil), list: "attachment"},
		"upload-assessment-attachment": {build: w.fileUploadVariants("/assessments/%s/attachments", fresh(func(team int) int64 { return w.newAssessment(team, 0) }))},
		"list-assessment-attachments":  {build: w.objects(http.MethodGet, "/assessments/%s/attachments", w.shared(func(tw *teamWorld) int64 { return tw.assessmentID }), nil), list: "attachment"},

		// Proposals.
		"list-proposals":   {build: w.list("/proposals?view=review", "/proposals?view=review&product_id=%s", func(tw *teamWorld) int64 { return tw.productID }), list: "proposal"},
		"approve-proposal": {build: w.objects(http.MethodPost, "/proposals/%s/approve", proposal, nil)},
		"reject-proposal": {build: w.objects(http.MethodPost, "/proposals/%s/reject", proposal, func(string, int) string {
			return `{"reason":"Not convincing"}`
		})},
		// Only the proposer withdraws: the principal's own proposals.
		"withdraw-proposal": {build: w.objects(http.MethodPost, "/proposals/%s/withdraw", func(p *principal, team int) int64 {
			return w.newProposal(team, w.author(p, team), w.finding(team, nil))
		}, nil)},

		// The instance policy.
		"get-instance-triage-policy": {build: w.single(http.MethodGet, "/triage-policy", nil)},
		"set-instance-triage-policy": {build: w.single(http.MethodPut, "/triage-policy", func(*principal, int) string {
			var rev int
			check(w.t, w.db.QueryRowContext(w.ctx, "SELECT revision FROM triage_policies WHERE product_key = 0").Scan(&rev))
			return fmt.Sprintf(`{"document":%s,"revision":%d}`, w.policyDocument, rev)
		})},
		"get-instance-sla-policy": {build: w.single(http.MethodGet, "/sla-policy", nil)},
		// The license policy: read with finding.view anywhere, changed with
		// risk_policy.manage.
		"get-license-policy": {build: w.single(http.MethodGet, "/license-policy", nil)},
		"list-spdx-licenses": {build: w.single(http.MethodGet, "/license-policy/spdx-licenses", nil)},
		"set-license-policy": {build: w.single(http.MethodPut, "/license-policy", func(*principal, int) string {
			var rev int
			check(w.t, w.db.QueryRowContext(w.ctx, "SELECT revision FROM license_policy WHERE id = 1").Scan(&rev))
			return fmt.Sprintf(`{"document":%s,"revision":%d}`, w.licenseDocument, rev)
		})},
		// The risk policy: read with finding.view anywhere, changed with
		// risk_policy.manage in the global scope.
		"get-risk-policy": {build: w.single(http.MethodGet, "/risk-policy", nil)},
		"set-risk-policy": {build: w.single(http.MethodPut, "/risk-policy", func(*principal, int) string {
			var rev int
			check(w.t, w.db.QueryRowContext(w.ctx, "SELECT revision FROM risk_policy WHERE id = 1").Scan(&rev))
			return fmt.Sprintf(`{"document":%s,"revision":%d}`, w.riskDocument, rev)
		})},
		// Vulnerability intelligence: read with finding.view anywhere, loaded
		// and the download switched with settings.manage in the global scope.
		"get-intel":       {build: w.single(http.MethodGet, "/intel", nil)},
		"load-intel-kev":  {build: w.raw(http.MethodPost, "/intel/kev", "application/json", intelKEV)},
		"load-intel-epss": {build: w.raw(http.MethodPost, "/intel/epss", "text/csv", intelEPSS)},
		"set-intel-download": {build: w.single(http.MethodPut, "/intel/download", func(*principal, int) string {
			return `{"enabled":false}`
		})},

		// Dashboards: the global one shows the caller's products only, which
		// the leak check verifies by the team markers in the product names.
		"get-global-dashboard":  {build: w.single(http.MethodGet, "/dashboards/global", nil)},
		"get-team-dashboard":    {build: w.objects(http.MethodGet, "/dashboards/teams/%s", w.shared(func(tw *teamWorld) int64 { return tw.id }), nil)},
		"get-product-dashboard": {build: w.objects(http.MethodGet, "/dashboards/products/%s", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		// Trends: the same scope as the dashboards.
		"get-global-trends":  {build: w.single(http.MethodGet, "/dashboards/global/trends", nil)},
		"get-team-trends":    {build: w.objects(http.MethodGet, "/dashboards/teams/%s/trends", w.shared(func(tw *teamWorld) int64 { return tw.id }), nil)},
		"get-product-trends": {build: w.objects(http.MethodGet, "/dashboards/products/%s/trends", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"set-instance-sla-policy": {build: w.single(http.MethodPut, "/sla-policy", func(*principal, int) string {
			var rev int
			check(w.t, w.db.QueryRowContext(w.ctx, "SELECT revision FROM sla_policies WHERE product_key = 0").Scan(&rev))
			return fmt.Sprintf(`{"document":%s,"revision":%d}`, w.slaDocument, rev)
		})},

		// Saved filters: the objects are team filters; the
		// personal axis is the principal's own filter, another person's and a missing
		// one. The list adds a team's filters with team_id.
		"list-saved-filters": {
			build: w.list("/saved-filters", "/saved-filters?team_id=%s", func(tw *teamWorld) int64 { return tw.id }),
			list:  "saved_filter",
		},
		"create-saved-filter": {build: w.createFilterVariants()},
		"update-saved-filter": {build: w.filterVariants(http.MethodPut, func(_ string, n int) string {
			return fmt.Sprintf(`{"name":"Renamed %d","query":""}`, n)
		})},
		"delete-saved-filter": {build: w.filterVariants(http.MethodDelete, nil)},

		// Notifications: personal. Every person has one about each team
		// (setUp); the list shows only those about visible products.
		"list-mentionable-users":     {build: w.objects(http.MethodGet, "/findings/%s/mentionable-users", sharedFinding, nil)},
		"list-notifications":         {build: w.single(http.MethodGet, "/notifications", nil), list: "notification"},
		"count-unread-notifications": {build: w.single(http.MethodGet, "/notifications/unread-count", nil)},
		"mark-notifications-read": {build: w.single(http.MethodPost, "/notifications/read", func(p *principal, _ int) string {
			// The caller's notification about each team: only its own change.
			return fmt.Sprintf(`{"ids":[%d]}`, w.newNotification(w.author(p, teamA), teamB))
		})},
		"get-notification-preferences": {build: w.single(http.MethodGet, "/notifications/preferences", nil)},
		"set-notification-preferences": {build: w.single(http.MethodPut, "/notifications/preferences", func(*principal, int) string {
			return `{"locale":"de","kinds":[{"kind":"mention","delivery":"digest","email":false}]}`
		})},
		"list-email-deliveries": {build: w.single(http.MethodGet, "/email/deliveries", nil)},

		// The tag catalog belongs to the instance: no own or foreign
		// variants, a fresh tag ("-") and a missing one. Applying tags is part of the
		// product and asset operations.
		"list-tags": {build: w.single(http.MethodGet, "/tags", nil)},
		"create-tag": {build: w.single(http.MethodPost, "/tags", func(_ *principal, n int) string {
			return fmt.Sprintf(`{"name":"matrix-new-%d","description":"Matrix"}`, n)
		})},
		"update-tag": {build: w.tagVariants(http.MethodPatch, func(string, int) string { return `{"description":"Changed"}` })},
		"delete-tag": {build: w.tagVariants(http.MethodDelete, nil)},

		// Jira. Connections belong to the instance: a fresh connection
		// ("-") and a missing one; a changed connection keeps its address, so that no
		// token is needed. Products of both teams are mapped to the fake site.
		"list-jira-connections": {build: w.single(http.MethodGet, "/settings/jira-connections", nil)},
		"create-jira-connection": {build: w.single(http.MethodPost, "/settings/jira-connections", func(_ *principal, n int) string {
			return fmt.Sprintf(`{"name":"Matrix %d","base_url":%q,"kind":"cloud","account_email":%q,"token":%q,"enabled":true}`,
				n, w.jiraSite.URL, jiratest.Email, jiratest.Token)
		})},
		"get-jira-connection": {build: w.jiraConnectionVariants(http.MethodGet, "", nil)},
		"update-jira-connection": {build: w.jiraConnectionVariants(http.MethodPut, "", func(_ string, n int) string {
			return fmt.Sprintf(`{"name":"Matrix changed %d","base_url":%q,"kind":"cloud","account_email":%q,"enabled":true}`,
				n, w.jiraSite.URL, jiratest.Email)
		})},
		"delete-jira-connection": {build: w.jiraConnectionVariants(http.MethodDelete, "", nil)},
		"test-jira-connection":   {build: w.jiraConnectionVariants(http.MethodPost, "/test", nil)},
		"get-product-jira":       {build: w.objects(http.MethodGet, "/products/%s/jira", w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		// The values the world maps with, so that the requests change nothing.
		"put-product-jira": {build: w.objects(http.MethodPut, "/products/%s/jira", w.shared(func(tw *teamWorld) int64 { return tw.productID }), func(string, int) string {
			return fmt.Sprintf(`{"connection_id":%d,"project_key":"SEC","issue_type_id":"1","done_status":"Done"}`, w.jiraConn)
		})},
		"delete-product-jira": {build: w.objects(http.MethodDelete, "/products/%s/jira", fresh(w.newMappedProduct), nil)},
		"list-product-jira-projects": {build: w.objects(http.MethodGet, "/products/%s/jira/projects?connection_id="+id(w.jiraConn),
			w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"list-product-jira-issue-types": {build: w.objects(http.MethodGet, "/products/%s/jira/projects/SEC/issue-types?connection_id="+id(w.jiraConn),
			w.shared(func(tw *teamWorld) int64 { return tw.productID }), nil)},
		"create-jira-issues": {build: w.objects(http.MethodPost, "/jira-issues", freshFinding, func(ref string, _ int) string {
			return fmt.Sprintf(`{"finding_ids":[%s]}`, ref)
		})},
		"list-finding-jira-issues": {build: w.objects(http.MethodGet, "/findings/%s/jira-issues", sharedFinding, nil)},
		// Each request links an issue opened by hand in the fake.
		"link-finding-jira-issue": {build: w.objects(http.MethodPost, "/findings/%s/jira-issues", freshFinding, func(string, int) string {
			return fmt.Sprintf(`{"key":%q}`, w.jiraSite.Add("SEC", "Opened by hand").Key)
		})},
		"unlink-finding-jira-issue": {build: w.unlinkJiraVariants()},
		// Assignment rules. The rules of the shared product are replaced
		// with the same list; runs need a fresh product, as a queued run blocks the
		// next (the job does not run in the matrix).
		"get-assignment-rules": {build: w.objects(http.MethodGet, "/products/%s/assignment-rules", sharedProduct, nil)},
		"put-assignment-rules": {build: w.objects(http.MethodPut, "/products/%s/assignment-rules", sharedProduct, func(string, int) string {
			return fmt.Sprintf(`{"rules":[{"pattern":"/src/","assignee_id":%d},{"pattern":"package:openssl*","assignee_id":%d}]}`, w.ruleOwner, w.ruleOwner)
		})},
		"test-assignment-rules": {build: w.objects(http.MethodPost, "/products/%s/assignment-rules/test", sharedProduct, func(string, int) string {
			return `{"path":"src/main.go"}`
		})},
		"apply-assignment-rules": {build: w.objects(http.MethodPost, "/products/%s/assignment-rules/apply", fresh(func(team int) int64 {
			productID, _ := w.newProduct(team)
			return productID
		}), nil)},
		"list-rule-assignable-users": {build: w.objects(http.MethodGet, "/products/%s/assignment-rules/assignable-users?q=rule", sharedProduct, nil)},
		"delete-asset-codeowners":    {build: w.codeownersVariants()},
	}
	return ops
}

// codeownersVariants delete the CODEOWNERS file of the own, foreign and a missing
// product's asset; the asset axis names an asset of team B (or a missing one) under
// the product of team A. The files are written again before each principal.
func (w *world) codeownersVariants() func(*principal) []variant {
	return func(*principal) []variant {
		for team := range w.teams {
			w.codeowners(team)
		}
		a, b := w.teams[teamA], w.teams[teamB]
		missing := strconv.Itoa(missingID)
		path := func(product, asset string) string { return fmt.Sprintf("/products/%s/codeowners/%s", product, asset) }
		return []variant{
			{name: "own", team: teamA, ref: id(a.productID), req: request{method: http.MethodDelete, path: path(id(a.productID), id(a.assetID))}},
			{name: "foreign", team: teamB, ref: id(b.productID), req: request{method: http.MethodDelete, path: path(id(b.productID), id(b.assetID))}},
			{name: "missing", team: noTeam, ref: missing, req: request{method: http.MethodDelete, path: path(missing, missing)}},
			{name: "asset:foreign", team: teamB, ref: id(b.assetID), subject: id(a.productID), req: request{
				method: http.MethodDelete, path: path(id(a.productID), id(b.assetID)),
			}},
			{name: "asset:missing", team: noTeam, ref: missing, subject: id(a.productID), req: request{
				method: http.MethodDelete, path: path(id(a.productID), missing),
			}},
		}
	}
}

// jiraConnectionVariants act on a fresh connection ("-") and a missing one; suffix
// follows the connection's path.
func (w *world) jiraConnectionVariants(method, suffix string, body bodyFn) func(*principal) []variant {
	return func(*principal) []variant {
		n := w.next()
		path := "/settings/jira-connections/%s" + suffix
		return []variant{
			w.variant("-", noTeam, id(w.newJiraConnection()), method, path, body, n),
			w.variant("missing", noTeam, strconv.Itoa(missingID), method, path, body, n),
		}
	}
}

// newMappedProduct creates a product of a team mapped to the fake Jira.
func (w *world) newMappedProduct(team int) int64 {
	productID, _ := w.newProduct(team)
	w.mapJira(productID)
	return productID
}

// unlinkJiraVariants unlink the issue of a new finding of the own, foreign and a
// missing finding; the issue axis names an issue of team B's finding (or a missing
// one) under a finding of team A.
func (w *world) unlinkJiraVariants() func(*principal) []variant {
	return func(*principal) []variant {
		out := make([]variant, 0, 5)
		for _, v := range []struct {
			name           string
			team           int
			finding, issue string
			ref, subject   string
		}{
			{name: "own", team: teamA},
			{name: "foreign", team: teamB},
			{name: "missing", team: noTeam},
			{name: "issue:foreign", team: teamB},
			{name: "issue:missing", team: noTeam},
		} {
			switch v.name {
			case "own", "foreign":
				f, i := w.newJiraIssue(v.team)
				v.finding, v.issue, v.ref = id(f), id(i), id(f)
			case "missing":
				v.finding, v.issue, v.ref = strconv.Itoa(missingID), strconv.Itoa(missingID), strconv.Itoa(missingID)
			case "issue:foreign":
				f, _ := w.newJiraIssue(teamA)
				_, i := w.newJiraIssue(teamB)
				v.finding, v.issue, v.ref, v.subject = id(f), id(i), id(i), id(f)
			case "issue:missing":
				f, _ := w.newJiraIssue(teamA)
				v.finding, v.issue, v.ref, v.subject = id(f), strconv.Itoa(missingID), strconv.Itoa(missingID), id(f)
			}
			out = append(out, variant{name: v.name, team: v.team, ref: v.ref, subject: v.subject, req: request{
				method: http.MethodDelete, path: fmt.Sprintf("/findings/%s/jira-issues/%s", v.finding, v.issue),
			}})
		}
		return out
	}
}

// newPerson creates a person with the team viewer role in team (none for -1).
func (w *world) newPerson(team int) int64 {
	if team < 0 {
		return w.newUser(fmt.Sprintf("person-%d", w.next()), "", authz.Scope{})
	}
	return w.newUser(fmt.Sprintf("person-%d", w.next()), authz.RoleTeamViewer, authz.TeamScope(w.teams[team].id))
}

// ownComment returns a new comment of the principal on the team's shared finding.
func (w *world) ownComment() idFn {
	return func(p *principal, team int) int64 {
		return w.newComment(w.author(p, team), w.teams[team].findingID, team)
	}
}

// createFilterVariants creates a personal filter ("-"), a filter of the own, a
// foreign and a missing team, and an instance filter (scope:instance).
func (w *world) createFilterVariants() func(*principal) []variant {
	personal := w.single(http.MethodPost, "/saved-filters", func(_ *principal, n int) string {
		return fmt.Sprintf(`{"name":"Matrix %d","query":"triage=active"}`, n)
	})
	team := w.objects(http.MethodPost, "/saved-filters", w.shared(func(tw *teamWorld) int64 { return tw.id }), func(ref string, n int) string {
		return fmt.Sprintf(`{"name":"Matrix %d","query":"triage=active","scope":"team","team_id":%s}`, n, ref)
	})
	return func(p *principal) []variant {
		out := append(personal(p), team(p)...)
		return append(out, variant{name: "scope:instance", team: noTeam, req: request{
			method: http.MethodPost, path: "/saved-filters",
			body: fmt.Appendf(nil, `{"name":"Matrix %d","query":"triage=active","scope":"instance"}`, w.next()),
		}})
	}
}

// filterVariants changes a new filter of the own, a foreign and a missing team, and
// on the personal axis a new filter of the principal, of another person, and a
// missing one.
func (w *world) filterVariants(method string, body bodyFn) func(*principal) []variant {
	team := w.objects(method, "/saved-filters/%s", fresh(w.newTeamFilter), body)
	return func(p *principal) []variant {
		out := team(p)
		own := w.newPersonalFilter(w.author(p, teamA))
		foreign := w.newSavedFilter(w.teams[teamB].member, teamB)
		n1, n2 := w.next(), w.next()
		return append(out,
			w.variant("personal:own", teamA, strconv.FormatInt(own, 10), method, "/saved-filters/%s", body, n1),
			w.variant("personal:foreign", teamB, strconv.FormatInt(foreign, 10), method, "/saved-filters/%s", body, n2),
			w.variant("personal:missing", noTeam, strconv.Itoa(missingID), method, "/saved-filters/%s", body, n2),
		)
	}
}

// tagVariants change a new tag ("-") and a missing one.
func (w *world) tagVariants(method string, body bodyFn) func(*principal) []variant {
	return func(*principal) []variant {
		n := w.next()
		return []variant{
			w.variant("-", noTeam, id(w.newTag()), method, "/tags/%s", body, n),
			w.variant("missing", noTeam, strconv.Itoa(missingID), method, "/tags/%s", body, n),
		}
	}
}

// tokenVariants deletes a new token of the team's service account; the token axis
// names a token of team B's account (or a missing one) under team A's account.
func (w *world) tokenVariants() func(*principal) []variant {
	return func(*principal) []variant {
		out := make([]variant, 0, 5)
		for _, v := range []struct {
			name      string
			team      int
			sa, token string
			ref       string
		}{
			{name: "own", team: teamA},
			{name: "foreign", team: teamB},
			{name: "missing", team: noTeam},
			{name: "token:foreign", team: teamB},
			{name: "token:missing", team: noTeam},
		} {
			switch v.name {
			case "own", "foreign":
				tw := w.teams[v.team]
				v.sa, v.token, v.ref = id(tw.saID), id(w.newToken(tw.saID)), id(tw.saID)
			case "missing":
				v.sa, v.token, v.ref = strconv.Itoa(missingID), strconv.Itoa(missingID), strconv.Itoa(missingID)
			case "token:foreign":
				v.sa, v.token = id(w.teams[teamA].saID), id(w.newToken(w.teams[teamB].saID))
				v.ref = v.token
			case "token:missing":
				v.sa, v.token, v.ref = id(w.teams[teamA].saID), strconv.Itoa(missingID), strconv.Itoa(missingID)
			}
			out = append(out, variant{name: v.name, team: v.team, ref: v.ref, req: request{
				method: http.MethodDelete, path: fmt.Sprintf("/service-accounts/%s/tokens/%s", v.sa, v.token),
			}})
		}
		return out
	}
}

// uploadVariants upload a report to the own, foreign and a missing product, named
// by slug as pipelines do.
// attachmentUploadVariants upload a text file for the shared finding of the own, a
// foreign and a missing team.
func (w *world) attachmentUploadVariants() func(*principal) []variant {
	return func(*principal) []variant {
		out := make([]variant, 0, 3)
		for _, v := range []struct {
			name string
			team int
			ref  string
		}{
			{"own", teamA, strconv.FormatInt(w.teams[teamA].findingID, 10)},
			{"foreign", teamB, strconv.FormatInt(w.teams[teamB].findingID, 10)},
			{"missing", noTeam, strconv.Itoa(missingID)},
		} {
			ct, body := multipartBody(w.t, formField{name: "file", value: "note.txt", file: []byte("matrix note")})
			out = append(out, variant{name: v.name, team: v.team, ref: v.ref, req: request{
				method: http.MethodPost, path: "/findings/" + v.ref + "/attachments", body: body.Bytes(), contentType: ct,
			}})
		}
		return out
	}
}

// fileUploadVariants upload a text file to the object of path (with %s for its ID)
// of the own, a foreign and a missing team.
func (w *world) fileUploadVariants(path string, id idFn) func(*principal) []variant {
	return func(p *principal) []variant {
		out := make([]variant, 0, 3)
		for _, v := range []struct {
			name string
			team int
			ref  string
		}{
			{"own", teamA, strconv.FormatInt(id(p, teamA), 10)},
			{"foreign", teamB, strconv.FormatInt(id(p, teamB), 10)},
			{"missing", noTeam, strconv.Itoa(missingID)},
		} {
			ct, body := multipartBody(w.t, formField{name: "file", value: "note.txt", file: []byte("matrix note")})
			out = append(out, variant{name: v.name, team: v.team, ref: v.ref, req: request{
				method: http.MethodPost, path: fmt.Sprintf(path, v.ref), body: body.Bytes(), contentType: ct,
			}})
		}
		return out
	}
}

func (w *world) uploadVariants() func(*principal) []variant {
	return func(*principal) []variant {
		out := make([]variant, 0, 4)
		for _, v := range []struct {
			name, slug string
			team       int
			full       bool
		}{
			{"own", w.teams[teamA].productSlug, teamA, false},
			{"foreign", w.teams[teamB].productSlug, teamB, false},
			{"missing", "no-such-product", noTeam, false},
			// A person's full scan also needs finding.triage.
			{"own-full", w.teams[teamA].productSlug, teamA, true},
		} {
			fields := []formField{{name: "product", value: v.slug}, {name: "format", value: "sarif"}}
			if v.full {
				fields = append(fields, formField{name: "close_missing", value: "true"})
			}
			ct, body := multipartBody(w.t, append(fields, formField{name: "file", file: []byte(`{"version":"2.1.0","runs":[]}`)})...)
			out = append(out, variant{name: v.name, team: v.team, ref: v.slug, req: request{
				method: http.MethodPost, path: "/scans", body: body.Bytes(), contentType: ct,
			}})
		}
		return out
	}
}

func id(n int64) string { return strconv.FormatInt(n, 10) }
