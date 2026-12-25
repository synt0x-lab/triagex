//go:build integration

package app_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/synt0x-lab/triagex/internal/access"
	"github.com/synt0x-lab/triagex/internal/app"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/auth/oidctest"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/config"
	"github.com/synt0x-lab/triagex/internal/httpapi"
	"github.com/synt0x-lab/triagex/internal/jira/jiratest"
	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
	"github.com/synt0x-lab/triagex/internal/platform/logging"
	"github.com/synt0x-lab/triagex/internal/secrets"
)

// notRecorded names the audit actions that TestNoSecretInAuditLogOrServerLog does not
// produce, with the reason why they can hold no secret.
var notRecorded = map[string]string{
	audit.ActionFindingEventsDigest: "written by a job for days that are over: a day, a count and a hash of finding_events, which is searched itself",
	audit.ActionIntelDownloadUpdate: "holds whether the download is on; turning it on in a test would reach the internet",
}

// storedOnPurpose names the columns that hold a secret by design, outside the tables of
// logs and messages.
var storedOnPurpose = map[string]string{
	"users.password_hash":           "the Argon2id hash of the password",
	"sessions.id":                   "the SHA-256 of the session token, a random value",
	"api_tokens.token_hash":         "the SHA-256 of the API token, a random value",
	"mfa_challenges.id":             "the SHA-256 of the challenge token, a random value",
	"user_recovery_codes.code_hash": "the SHA-256 of a recovery code with 80 random bits",
	"oidc_logins.id":                "the SHA-256 of the login cookie, a random value",
	"oidc_logins.state":             "compared at the callback; valid for minutes, used once",
	"oidc_logins.nonce":             "compared at the callback; valid for minutes, used once",
	"oidc_logins.code_verifier":     "sent to the identity provider at the callback; valid for minutes, used once",
}

// TestNoSecretInAuditLogOrServerLog runs the server as it runs in production, uses
// every operation that takes or returns a secret, with success and with failure, and
// then searches the database and the server log for all of these secrets.
//
// It is complete by construction: the places where a secret enters or leaves come from
// the API description and the configuration, the audit actions from the source. A new
// one fails the test until the test uses it or an exception with a reason names it.
func TestNoSecretInAuditLogOrServerLog(t *testing.T) {
	t.Parallel()
	scan := &leakScan{}
	log := &logBuffer{}
	db := dbtest.OpenMigrated(t)
	dir := t.TempDir()
	idp := oidctest.New(t)
	mail := newMailServer(t)
	jiraSite := jiratest.New(t, true)
	jiraSite.Echo()

	cfg := config.Default()
	cfg.Server.Addr, cfg.Server.PublicURL = "127.0.0.1:0", "https://triagex.test"
	cfg.Server.TrustedProxies = []string{"127.0.0.1"}
	account := dbtest.Account(t, db, randomText(30), "SELECT, INSERT, UPDATE, DELETE")
	migrator := dbtest.Account(t, db, randomText(30), "ALL PRIVILEGES")
	cfg.Database.Host, cfg.Database.Port, cfg.Database.Name = account.Host, account.Port, account.Name
	cfg.Database.User, cfg.Database.Password = account.User, account.Password
	cfg.Database.AutoMigrate = true
	cfg.Database.MigrateUser, cfg.Database.MigratePassword = migrator.User, migrator.Password
	cfg.Auth.ClientMaxFailures, cfg.Auth.SprayAlertFailures = 3, 20
	cfg.Auth.OIDC.Issuer, cfg.Auth.OIDC.ClientID, cfg.Auth.OIDC.ClientSecret = idp.URL, oidctest.ClientID, randomText(30)
	cfg.Auth.OIDC.AllowHTTP = true
	idp.SetClientSecret(cfg.Auth.OIDC.ClientSecret)
	cfg.Email.SMTP.Host, cfg.Email.SMTP.Port, cfg.Email.SMTP.TLS = "localhost", mail.port(), config.SMTPTLSNone
	cfg.Email.SMTP.Username, cfg.Email.SMTP.Password, cfg.Email.SMTP.From = "mailer", newPassword(), "triagex@example.com"
	cfg.Storage.Path = filepath.Join(dir, "data")
	cfg.Audit.KeysFile, cfg.Secrets.KeysFile = filepath.Join(dir, "audit.keys"), filepath.Join(dir, "secrets.keys")
	for file, generate := range map[string]func(string) (string, error){
		cfg.Audit.KeysFile: audit.GenerateKey, cfg.Secrets.KeysFile: secrets.GenerateKey,
	} {
		if _, err := generate(file); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Integrations.AllowedNetworks = []string{"127.0.0.0/8", "::1/128"}
	cfg.Integrations.CAFile = filepath.Join(dir, "jira.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: jiraSite.Certificate().Raw})
	if err := os.WriteFile(cfg.Integrations.CAFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Jobs.PollInterval = 50 * time.Millisecond
	cfg.Log.Level = "debug"
	configSecrets(t, scan, cfg, func(name string) []byte {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	})

	logger := logging.New(cfg.Log, log)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- app.Serve(ctx, cfg, logger) }()
	var base string
	eventually(t, "the server to listen", func() bool {
		select {
		case err := <-served:
			t.Fatalf("the server stopped: %v\n%s", err, strings.Join(log.lines(), ""))
		default:
		}
		for _, l := range log.lines() {
			var line struct{ Msg, Addr string }
			if json.Unmarshal([]byte(l), &line) == nil && line.Msg == "http server listening" {
				base = "http://" + line.Addr
			}
		}
		return base != ""
	})

	_, api, err := httpapi.NewRouter(httpapi.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fields := secretFields(t, api.OpenAPI())
	c := &client{
		t: t, base: base, ops: map[string]*huma.Operation{}, secrets: scan,
		seen: map[secretField]bool{}, succeeded: map[string]bool{},
	}
	for _, o := range operationsOf(api.OpenAPI()) {
		c.ops[o.OperationID] = o
	}
	f := &flow{client: c, ctx: ctx, db: db, idp: idp, jira: jiraSite, cfg: cfg, commandLine: auth.NewService(auth.Options{
		DB: db, Config: cfg.Auth, Logger: logger, PublicURL: cfg.Server.PublicURL,
	})}
	f.run()

	eventually(t, "the jobs, the e-mails and the forwarding of audit events to finish", func() bool {
		events := f.number("SELECT COUNT(*) FROM audit_events")
		forwarded := 0
		for _, l := range log.lines() {
			if strings.Contains(l, `"msg":"audit event"`) {
				forwarded++
			}
		}
		return forwarded >= events && len(mail.received()) > 0 &&
			f.number("SELECT COUNT(*) FROM notification_outbox") == 0 &&
			f.number("SELECT COUNT(*) FROM jobs WHERE state = 'running' OR state = 'pending' AND run_at < UTC_TIMESTAMP()") == 0
	})
	stop()
	if err := <-served; err != nil {
		t.Errorf("the server stopped with an error: %v", err)
	}
	// Password hashes would allow an attack on the passwords.
	f.collectHashes()
	for _, s := range idp.Secrets() {
		scan.add("token request of single sign-on", s)
	}

	// Every operation and field with a secret was used, and every audit action recorded.
	for field := range fields {
		if !c.seen[field] {
			t.Errorf("%s may hold a secret: use it in this test, or name it in notSecret with the reason", field)
		}
		if !c.succeeded[field.operation] {
			t.Errorf("%s takes or returns a secret, but the test never used it successfully", field.operation)
		}
	}
	recorded := f.column("SELECT DISTINCT action FROM audit_events")
	defined := auditActions(t)
	for _, a := range defined {
		_, exempt := notRecorded[a]
		switch done := slices.Contains(recorded, a); {
		case !done && !exempt:
			t.Errorf("audit action %s was not recorded: produce it in this test, or name it in notRecorded with the reason", a)
		case done && exempt:
			t.Errorf("audit action %s was recorded; remove it from notRecorded", a)
		}
	}
	for _, a := range recorded {
		if !slices.Contains(defined, a) {
			t.Errorf("audit action %s is not a constant of package audit", a)
		}
	}
	t.Logf("%d secrets in %d forms, %d fields of %d operations, %d audit actions, %d log lines",
		len(scan.known), len(scan.needles), len(fields), len(c.succeeded), len(recorded), len(log.lines()))

	searchDatabase(t, dbtest.Root(t, db), scan, f.typedAsUsername)
	searchLog(t, log.lines(), scan, f.typedAsUsername)
	for _, m := range mail.received() {
		for name, form := range scan.find(m) {
			t.Errorf("an e-mail contains %s (%s)", name, form)
		}
	}
}

// eventually waits until done reports true.
func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited too long for %s", what)
		}
	}
}

// auditActions returns the values of the Action… constants of package audit.
func auditActions(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../audit/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("source of package audit: %v, %v", files, err)
	}
	var out []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range spec.Names {
				if !strings.HasPrefix(id.Name, "Action") {
					continue
				}
				lit, ok := spec.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("audit.%s is no literal", id.Name)
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, v)
			}
			return true
		})
	}
	return out
}

// databaseSearch searches a database.
type databaseSearch struct {
	t  *testing.T
	db *sql.DB
	// scan are the secrets; typed is what someone typed as the username of a failed
	// login, which may stand in audit_events.actor_name only.
	scan, typed *leakScan
	// allowed are the columns where a secret was found that may be there.
	allowed map[string]bool
}

// searchDatabase searches every column of every table.
func searchDatabase(t *testing.T, db *sql.DB, scan, typed *leakScan) {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()")
	if err != nil {
		t.Fatal(err)
	}
	s := &databaseSearch{t: t, db: db, scan: scan, typed: typed, allowed: map[string]bool{}}
	for _, table := range texts(t, rows) {
		count := s.table(table)
		switch table {
		case "audit_events", "finding_events", "notifications", "email_deliveries":
			if count == 0 {
				t.Errorf("%s is empty: there was nothing to search", table)
			}
		}
	}
	// These also show that the search finds what is there.
	for column := range storedOnPurpose {
		if !s.allowed[column] {
			t.Errorf("no secret found in %s: is the exception still needed?", column)
		}
	}
	if !s.allowed["audit_events.actor_name"] {
		t.Error("the username of the failed login is not in the audit log: is the exception still needed?")
	}
}

// table searches a table and returns the number of its rows.
func (s *databaseSearch) table(table string) int {
	s.t.Helper()
	rows, err := s.db.QueryContext(context.Background(), "SELECT * FROM `"+table+"`")
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		s.t.Fatal(err)
	}
	values, targets := make([]sql.RawBytes, len(columns)), make([]any, len(columns))
	for i := range values {
		targets[i] = &values[i]
	}
	count := 0
	for rows.Next() {
		if err := rows.Scan(targets...); err != nil {
			s.t.Fatal(err)
		}
		count++
		for i, v := range values {
			s.value(table+"."+columns[i], string(v))
		}
	}
	if err := rows.Err(); err != nil {
		s.t.Fatal(err)
	}
	return count
}

func (s *databaseSearch) value(column, v string) {
	s.t.Helper()
	for name, form := range s.scan.find(v) {
		if _, ok := storedOnPurpose[column]; ok {
			s.allowed[column] = true
			continue
		}
		s.t.Errorf("%s contains %s (%s): %.300q", column, name, form, v)
	}
	if len(s.typed.find(v)) == 0 {
		return
	}
	if column == "audit_events.actor_name" {
		s.allowed[column] = true
		return
	}
	s.t.Errorf("%s contains what was typed as a username: %.300q", column, v)
}

// durations are nanoseconds in the access log, which may look like a one-time code.
var durations = regexp.MustCompile(`"duration":\d+`)

// searchLog searches the server log, with the forwarded audit events.
func searchLog(t *testing.T, lines []string, scan, typed *leakScan) {
	t.Helper()
	for _, line := range lines {
		for name, form := range scan.find(durations.ReplaceAllString(line, `"duration":0`)) {
			t.Errorf("the server log contains %s (%s): %.600s", name, form, line)
		}
		if len(typed.find(line)) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["msg"] == "audit event" {
			delete(entry, "actor_name")
		}
		rest, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if len(typed.find(string(rest))) > 0 {
			t.Errorf("the server log contains what was typed as a username: %.600s", line)
		}
	}
}

// flow uses the API.
type flow struct {
	*client
	ctx  context.Context
	db   *sql.DB
	idp  *oidctest.Provider
	jira *jiratest.Server
	cfg  config.Config
	// commandLine is a second instance; it creates the first administrator, as the
	// command line does.
	commandLine *auth.Service
	// typedAsUsername are secrets that were typed into the username field.
	typedAsUsername *leakScan

	admin *caller
}

type person struct {
	*caller
	id       int64
	name     string
	password string
	totpKey  string
	recovery []string
}

func (f *flow) run() {
	f.typedAsUsername = &leakScan{}
	f.firstAdministrator()
	f.passwords()
	f.secondFactors()
	f.failedLogins()
	f.singleSignOn()
	ci := f.serviceAccounts()
	f.catalogAndFindings(ci)
	f.refusedInput()
}

func (f *flow) firstAdministrator() {
	password := f.secret("password of the first administrator", newPassword())
	u, err := f.commandLine.CreateUser(f.ctx, auth.NewUser{Username: "admin", DisplayName: "Admin", Password: password})
	if err != nil {
		f.t.Fatal(err)
	}
	system := access.NewService(access.Options{DB: f.db, Auth: f.commandLine, Authorizer: authz.System{}})
	for _, role := range []authz.Role{authz.RoleInstanceAdmin, authz.RoleSecurityLead} {
		if _, err := system.Grant(f.ctx, access.AssignmentInput{UserID: u.ID, Role: role, Scope: authz.GlobalScope}); err != nil {
			f.t.Fatal(err)
		}
	}
	f.collectHashes()
	p := &person{caller: f.caller(), id: u.ID, name: "admin", password: password}
	f.login(p)
	// Administrators need a second factor.
	f.enroll(p)
	f.admin = p.caller
}

// collectHashes registers the password hashes stored now.
func (f *flow) collectHashes() {
	for _, h := range f.column("SELECT password_hash FROM users WHERE password_hash IS NOT NULL") {
		f.secret("password hash", h)
	}
}

// person creates a person with a password of their own.
func (f *flow) person(name string) *person {
	p := &person{caller: f.caller(), name: name, password: newPassword()}
	first := newPassword()
	p.id = f.do(f.admin, "create-user", map[string]any{
		"username": name, "display_name": "Person " + name, "email": name + "@example.com", "password": first,
	}).id()
	f.collectHashes()
	f.do(p.caller, "login", map[string]any{"username": name, "password": first})
	f.do(p.caller, "change-password", map[string]any{"current_password": first, "new_password": p.password})
	f.collectHashes()
	return p
}

func (f *flow) login(p *person) {
	f.t.Helper()
	f.do(p.caller, "login", map[string]any{"username": p.name, "password": p.password})
}

func (f *flow) passwords() {
	p := f.person("alice")
	f.refused(p.caller, http.StatusUnprocessableEntity, "change-password", map[string]any{
		"current_password": newPassword(), "new_password": newPassword(),
	})
	f.do(f.admin, "reset-user-password", map[string]any{"password": newPassword()}, p.id)
	f.collectHashes()
	f.do(f.admin, "update-user", map[string]any{"display_name": "Alice", "disabled": true}, p.id)
	f.do(f.admin, "update-user", map[string]any{"disabled": false}, p.id)
	r := f.do(f.admin, "create-role-assignment", map[string]any{"user_id": p.id, "role": "security_auditor", "scope_type": "global"})
	f.do(f.admin, "delete-role-assignment", nil, r.id())
}

// code is the code that an authenticator app shows for key at the given time.
func code(t *testing.T, key string, at time.Time) string {
	t.Helper()
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, k)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:])&0x7fffffff)%1_000_000)
}

// nextCode returns a code that the server accepts after the one of the enrollment.
func (f *flow) nextCode(p *person) string {
	return code(f.t, p.totpKey, time.Now().Add(30*time.Second))
}

// enrolled creates a person with a second factor.
func (f *flow) enrolled(name string) *person {
	p := f.person(name)
	f.enroll(p)
	return p
}

func (f *flow) enroll(p *person) {
	r := f.do(p.caller, "start-totp-enrollment", map[string]any{"current_password": p.password})
	p.totpKey = r.text("secret")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(p.totpKey)
	if err != nil {
		f.t.Fatal(err)
	}
	f.secrets.addBytes("TOTP key", key)
	r = f.do(p.caller, "confirm-totp-enrollment", map[string]any{"code": code(f.t, p.totpKey, time.Now())})
	p.recovery = f.recoveryCodes(r)
}

func (f *flow) recoveryCodes(r response) []string {
	list, _ := r.json["recovery_codes"].([]any)
	out := make([]string, 0, len(list))
	for _, v := range list {
		out = append(out, fmt.Sprint(v))
	}
	if len(out) == 0 {
		f.t.Fatalf("no recovery codes: %s", r.body)
	}
	return out
}

func (f *flow) secondFactors() {
	// Logins with a code and with a recovery code, after wrong ones.
	p := f.enrolled("bob")
	f.do(p.caller, "logout", nil)
	f.login(p)
	f.refused(p.caller, http.StatusUnauthorized, "login-mfa", map[string]any{"code": code(f.t, p.totpKey, time.Now().Add(-time.Hour))})
	f.refused(p.caller, http.StatusUnauthorized, "login-mfa", map[string]any{"recovery_code": "ABCD-EFGH-2345-" + strings.ToUpper(randomText(4))[:4]}, url.Values{})
	f.do(p.caller, "login-mfa", map[string]any{"code": f.nextCode(p)})
	p.recovery = f.recoveryCodes(f.do(p.caller, "regenerate-recovery-codes", map[string]any{
		"current_password": p.password, "recovery_code": p.recovery[0],
	}))
	f.do(p.caller, "logout", nil)
	f.login(p)
	f.do(p.caller, "login-mfa", map[string]any{"recovery_code": p.recovery[0]})
	f.do(p.caller, "start-totp-enrollment", map[string]any{"current_password": p.password, "recovery_code": p.recovery[1]})
	f.do(p.caller, "delete-mfa", map[string]any{"current_password": p.password, "recovery_code": p.recovery[2]})

	p = f.enrolled("carol")
	f.do(p.caller, "regenerate-recovery-codes", map[string]any{"current_password": p.password, "code": f.nextCode(p)})
	f.do(f.admin, "reset-user-mfa", nil, p.id)
	p = f.enrolled("dave")
	f.do(p.caller, "start-totp-enrollment", map[string]any{"current_password": p.password, "code": f.nextCode(p)})
	f.do(p.caller, "logout", nil)
	f.login(p) // and never finishes the login
	p = f.enrolled("erin")
	f.do(p.caller, "delete-mfa", map[string]any{"current_password": p.password, "code": f.nextCode(p)})

	settings := f.do(f.admin, "get-auth-settings", nil).json
	for _, policy := range []any{"required_for_all", settings["mfa"]} {
		f.do(f.admin, "update-auth-settings", map[string]any{"mfa": policy, "local_login": settings["local_login"]})
	}
}

func (f *flow) failedLogins() {
	// One address fails until it is throttled, several until spraying is suspected.
	who := f.caller()
	for range f.cfg.Auth.ClientMaxFailures {
		f.refused(who, http.StatusUnauthorized, "login", map[string]any{"username": "alice", "password": newPassword()})
	}
	f.refused(who, http.StatusTooManyRequests, "login", map[string]any{"username": "alice", "password": newPassword()})
	for i := range f.cfg.Auth.SprayAlertFailures {
		f.refused(f.caller(), http.StatusUnauthorized, "login", map[string]any{"username": fmt.Sprint("nobody", i), "password": newPassword()})
	}
	// The server looks for spraying every 15 seconds; a second instance looks at once.
	if _, err := f.commandLine.Login(f.ctx, "nobody", f.secret("password", newPassword())); !errors.Is(err, auth.ErrInvalidCredentials) {
		f.t.Fatal(err)
	}
	// The password in the username field, which the audit log keeps.
	typed := randomText(30)
	f.typedAsUsername.add("password typed as the username", typed)
	f.refused(f.caller(), http.StatusUnauthorized, "login", map[string]any{"username": typed, "password": newPassword()})
}

// ssoLogin plays the browser of a login through the identity provider.
func (f *flow) ssoLogin(who *caller, change func(q url.Values)) response {
	f.t.Helper()
	start := f.do(who, "sso-start", nil, url.Values{"return_to": {"/findings"}})
	code, state := f.idp.Authorize(f.t, start.location)
	q := url.Values{"code": {code}, "state": {state}}
	if change != nil {
		change(q)
	}
	r := f.do(who, "sso-callback", nil, q)
	for _, s := range f.idp.Secrets() {
		f.secret("token request of single sign-on", s)
	}
	return r
}

func (f *flow) singleSignOn() {
	mapping := f.do(f.admin, "create-group-mapping", map[string]any{"group": "developers", "role": "security_auditor", "scope_type": "global"}).id()
	p := f.person("frank")
	f.do(f.admin, "link-user-identity", map[string]any{"subject": "sub-frank"}, p.id)
	claims := map[string]any{"email": "frank@example.com", "email_verified": true, "name": "Frank", "preferred_username": "frank", "groups": []string{"developers"}}
	f.idp.LoginAs("sub-frank", claims)
	who := f.caller()
	f.ssoLogin(who, nil)
	f.do(who, "get-session", nil)
	if next := f.do(who, "logout", nil).text("logout_url"); !strings.Contains(next, "id_token_hint=") {
		f.t.Fatalf("logout_url %q has no ID token", next)
	}

	// Failures at every step.
	for name, fail := range map[string]struct {
		prepare func()
		change  func(url.Values)
	}{
		"state":     {change: func(q url.Values) { q.Set("state", randomText(43)) }},
		"code":      {change: func(q url.Values) { q.Set("code", randomText(43)) }},
		"denied":    {change: func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }},
		"refused":   {prepare: func() { f.idp.EchoTokenRequests(true) }},
		"signature": {prepare: f.idp.SignNextTokenWithUnknownKey},
		"nonce":     {prepare: func() { f.idp.MutateNextToken(func(c map[string]any) { c["nonce"] = randomText(43) }) }},
		"audience":  {prepare: func() { f.idp.MutateNextToken(func(c map[string]any) { c["aud"] = "someone-else" }) }},
		"secret":    {prepare: func() { f.idp.SetClientSecret(randomText(30)) }},
	} {
		if fail.prepare != nil {
			fail.prepare()
		}
		who := f.caller()
		if r := f.ssoLogin(who, fail.change); len(who.cookies) != 0 {
			f.t.Fatalf("%s: logged in, to %q", name, r.location)
		}
		f.idp.EchoTokenRequests(false)
		f.idp.SetClientSecret(f.cfg.Auth.OIDC.ClientSecret)
	}
	// A login that is never finished.
	f.do(f.caller(), "sso-start", nil, url.Values{"return_to": {"/findings"}})
	for _, v := range f.column("SELECT code_verifier FROM oidc_logins") {
		f.secret("PKCE verifier", v)
	}
	f.do(f.admin, "unlink-user-identity", nil, p.id)
	f.do(f.admin, "delete-group-mapping", nil, mapping)
}

// serviceAccounts creates a team and returns a caller with an API token for it.
func (f *flow) serviceAccounts() *caller {
	team := f.do(f.admin, "create-team", map[string]any{"slug": "payments", "name": "Payments"}).id()
	account := f.do(f.admin, "create-service-account", map[string]any{"username": "ci-payments", "display_name": "CI", "team_id": team}).id()
	f.do(f.admin, "create-role-assignment", map[string]any{"user_id": account, "role": "service_account", "scope_type": "team", "scope_id": team})
	expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	f.do(f.admin, "update-service-account", map[string]any{"display_name": "CI of payments"}, account)
	f.do(f.admin, "update-service-account", map[string]any{"disabled": true}, account)
	f.do(f.admin, "update-service-account", map[string]any{"disabled": false}, account)
	ci := f.caller()
	ci.token = f.do(f.admin, "create-api-token", map[string]any{"name": "pipeline", "expires_at": expires}, account).text("token")
	// Revoked, wrong and malformed tokens.
	old := f.caller()
	r := f.do(f.admin, "create-api-token", map[string]any{"name": "old", "expires_at": expires}, account)
	old.token = r.text("token")
	tokenID := f.number("SELECT MAX(id) FROM api_tokens")
	f.do(f.admin, "delete-api-token", nil, account, tokenID)
	f.refused(old, http.StatusUnauthorized, "list-teams", nil)
	for _, wrong := range []string{old.token[:len(old.token)-4] + randomText(4), randomText(40)} {
		who := f.caller()
		who.token = f.secret("wrong API token", wrong)
		f.refused(who, http.StatusUnauthorized, "list-teams", nil)
	}
	who := f.caller()
	who.cookies["__Host-triagex_session"] = f.secret("wrong session cookie", randomText(43))
	f.refused(who, http.StatusUnauthorized, "list-teams", nil)
	gone := f.do(f.admin, "create-service-account", map[string]any{"username": "ci-gone", "display_name": "Gone", "team_id": team}).id()
	f.do(f.admin, "delete-service-account", nil, gone)
	return ci
}

// form is a multipart form; file fields have a name with "@" and the file name.
func (f *flow) form(fields ...string) raw {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for i := 0; i < len(fields); i += 2 {
		name, file, isFile := strings.Cut(fields[i], "@")
		if !isFile {
			_ = w.WriteField(name, fields[i+1])
			continue
		}
		part, err := w.CreateFormFile(name, file)
		if err != nil {
			f.t.Fatal(err)
		}
		_, _ = part.Write([]byte(fields[i+1]))
	}
	_ = w.Close()
	return raw{contentType: w.FormDataContentType(), data: buf.Bytes()}
}

// report is a SARIF report with a finding per rule; snippet is the code it shows.
func report(tool, snippet string, rules ...string) string {
	results := make([]map[string]any, 0, len(rules))
	for i, r := range rules {
		results = append(results, map[string]any{
			"ruleId": r, "level": "error", "message": map[string]any{"text": "Finding of " + r},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": "src/" + r + ".go"},
				"region":           map[string]any{"startLine": i + 1, "snippet": map[string]any{"text": snippet}},
			}}},
		})
	}
	b, err := json.Marshal(map[string]any{"version": "2.1.0", "runs": []any{map[string]any{
		"tool": map[string]any{"driver": map[string]any{"name": tool}}, "results": results,
	}}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// upload uploads a report as the CI job and waits for the import.
func (f *flow) upload(ci *caller, args ...string) int64 {
	f.t.Helper()
	id := f.do(ci, "upload-scan", f.form(append([]string{"product", "checkout", "format", "sarif"}, args...)...)).id()
	eventually(f.t, "the import", func() bool {
		s := f.do(f.admin, "get-scan", nil, id)
		if s.text("status") == "failed" {
			f.t.Fatalf("the import failed: %s", s.body)
		}
		return s.text("status") == "succeeded"
	})
	return id
}

// policy writes a policy back, with a change of its document.
func (f *flow) policy(get, set string, change func(doc map[string]any), args ...any) {
	f.t.Helper()
	p := f.do(f.admin, get, nil, args...).json
	doc, _ := p["document"].(map[string]any)
	if len(args) > 0 {
		p["revision"] = 0 // the product has only inherited its policy so far
	}
	change(doc)
	f.do(f.admin, set, map[string]any{"document": doc, "revision": p["revision"]}, args...)
}

func (f *flow) catalogAndFindings(ci *caller) {
	admin := f.admin
	team := f.number("SELECT id FROM teams")
	member := f.person("grace")
	f.do(admin, "create-role-assignment", map[string]any{"user_id": member.id, "role": "team_owner", "scope_type": "team", "scope_id": team})

	f.do(admin, "update-team", map[string]any{"description": "Payments"}, team)
	other := f.do(admin, "create-team", map[string]any{"slug": "other", "name": "Other"}).id()
	for _, archived := range []bool{true, false} {
		f.do(admin, "update-team", map[string]any{"archived": archived}, other)
	}
	f.do(admin, "delete-team", nil, other)

	product := f.do(admin, "create-product", map[string]any{"team_id": team, "slug": "checkout", "name": "Checkout"}).id()
	f.do(admin, "update-product", map[string]any{"description": "The shop"}, product)
	other = f.do(admin, "create-product", map[string]any{"team_id": team, "slug": "other", "name": "Other"}).id()
	for _, archived := range []bool{true, false} {
		f.do(admin, "update-product", map[string]any{"archived": archived}, other)
	}
	asset := f.do(admin, "create-asset", map[string]any{"product_id": other, "type": "repository", "identifier": "https://git.example.com/other"}).id()
	f.do(admin, "update-asset", map[string]any{"environment": "staging"}, asset)
	for _, archived := range []bool{true, false} {
		f.do(admin, "update-asset", map[string]any{"archived": archived}, asset)
	}
	version := f.do(admin, "create-asset-version", map[string]any{"name": "1.0"}, asset).id()
	f.do(admin, "update-asset-version", map[string]any{"kind": "release"}, version)
	f.do(admin, "delete-asset-version", nil, version)
	f.do(admin, "delete-asset", nil, asset)
	f.do(admin, "delete-product", nil, other)

	tag := f.do(admin, "create-tag", map[string]any{"name": "shop", "description": "Shop"}).id()
	f.do(admin, "update-tag", map[string]any{"description": "The shop"}, tag)
	f.do(admin, "delete-tag", nil, tag)
	filter := f.do(admin, "create-saved-filter", map[string]any{"name": "High", "query": "severity=high", "scope": "instance"}).id()
	f.do(admin, "update-saved-filter", map[string]any{"name": "All high", "query": "severity=high"}, filter)
	f.do(admin, "delete-saved-filter", nil, filter)

	// Policies and settings. Two findings of three that vanish are held.
	f.policy("get-instance-triage-policy", "set-instance-triage-policy", func(doc map[string]any) {
		doc["mitigation_hold"] = map[string]any{"enabled": true, "min_count": 1, "min_percent": 1}
	})
	f.policy("get-product-triage-policy", "set-product-triage-policy", func(map[string]any) {}, product)
	f.do(admin, "delete-product-triage-policy", nil, product)
	grace := func(doc map[string]any) { doc["grace_days"] = 3 }
	f.policy("get-instance-sla-policy", "set-instance-sla-policy", grace)
	f.policy("get-product-sla-policy", "set-product-sla-policy", func(doc map[string]any) { doc["grace_days"] = 4 }, product)
	f.do(admin, "delete-product-sla-policy", nil, product)
	f.policy("get-license-policy", "set-license-policy", func(doc map[string]any) { doc["not_reported"] = "review"; doc["default"] = "denied" })
	f.policy("get-risk-policy", "set-risk-policy", func(doc map[string]any) { doc["kev"] = 7 })
	f.do(admin, "update-version-archiving", map[string]any{"mode": "dry_run", "branch_days": 45, "release_days": 0})
	f.do(admin, "load-intel-kev", raw{"application/octet-stream", []byte(`{"catalogVersion": "2026.12.08", "dateReleased": "2026-12-08T12:00:00Z", "count": 1, "vulnerabilities": [
		{"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "RCE", "dateAdded": "2021-12-10",
		 "shortDescription": "x", "requiredAction": "Update.", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": []}]}`)})

	// Scans: a secret in a report of a secret scanner, held mitigations, CODEOWNERS.
	snippet := `password = "` + f.secret("secret in a scan report", randomText(40)) + `"`
	scan := f.upload(ci, "asset_type", "repository", "asset", "https://git.example.com/shop", "codeowners@CODEOWNERS", "/src/ @grace\n", "file@gitleaks.sarif", report("gitleaks", snippet, "generic-api-key"))
	f.do(admin, "download-scan-report", nil, scan)
	for _, decision := range []string{"confirm-held-mitigations", "discard-held-mitigations"} {
		tool := "linter-" + decision
		f.upload(ci, "asset_type", "repository", "asset", "https://git.example.com/shop", "close_missing", "true", "file@a.sarif", report(tool, "x := 1", "r1", "r2", "r3"))
		held := f.upload(ci, "asset_type", "repository", "asset", "https://git.example.com/shop", "close_missing", "true", "file@b.sarif", report(tool, "x := 1", "r1"))
		f.do(admin, decision, nil, held)
	}
	asset = int64(f.number("SELECT MAX(id) FROM assets"))
	version = int64(f.number("SELECT default_version_id FROM assets WHERE id = ?", asset))
	finding := f.number("SELECT MIN(id) FROM findings")

	f.do(admin, "delete-asset-codeowners", nil, product, asset)
	f.do(admin, "put-assignment-rules", map[string]any{"rules": []any{map[string]any{"pattern": "/src/", "assignee_id": member.id}}}, product)
	f.do(admin, "apply-assignment-rules", nil, product)
	f.do(admin, "export-findings", nil, url.Values{"output": {"json"}})
	f.do(admin, "export-version-components", nil, version)

	// Comments, files and decisions; the mention is a notification and an e-mail.
	f.do(admin, "add-finding-comment", map[string]any{"body": "@grace please look"}, finding)
	f.do(admin, "decide-finding", map[string]any{"state": "confirmed", "revision": f.do(admin, "get-finding", nil, finding).json["triage_revision"]}, finding)
	file := f.do(admin, "upload-finding-attachment", f.form("file@note.txt", "a note"), finding).id()
	f.do(admin, "download-attachment", nil, file)
	f.do(admin, "delete-attachment", nil, file)
	file = f.do(admin, "upload-finding-attachment", f.form("file@note.txt", "a note"), finding).id()
	f.do(admin, "add-finding-comment", map[string]any{"body": "With a file", "attachment_ids": []int64{file}}, finding)
	f.do(admin, "purge-attachment", map[string]any{"reason": "Shows a password"}, file)

	manual := f.do(admin, "create-manual-finding", map[string]any{"kind": "vulnerability", "title": "Entered", "severity": "high", "asset_id": asset}).id()
	f.do(admin, "update-manual-finding", map[string]any{"kind": "vulnerability", "title": "Edited", "severity": "medium", "revision": 0}, manual)
	f.do(admin, "retest-finding", map[string]any{"version_id": version, "result": "fixed", "note": "Retested"}, manual)
	assessment := f.do(admin, "create-assessment", map[string]any{"name": "Pentest", "type": "pentest", "status": "in_progress", "product_ids": []int64{product}}).id()
	f.do(admin, "update-assessment", map[string]any{"name": "Pentest 1", "type": "pentest", "status": "in_progress", "product_ids": []int64{product}, "revision": 0}, assessment)
	draft := map[string]any{"kind": "weakness", "title": "Draft", "severity": "low", "asset_id": asset}
	gone := f.do(admin, "create-draft", draft, assessment).id()
	f.do(admin, "delete-draft", nil, gone)
	id := f.do(admin, "create-draft", draft, assessment).id()
	f.do(admin, "update-draft", map[string]any{"kind": "weakness", "title": "Draft 1", "severity": "low", "asset_id": asset, "revision": 0}, id)
	f.do(admin, "publish-drafts", map[string]any{"draft_ids": []int64{id}}, assessment)
	empty := f.do(admin, "create-assessment", map[string]any{"name": "Empty", "type": "audit", "status": "planned", "product_ids": []int64{product}}).id()
	f.do(admin, "delete-assessment", nil, empty)

	f.jiraIssues(product, finding)
}

func (f *flow) jiraIssues(product int64, finding int) {
	admin := f.admin
	connection := func(token string) map[string]any {
		return map[string]any{"name": "Jira", "base_url": f.jira.URL, "kind": "cloud", "account_email": jiratest.Email, "enabled": true, "token": token}
	}
	others := []int{f.number("SELECT MIN(id) FROM findings WHERE id > ?", finding)}
	others = append(others, f.number("SELECT MIN(id) FROM findings WHERE id > ?", others[0]))
	first, second := randomText(40), randomText(40)
	f.jira.SetToken(first)
	id := f.do(admin, "create-jira-connection", connection(first)).id()
	// A token that Jira refuses, with an answer that repeats it.
	f.send(admin, "update-jira-connection", connection(randomText(40)), id)
	f.send(admin, "test-jira-connection", nil, id)
	f.jira.SetToken(second)
	f.do(admin, "update-jira-connection", connection(second), id)
	f.do(admin, "test-jira-connection", nil, id)
	f.do(admin, "put-product-jira", map[string]any{"connection_id": id, "project_key": "SEC", "issue_type_id": "1", "done_status": "Done"}, product)
	f.do(admin, "create-jira-issues", map[string]any{"finding_ids": []int{finding}})
	eventually(f.t, "the Jira issue", func() bool { return len(f.jira.Issues()) == 1 })
	f.do(admin, "link-finding-jira-issue", map[string]any{"key": f.jira.Add("SEC", "Opened by hand").Key}, others[0])
	f.do(admin, "unlink-finding-jira-issue", nil, others[0], f.number("SELECT MAX(id) FROM jira_issues"))
	// A sync that fails after the token changed on the other side.
	f.jira.SetToken(randomText(40))
	f.do(admin, "create-jira-issues", map[string]any{"finding_ids": others[1:2]})
	eventually(f.t, "the failure of a Jira issue", func() bool {
		return f.number("SELECT COUNT(*) FROM jira_issues WHERE last_error <> ''") > 0
	})
	f.jira.SetToken(second)
	other := connection(second)
	other["name"], other["enabled"] = "Unused", false
	f.do(admin, "delete-jira-connection", nil, f.do(admin, "create-jira-connection", other).id())
	f.do(admin, "delete-product-jira", nil, product)
}

// refusedInput sends every secret of a request body once more in requests that are
// invalid, so that error texts about the input are searched too.
func (f *flow) refusedInput() {
	fields := map[string][]string{}
	for field := range f.seen {
		if field.direction == "request" {
			fields[field.operation] = append(fields[field.operation], field.name)
		}
	}
	for _, op := range sortedKeys(fields) {
		args := make([]any, strings.Count(f.ops[op].Path, "{"))
		for i := range args {
			args[i] = 1
		}
		unknown, wrongType := map[string]any{}, map[string]any{}
		for _, name := range fields[op] {
			unknown[name] = newPassword()
			unknown[f.secret("unknown field", randomText(20))] = f.secret("value of an unknown field", newPassword())
			wrongType[name] = []any{newPassword()}
		}
		for _, body := range []any{unknown, wrongType, raw{"application/json", []byte(`{"` + fields[op][0] + `": "` + f.secret("broken JSON", randomText(30)))}} {
			if r := f.send(f.admin, op, body, args...); r.status < 400 || r.status >= 500 {
				f.t.Errorf("%s with invalid input: status %d", op, r.status)
			}
		}
	}
}

func (f *flow) number(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (f *flow) column(query string) []string {
	f.t.Helper()
	rows, err := f.db.QueryContext(context.Background(), query)
	if err != nil {
		f.t.Fatal(err)
	}
	return texts(f.t, rows)
}

// texts reads and closes rows of one text.
func texts(t *testing.T, rows *sql.Rows) []string {
	t.Helper()
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
