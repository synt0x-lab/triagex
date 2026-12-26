#!/usr/bin/env bash
# End-to-end test of the import pipeline: TriageX imports its own scan
# results. Expects the Docker Compose stack to run with TRIAGEX_SECURE_COOKIE=false:
#
#   TRIAGEX_SECURE_COOKIE=false docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
#   scripts/e2e-import.sh REPORT_DIR
#
# REPORT_DIR holds the results of scans of TriageX itself, and nothing else: *.sarif (of
# tools that scanned this repository; imported into the repository asset with --from-ci,
# or as branch "e2e" outside CI) and *.trivy.json (Trivy reports, whose targets name
# their assets). Every upload must succeed; uploading the first report again must change
# nothing. Everything after that is test data, uploaded by this script. In GitHub Actions
# triagexctl adds every upload and gate to the job summary, so the script writes a
# heading before each of the two parts.
# Finally a quality gate runs with a reader token: a sample report with
# new findings fails it (exit code 5); the same report on a branch introduces nothing;
# once the findings are triaged in bulk, it passes. The committed ZAP, Burp
# Suite and Nessus samples and a generated report of two hosts check reports with
# several targets, unknown targets and failed credentialed checks.
# Then the notifications and exports: an assignment notifies a team member in TriageX
# and by e-mail, an administrator's password reset sends an account security e-mail,
# the CSV and JSON exports hold every row and neutralize a formula title, tag filters
# and a shared team filter work, and the version archiving preview is for Instance
# Admins only. The e-mails are read from Mailpit (MAILPIT_URL), so the stack must run
# with the mail profile. The Jira integration follows, against
# the fake Jira Data Center of the jira profile (FAKEJIRA_URL, its admin endpoint):
# refused internal addresses, issues per finding and for a selection, the status, a
# comment and transition after mitigation, a 504 after creation without a duplicate
# and the issue linked by key, an issue deleted in Jira; then assignment by product
# rules and CODEOWNERS, and applying the rules. Then components: a
# CycloneDX SBOM with a vulnerability and a formula-like package name, the committed
# Trivy CycloneDX SBOM and Syft's and Trivy's SPDX SBOMs of one image are imported;
# the component search, the versions that contain a package, a version's components
# and their CSV export with its audit are checked. Then license findings:
# an SBOM rated by the default license policy, a policy change, and the background
# re-evaluation that follows it. Then vulnerability intelligence: kev and
# epss>= gates failing before any data, then small KEV and EPSS files for two CVEs of
# the sample report, imported into an asset of its own, are loaded through the API,
# applied in the background, and checked in the status, the list's filters and sort,
# the finding detail, the audit and the quality gate. Then the risk score of the same
# findings: the default sort, the
# breakdown, a policy change and the background recompute, the filters, a weighed tag
# that cannot be deleted, and gate rules by score and priority, without warnings under
# --strict once the recompute ran. Then attachments: a text file
# and a screenshot attached to a comment on the KEV finding, SVG content refused also
# when named .png, the download, the sandboxed preview, the storage quota, and a purge
# with its placeholder, event and audit. Last, manual findings and an assessment:
#
#   TRIAGEX_SECURE_COOKIE=false TRIAGEX_SMTP_HOST=mailpit \
#   TRIAGEX_INTEGRATIONS_ALLOWED_NETWORKS=10.89.250.10/32 \
#   TRIAGEX_INTEGRATIONS_CA_FILE=/var/lib/fakejira/ca.pem docker compose \
#     -f deploy/compose/docker-compose.yml --profile mail --profile jira up -d --build --wait
#
# Needs: bash, curl, jq, docker, and triagexctl on PATH (or TRIAGEXCTL).
set -euo pipefail

report_dir=${1:?usage: e2e-import.sh REPORT_DIR}
url=${TRIAGEX_URL:-http://127.0.0.1:8080}
mailpit=${MAILPIT_URL:-http://127.0.0.1:8025}
compose=(docker compose -f deploy/compose/docker-compose.yml)
ctl=${TRIAGEXCTL:-triagexctl}
cookies=$(mktemp)
trap 'rm -f "$cookies"' EXIT

log() { printf '\n=== %s\n' "$*" >&2; }

# api METHOD PATH [JSON]: calls the API with the session cookie, prints the body.
api() {
  local args=(-fsS -b "$cookies" -c "$cookies" -X "$1" "$url/api/v1$2")
  if [[ $# -gt 2 ]]; then
    args+=(-H 'Content-Type: application/json' --data "$3")
  fi
  curl "${args[@]}"
}

# job_summary: appends standard input to the job summary of GitHub Actions, under the same
# condition as triagexctl; does nothing elsewhere. One line per paragraph: the summary may
# show line breaks.
job_summary() {
  if [[ ${GITHUB_ACTIONS:-} == true && -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    cat >>"$GITHUB_STEP_SUMMARY"
  else
    cat >/dev/null
  fi
}

log "Administrator for the test"
password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf '%s\n' "$password" | "${compose[@]}" exec -T triagex \
  triagex user create --username e2e-admin --display-name "E2E administrator" --password-stdin
# instance_admin manages service accounts, security_lead creates teams and products.
"${compose[@]}" exec -T triagex triagex role grant --username e2e-admin --role instance_admin
"${compose[@]}" exec -T triagex triagex role grant --username e2e-admin --role security_lead
login() { api POST /auth/login "$(jq -n --arg p "$password" '{username: "e2e-admin", password: $p}')"; }
# The administrator is privileged and has no second factor: by default the
# session may only set one up. The test does not enroll; it relaxes the setting.
login | jq -e '.status == "authenticated" and .session.restriction == "mfa_enrollment"' >/dev/null || {
  echo "expected a session restricted to setting up a second factor" >&2
  exit 1
}
"${compose[@]}" exec -T triagex triagex auth mfa-policy optional
login | jq -e '.status == "authenticated" and (.session.restriction | not)' >/dev/null

log "Team, product and a service account with an API token"
team=$(api POST /teams '{"slug": "triagex", "name": "TriageX"}' | jq -r .id)
product=$(api POST /products "$(jq -n --argjson t "$team" '{team_id: $t, slug: "triagex", name: "TriageX"}')" | jq -r .id)
account=$(api POST /service-accounts "$(jq -n --argjson t "$team" \
  '{username: "triagex-ci", display_name: "TriageX CI", team_id: $t}')" | jq -r .id)
api POST /role-assignments "$(jq -n --argjson u "$account" --argjson t "$team" \
  '{user_id: $u, role: "service_account", scope_type: "team", scope_id: $t}')" >/dev/null
expires=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
TRIAGEX_TOKEN=$(api POST "/service-accounts/$account/tokens" \
  "$(jq -n --arg e "$expires" '{name: "e2e", expires_at: $e}')" | jq -r .token)
export TRIAGEX_URL=$url TRIAGEX_TOKEN TRIAGEX_PRODUCT=triagex

repo_flags=(--from-ci)
if [[ -z ${GITHUB_ACTIONS:-}${GITLAB_CI:-} ]]; then
  repo_flags=(--asset-type repository --asset https://github.com/synt0x-lab/triagex --version e2e)
fi

job_summary <<'EOT'
## Real results: the code and the image of TriageX

This job scanned the source code, the dependencies and the container image of TriageX. The entries in this part are the results of these scans.

EOT

shopt -s nullglob
uploaded=0
first=()
for report in "$report_dir"/*.sarif "$report_dir"/*.trivy.json; do
  if [[ $report == *.sarif ]]; then
    args=(--format sarif "${repo_flags[@]}")
  else
    args=(--format trivy)
  fi
  log "Upload $(basename "$report")"
  "$ctl" scan upload "${args[@]}" --wait --wait-timeout 5m "$report"
  uploaded=$((uploaded + 1))
  if [[ ${#first[@]} -eq 0 ]]; then
    first=("${args[@]}" "$report")
  fi
done
if [[ $uploaded -eq 0 ]]; then
  echo "no reports found in $report_dir" >&2
  exit 1
fi

# expect_exit CODE COMMAND...: runs the command and fails unless it exits with CODE.
expect_exit() {
  local want=$1 got=0
  shift
  "$@" || got=$?
  if [[ $got -ne $want ]]; then
    echo "exit code $got, want $want: $*" >&2
    exit 1
  fi
}

log "Reimport of the first report changes nothing"
result=$("$ctl" scan upload "${first[@]:0:${#first[@]}-1}" --wait --wait-timeout 5m -o json "${first[-1]}")
jq -e '.status == "succeeded" and .stats.changes.new == 0 and .stats.changes.mitigated == 0 and .stats.changes.reopened == 0' \
  <<<"$result" >/dev/null || {
  echo "unexpected reimport result:" >&2
  jq . <<<"$result" >&2
  exit 1
}

log "Quality gate: an upload-only token may not read findings"
scan=$(jq -r .id <<<"$result")
expect_exit 1 "$ctl" scan gate "$scan" --fail-on new:critical

log "Quality gate: the reader role; a reimport brings nothing new"
api POST /role-assignments "$(jq -n --argjson u "$account" --argjson t "$team" \
  '{user_id: $u, role: "service_account_reader", scope_type: "team", scope_id: $t}')" >/dev/null
expect_exit 0 "$ctl" scan gate "$scan" --fail-on new:info

# From here on, nothing may upload or gate a result of the first part.
job_summary <<'EOT'
## Test data: not findings in TriageX

Everything below comes from sample reports. The end-to-end test uploads them to check TriageX, and some of them contain critical findings on purpose. Failed quality gates are expected here: the test checks that a gate stops a build. Entries that name an image of TriageX in this part come from sample SBOMs stored in the repository.

EOT

log "Upload of a sample report with known findings"
"$ctl" scan upload --format trivy --wait --wait-timeout 5m \
  internal/importer/parser/trivy/testdata/reports/trivy-0.76.2-image-alpine.json
uploaded=$((uploaded + 1))

log "Findings are readable through the API"
findings=$(api GET "/findings?limit=1" | jq '.items | length')
if [[ $findings -eq 0 ]]; then
  echo "no findings after $uploaded imports" >&2
  exit 1
fi

log "Quality gate: new findings of a sample report fail it"
sample=internal/importer/parser/trivy/testdata/reports/trivy-0.76.2-fs-demo.json
gated=$(mktemp)
trap 'rm -f "$cookies" "$gated"' EXIT
# A file system report names no asset: import it into an asset of its own.
expect_exit 5 "$ctl" scan upload --format trivy --asset-type repository \
  --asset https://github.com/synt0x-lab/triagex-e2e-sample --version main \
  --fail-on new:info -o json "$sample" >"$gated"
jq -e '.gate.passed == false and .gate.rules[0].count > 0' "$gated" >/dev/null
scan=$(jq -r .scan.id "$gated")
version=$(jq -r .scan.version.id "$gated")

log "Remediation view: the sample's fixable vulnerabilities by package"
remediation=$(api GET "/versions/$version/remediation")
jq -e '(.groups | length) > 0 and .totals.available > 0 and all(.groups[]; (.fixed_versions | length) > 0)' \
  <<<"$remediation" >/dev/null || {
  echo "unexpected remediation view:" >&2
  jq . <<<"$remediation" >&2
  exit 1
}
package=$(jq -r '.groups[0].package | @uri' <<<"$remediation")
listed=$(api GET "/findings?version_id=$version&triage=active&fix=available&package=$package&limit=200" | jq '.items | length')
if [[ $listed -lt $(jq '.groups[0].findings' <<<"$remediation") ]]; then
  echo "the first remediation group links to $listed findings" >&2
  exit 1
fi

log "Branch gate: a branch with the findings of main introduces nothing"
summary=$(mktemp)
trap 'rm -f "$cookies" "$gated" "$summary"' EXIT
branch=$("$ctl" scan upload --format trivy --asset-type repository \
  --asset https://github.com/synt0x-lab/triagex-e2e-sample --version feature/e2e \
  --fail-on introduced:info --summary-file "$summary" -o json "$sample")
jq -e '.gate.passed and .gate.baseline.version.name == "main" and .gate.baseline.default
  and .gate.baseline.scanned and (.gate.baseline.unscanned_tools | length) == 0' <<<"$branch" >/dev/null || {
  echo "unexpected branch gate:" >&2
  jq . <<<"$branch" >&2
  exit 1
}
grep -q '^### ✅ TriageX quality gate passed$' "$summary" || {
  echo "unexpected summary:" >&2
  cat "$summary" >&2
  exit 1
}

log "Bulk triage of the new findings lets the gate pass"
items=$(api GET "/findings?version_id=$version&triage=active&limit=200" |
  jq '[.items[] | {id, revision: .triage_revision}]')
outcome=$(api POST /findings/bulk/decisions "$(jq -n --argjson i "$items" \
  '{state: "false_positive", justification: "Sample report of the end-to-end test", mode: "auto", items: $i}')")
jq -e --argjson n "$(jq length <<<"$items")" '.counts.applied == $n' <<<"$outcome" >/dev/null || {
  echo "unexpected bulk result:" >&2
  jq . <<<"$outcome" >&2
  exit 1
}
expect_exit 0 "$ctl" scan gate "$scan" --fail-on new:info

# check [JQ_ARGS...] JQ_FILTER JSON WHAT: fails with the JSON unless the filter holds.
check() {
  local args=("${@:1:$#-3}") filter=${*: -3:1} json=${*: -2:1} what=${*: -1}
  jq -e "${args[@]}" "$filter" <<<"$json" >/dev/null || {
    echo "unexpected $what:" >&2
    jq . <<<"$json" >&2
    exit 1
  }
}

zap=internal/importer/parser/zap/testdata/reports/zap-2.17.1-two-sites-one-clean

log "ZAP: a report of several sites creates no assets"
scan=$("$ctl" scan upload --format zap-json --wait --wait-timeout 5m -o json "$zap.json")
check '.status == "succeeded" and .target_count == 0 and .stats.unknown_targets == 1
  and .stats.warnings == [{code: "unknown_target", asset_type: "web_application", asset: "http://triagex-zap-target"}]
  and .stats.skipped.other_target > 0' "$scan" "ZAP scan without an asset"
expect_exit 0 "$ctl" scan gate "$(jq -r .id <<<"$scan")" --fail-on new:info

log "ZAP: the named site is imported, then found by the XML report of the same scan"
scan=$("$ctl" scan upload --format zap-json --asset-type web_application --asset http://triagex-zap-target \
  --wait --wait-timeout 5m -o json "$zap.json")
check '.status == "succeeded" and .stats.findings > 0 and .stats.asset_created' "$scan" "named ZAP scan"
# The XML report of the same scan has the same findings. The format is part of the
# scan scope and of the fingerprint, so its findings are separate ones.
json_findings=$(jq .stats.findings <<<"$scan")
scan=$("$ctl" scan upload --format zap-xml --wait --wait-timeout 5m -o json "$zap.xml")
check --argjson n "$json_findings" '.status == "succeeded" and .target_count == 1 and .asset.name == "http://triagex-zap-target"
  and .stats.findings == $n and .stats.changes.mitigated == 0 and (.stats.warnings | length) == 0' "$scan" "ZAP XML scan"

log "Burp Suite: a report with HTTP messages is sensitive"
scan=$("$ctl" scan upload --format burp-xml --wait --wait-timeout 5m -o json \
  internal/importer/parser/burp/testdata/reports/burp-1.6.05-bodgeit-defectdojo.xml)
check '.status == "succeeded" and .stats.findings > 0 and .report.contains_secrets == true' "$scan" "Burp scan"
member_password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf '%s\n' "$member_password" | "${compose[@]}" exec -T triagex \
  triagex user create --username e2e-member --display-name "E2E team member" --password-stdin
"${compose[@]}" exec -T triagex triagex role grant --username e2e-member --role team_member --team triagex
member_cookies=$(mktemp)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies"' EXIT
curl -fsS -c "$member_cookies" -H 'Content-Type: application/json' -X POST "$url/api/v1/auth/login" \
  --data "$(jq -n --arg p "$member_password" '{username: "e2e-member", password: $p}')" >/dev/null
report_url="$url/api/v1/scans/$(jq -r .id <<<"$scan")/report"
status=$(curl -sS -o /dev/null -w '%{http_code}' -b "$member_cookies" "$report_url")
if [[ $status != 403 ]]; then
  echo "a team member downloads a sensitive report: HTTP $status, want 403" >&2
  exit 1
fi
api GET "/scans/$(jq -r .id <<<"$scan")/report" >/dev/null # the security lead may

log "Nessus: failed credentialed checks import a partial target"
scan=$("$ctl" scan upload --format nessus --wait --wait-timeout 5m -o json \
  internal/importer/parser/nessus/testdata/reports/nessus-10.1.1-vulnweb-defectdojo.nessus)
check '.status == "succeeded" and .target_count == 1 and .targets[0].partial
  and .stats.warnings[0].code == "credentialed_checks_failed" and .stats.skipped.informational > 0' "$scan" "Nessus scan"
expect_exit 0 "$ctl" scan gate "$(jq -r .id <<<"$scan")" --fail-on overdue:critical
expect_exit 5 "$ctl" scan gate "$(jq -r .id <<<"$scan")" --fail-on warnings

log "Nessus: a report of two hosts is imported into both"
hosts=$(mktemp --suffix .nessus)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts"' EXIT
cat >"$hosts" <<'EOF'
<?xml version="1.0"?>
<NessusClientData_v2><Report name="e2e">
<ReportHost name="a.e2e.internal"><ReportItem port="443" protocol="tcp" severity="3" pluginID="100" pluginName="Plugin 100"><solution>Upgrade.</solution></ReportItem></ReportHost>
<ReportHost name="b.e2e.internal">
<ReportItem port="0" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : no
</plugin_output></ReportItem>
<ReportItem port="22" protocol="tcp" severity="2" pluginID="101" pluginName="Plugin 101"><solution>Upgrade.</solution></ReportItem>
</ReportHost>
</Report></NessusClientData_v2>
EOF
expect_exit 5 "$ctl" scan upload --format nessus --fail-on new:high --fail-on warnings -o json "$hosts" >"$gated"
gated_hosts=$(<"$gated")
check '.scan.target_count == 2 and ([.scan.targets[].asset.name] | sort) == ["a.e2e.internal", "b.e2e.internal"]
  and ([.scan.targets[] | select(.partial) | .asset.name] == ["b.e2e.internal"])
  and .gate.passed == false and ([.gate.rules[] | {rule, count}] == [{rule: "new:high", count: 1}, {rule: "warnings", count: 1}])
  and (.gate.targets | length) == 2' "$gated_hosts" "two-host gate"

# --- Notifications, exports, tags, shared filters, archiving -----------

curl -fsS "$mailpit/api/v1/messages" >/dev/null || {
  echo "Mailpit does not answer at $mailpit: start the stack with --profile mail and TRIAGEX_SMTP_HOST=mailpit" >&2
  exit 1
}

# session_of USER PASSWORD COOKIES: logs in; a password set by an administrator is
# changed first. Prints the password that is valid afterwards.
session_of() {
  local user=$1 password=$2 jar=$3 session next
  session=$(curl -fsS -c "$jar" -b "$jar" -H 'Content-Type: application/json' -X POST "$url/api/v1/auth/login" \
    --data "$(jq -n --arg u "$user" --arg p "$password" '{username: $u, password: $p}')")
  if [[ $(jq -r '.session.restriction // ""' <<<"$session") == password_change ]]; then
    next=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
    curl -fsS -c "$jar" -b "$jar" -H 'Content-Type: application/json' -X POST "$url/api/v1/auth/password" \
      --data "$(jq -n --arg c "$password" --arg n "$next" '{current_password: $c, new_password: $n}')" >/dev/null
    password=$(session_of "$user" "$next" "$jar")
  fi
  printf '%s' "$password"
}

# as_user JAR METHOD PATH [JSON]: calls the API with another session, prints the body.
as_user() {
  local args=(-fsS -b "$1" -c "$1" -X "$2" "$url/api/v1$3")
  if [[ $# -gt 3 ]]; then
    args+=(-H 'Content-Type: application/json' --data "$4")
  fi
  curl "${args[@]}"
}

# status_of JAR PATH: the HTTP status of a GET with a session.
status_of() { curl -sS -o /dev/null -w '%{http_code}' -b "$1" "$url/api/v1$2"; }

# expect_status WANT JAR PATH WHAT: fails unless a GET answers WANT.
expect_status() {
  local got
  got=$(status_of "$2" "$3")
  if [[ $got != "$1" ]]; then
    echo "$4: HTTP $got, want $1" >&2
    exit 1
  fi
}

# mail_to ADDRESS SUBJECT: waits up to 60 s for an e-mail in Mailpit, prints its text.
mail_to() {
  local address=$1 subject=$2 id=""
  for _ in $(seq 60); do
    id=$(curl -fsS "$mailpit/api/v1/messages?limit=200" | jq -r --arg a "$address" --arg s "$subject" \
      'first(.messages[]? | select(any(.To[]; .Address == $a) and .Subject == $s) | .ID) // ""')
    [[ -n $id ]] && break
    sleep 1
  done
  if [[ -z $id ]]; then
    echo "no e-mail \"$subject\" to $address within 60 s; the latest:" >&2
    curl -fsS "$mailpit/api/v1/messages?limit=20" | jq '[.messages[] | {to: [.To[].Address], subject: .Subject}]' >&2
    exit 1
  fi
  curl -fsS "$mailpit/api/v1/message/$id" | jq -r .Text
}

log "E-mail: the test e-mail of the CLI"
"${compose[@]}" exec -T triagex triagex email test e2e-test@example.com
mail_to e2e-test@example.com "[TriageX] Test e-mail" >/dev/null

log "Notifications: an assignment notifies the assignee in TriageX and by e-mail"
notified_password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf '%s\n' "$notified_password" | "${compose[@]}" exec -T triagex triagex user create \
  --username e2e-notified --display-name "E2E notified member" --email e2e-notified@example.com --password-stdin
"${compose[@]}" exec -T triagex triagex role grant --username e2e-notified --role team_member --team triagex
notified_cookies=$(mktemp)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies"' EXIT
session_of e2e-notified "$notified_password" "$notified_cookies" >/dev/null
notified_id=$(as_user "$notified_cookies" GET /auth/session | jq -r .user.id)
target=$(api GET "/findings?product_id=$product&triage=active&limit=1" | jq '.items[0]')
target_id=$(jq -r .id <<<"$target")
api PUT "/findings/$target_id/assignee" "$(jq -n --argjson u "$notified_id" \
  --argjson r "$(jq .triage_revision <<<"$target")" '{user_id: $u, revision: $r}')" >/dev/null
text=$(mail_to e2e-notified@example.com "[TriageX] Findings were assigned to you")
grep -qF "/findings/$target_id" <<<"$text" || {
  echo "the assignment e-mail does not link to the finding:" >&2
  printf '%s\n' "$text" >&2
  exit 1
}
# Only the event, title, severity, product and a link: never the description.
description=$(api GET "/findings/$target_id" | jq -r '.description // ""' | head -n 1 | cut -c 1-60)
if [[ ${#description} -ge 20 ]] && grep -qF "$description" <<<"$text"; then
  echo "the assignment e-mail contains the finding's description" >&2
  exit 1
fi
check '.count >= 1' "$(as_user "$notified_cookies" GET /notifications/unread-count)" "unread count"
check --argjson f "$target_id" 'any(.items[]; .kind == "assigned" and .finding_id == $f and (.read | not))' \
  "$(as_user "$notified_cookies" GET /notifications)" "notifications of the assignee"

log "Notifications: an administrator's password reset sends an account security e-mail"
api POST "/users/$notified_id/password" \
  "$(jq -n --arg p "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" '{password: $p}')" >/dev/null
mail_to e2e-notified@example.com "[TriageX] Your account was changed" | grep -q "by an administrator" || {
  echo "the account security e-mail does not name the reset" >&2
  exit 1
}

log "Export: CSV and JSON hold every row, formulas are neutralized, team members get 403"
formula=$(mktemp --suffix .sarif)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula"' EXIT
cat >"$formula" <<'EOF'
{"version": "2.1.0", "runs": [{
  "tool": {"driver": {"name": "e2e-formula", "rules": [{"id": "E2E001",
    "shortDescription": {"text": "=HYPERLINK(\"https://attacker.example\",\"Click me\")"}}]}},
  "results": [{"ruleId": "E2E001", "level": "error", "message": {"text": "A title that is a spreadsheet formula."},
    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.go"}, "region": {"startLine": 1}}}]}]}]}
EOF
scan=$("$ctl" scan upload --format sarif --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-formula \
  --version main --wait --wait-timeout 5m -o json "$formula")
check '.status == "succeeded" and .stats.findings == 1' "$scan" "formula scan"
csv=$(curl -fsS -b "$cookies" "$url/api/v1/findings/export?output=csv&version_id=$(jq -r .version.id <<<"$scan")")
if [[ $(head -c 3 <<<"$csv" | od -An -tx1 | tr -d ' \n') != efbbbf ]]; then
  echo "the CSV export has no byte order mark" >&2
  exit 1
fi
if ! grep -qF "'=HYPERLINK(" <<<"$csv" || grep -qE '(^|,)"?=HYPERLINK' <<<"$csv"; then
  echo "the formula title is not neutralized:" >&2
  printf '%s\n' "$csv" >&2
  exit 1
fi
exported=$(api GET "/findings/export?output=json&product_id=$product" | jq length)
if [[ $exported -eq 0 ]]; then
  echo "the JSON export of the product is empty" >&2
  exit 1
fi
check --argjson n "$exported" 'any(.items[]; .details.format == "json" and .details.rows == $n)' \
  "$(api GET "/audit-events?action=finding.export&limit=10")" "audit of the JSON export"
# Quoted cells may hold line breaks: at least one line per row and the header.
csv_lines=$(curl -fsS -b "$cookies" "$url/api/v1/findings/export?output=csv&product_id=$product" | wc -l)
if [[ $csv_lines -lt $((exported + 1)) ]]; then
  echo "the CSV export has $csv_lines lines for $exported findings" >&2
  exit 1
fi
expect_status 403 "$member_cookies" "/findings/export?output=csv&product_id=$product" "a team member's export"

log "Tags: the findings of a tagged product, by effective tag and by product tag"
api POST /tags '{"name": "e2e:tagged", "description": "End-to-end test"}' >/dev/null
api PATCH "/products/$product" '{"tags": ["e2e:tagged"]}' >/dev/null
by_tag=$(api GET "/findings/export?output=json&tag=e2e:tagged" | jq length)
by_product_tag=$(api GET "/findings/export?output=json&product_tag=e2e:tagged" | jq length)
if [[ $by_tag -ne $exported || $by_product_tag -ne $exported ]]; then
  echo "tag filters: $by_tag by tag, $by_product_tag by product tag, want $exported" >&2
  exit 1
fi

log "Shared filters: a team filter is listed for the team's members"
api POST /saved-filters "$(jq -n --argjson t "$team" \
  '{name: "E2E critical", query: "severity=critical&triage=active", scope: "team", team_id: $t}')" >/dev/null
check 'any(.items[]; .scope == "team" and .name == "E2E critical")' \
  "$(as_user "$member_cookies" GET /saved-filters)" "saved filters of a team member"

log "Version archiving: the preview is for Instance Admins"
check '.setting.mode == "dry_run" and (.total | type) == "number"' \
  "$(api GET /settings/version-archiving/preview)" "archiving preview"
expect_status 403 "$member_cookies" /settings/version-archiving/preview "a team member's archiving preview"

# --- Jira and assignment rules -----------------------------------------

fakejira=${FAKEJIRA_URL:-http://127.0.0.1:8095}
curl -fsS "$fakejira/healthz" >/dev/null || {
  echo "the fake Jira does not answer at $fakejira: start the stack with --profile jira (see the comment at the top)" >&2
  exit 1
}
jira_url=${FAKEJIRA_INTERNAL_URL:-https://fakejira:8443}

# api_status METHOD PATH [JSON]: like api, but prints the body of any status and fails
# only on transport errors; the status goes to the file $last_status.
last_status=$(mktemp)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status"' EXIT
api_status() {
  local args=(-sS -b "$cookies" -c "$cookies" -X "$1" -w '\n%{http_code}' "$url/api/v1$2")
  if [[ $# -gt 2 ]]; then
    args+=(-H 'Content-Type: application/json' --data "$3")
  fi
  local out
  out=$(curl "${args[@]}")
  tail -n 1 <<<"$out" >"$last_status"
  sed '$d' <<<"$out"
}

# jira_sync: the synchronization now, instead of waiting for the 5-minute job.
jira_sync() { "${compose[@]}" exec -T triagex triagex jira sync >/dev/null; }

# fake_issues: the issues of the fake Jira.
fake_issues() { curl -fsS "$fakejira/issues"; }

# wait_issue FINDING JQ_FILTER WHAT: waits up to 60 s until the finding's Jira issues
# satisfy the filter, prints them.
wait_issue() {
  local finding=$1 filter=$2 what=$3 issues=""
  for _ in $(seq 60); do
    issues=$(api GET "/findings/$finding/jira-issues")
    jq -e "$filter" <<<"$issues" >/dev/null && {
      printf '%s' "$issues"
      return
    }
    sleep 1
  done
  echo "$what within 60 s:" >&2
  jq . <<<"$issues" >&2
  exit 1
}

log "Jira: integrations never reach cloud metadata or the stack's database"
for target in https://169.254.169.254 https://mysql:3306; do
  ssrf=$(api POST /settings/jira-connections "$(jq -n --arg u "$target" \
    '{name: ("Refused " + $u), base_url: $u, kind: "data_center", token: "not-a-token", enabled: false}')" | jq -r .id)
  body=$(api_status POST "/settings/jira-connections/$ssrf/test")
  check '.errors[0].value.reason == "jira_unavailable" and .errors[0].value.remote == "refused_by_policy"' "$body" "test of $target"
  [[ $(<"$last_status") == 502 ]] || {
    echo "test of $target: HTTP $(<"$last_status"), want 502" >&2
    exit 1
  }
  api DELETE "/settings/jira-connections/$ssrf" >/dev/null
done

log "Jira: a connection to the fake Data Center over TLS, trusted through integrations.ca_file"
connection=$(api POST /settings/jira-connections "$(jq -n --arg u "$jira_url" \
  '{name: "E2E fake Jira", base_url: $u, kind: "data_center", token: "test-jira-token", enabled: true}')" | jq -r .id)
check '.account_name == "TriageX Bot" and .last_error == ""' "$(api POST "/settings/jira-connections/$connection/test")" "connection test"
api PUT "/products/$product/jira" "$(jq -n --argjson c "$connection" \
  '{connection_id: $c, project_key: "SEC", issue_type_id: "1", done_status: "Done"}')" >/dev/null

# jira_sarif FILE RULE...: a SARIF report with one result per rule; the rule's title is
# "E2E Jira <rule>".
jira_sarif() {
  local file=$1
  shift
  jq -n --args '{version: "2.1.0", runs: [{
    tool: {driver: {name: "e2e-jira", rules: [$ARGS.positional[] | {id: ., shortDescription: {text: ("E2E Jira " + .)}}]}},
    results: [$ARGS.positional[] | {ruleId: ., level: "error", message: {text: ("Result " + .)},
      locations: [{physicalLocation: {artifactLocation: {uri: ("src/" + . + ".go")}, region: {startLine: 1}}}]}]}]}' "$@" >"$file"
}
jira_report=$(mktemp --suffix .sarif)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report"' EXIT
jira_upload() {
  "$ctl" scan upload --format sarif --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-jira \
    --version main --wait --wait-timeout 5m -o json "$jira_report"
}
jira_sarif "$jira_report" A B C D E
scan=$(jira_upload)
check '.status == "succeeded" and .stats.changes.new == 5' "$scan" "Jira scan"
jira_version=$(jq -r .version.id <<<"$scan")
declare -A jf
while read -r id title; do
  jf[${title##* }]=$id
done < <(api GET "/findings?version_id=$jira_version&limit=50" | jq -r '.items[] | "\(.id) \(.title)"')
[[ ${#jf[@]} -eq 5 ]] || {
  echo "expected 5 findings of the Jira scan, got ${#jf[@]}" >&2
  exit 1
}

log "Jira: one issue per finding, and one for a selection; the job creates them"
check 'all(.results[]; .outcome == "queued")' \
  "$(api POST /jira-issues "$(jq -n --argjson a "${jf[A]}" --argjson b "${jf[B]}" '{finding_ids: [$a, $b]}')")" "issue requests"
check '[.results[].outcome] == ["queued", "queued"]' \
  "$(api POST /jira-issues "$(jq -n --argjson c "${jf[C]}" --argjson d "${jf[D]}" \
    '{finding_ids: [$c, $d], grouped: true, summary: "E2E grouped issue"}')")" "grouped issue request"
issue_a=$(wait_issue "${jf[A]}" '.items[0].state == "created"' "no issue created for A" | jq -r '.items[0].key')
issue_b=$(wait_issue "${jf[B]}" '.items[0].state == "created"' "no issue created for B" | jq -r '.items[0].key')
wait_issue "${jf[C]}" '.items[0].state == "created" and .items[0].grouped and .items[0].finding_count == 2' "no grouped issue" >/dev/null
check --arg a "$issue_a" 'map(select(.key == $a))[0] | .project == "SEC" and (.summary | contains("E2E Jira A"))' \
  "$(fake_issues)" "issue of A in the fake"
check 'map(select(.summary == "E2E grouped issue")) | length == 1' "$(fake_issues)" "grouped issue in the fake"
check --argjson a "${jf[A]}" 'any(.items[]; .id == $a)' "$(api GET "/findings?version_id=$jira_version&jira=todo&limit=50")" "jira filter"

log "Jira: the synchronization reads the status"
curl -fsS -X POST "$fakejira/status" --data "$(jq -n --arg k "$issue_b" '{key: $k, status: "In Progress", assignee: "Dana Developer"}')"
jira_sync
check '.items[0].status == "In Progress" and .items[0].status_category == "in_progress" and .items[0].assignee == "Dana Developer"' \
  "$(api GET "/findings/${jf[B]}/jira-issues")" "synchronized issue of B"

log "Jira: a mitigating upload leads to a comment and the transition to Done"
jira_sarif "$jira_report" B C D E
check '.status == "succeeded" and .stats.changes.mitigated == 1' "$(jira_upload)" "mitigating scan"
jira_sync
for _ in $(seq 60); do
  fake_issues | jq -e --arg a "$issue_a" 'any(.[]; .key == $a and .status == "Done" and (.comments | length) == 1)' >/dev/null && break
  sleep 1
done
check --arg a "$issue_a" 'map(select(.key == $a))[0] | .status == "Done" and (.comments | length) == 1' "$(fake_issues)" "issue of A after mitigation"
check '.items[0].reported_state == "mitigated" and .items[0].last_error == ""' "$(api GET "/findings/${jf[A]}/jira-issues")" "issue of A in TriageX"

log "Jira: a 504 after Jira created the issue leaves it failed, without a second one"
before=$(fake_issues | jq length)
curl -fsS -X POST "$fakejira/fail" --data '{"path": "^/rest/api/2/issue$", "status": 504, "after": true}'
api POST /jira-issues "$(jq -n --argjson e "${jf[E]}" '{finding_ids: [$e]}')" >/dev/null
failed=$(wait_issue "${jf[E]}" '.items[0].state == "failed"' "the issue of E did not fail")
check '.items[0].last_error | contains("may have been created")' "$failed" "failed issue of E"
sleep 5 # a retry would have been sent by now
check --argjson n $((before + 1)) 'length == $n' "$(fake_issues)" "issues in the fake after the 504"
issue_e=$(fake_issues | jq -r 'map(select(.summary | contains("E2E Jira E")))[0].key')

log "Jira: the issue that Jira created is linked by key"
check --arg k "$issue_e" '.items[0].state == "created" and .items[0].key == $k' \
  "$(api POST "/findings/${jf[E]}/jira-issues" "$(jq -n --arg k "$issue_e" '{key: $k}')")" "linked issue of E"
audit=$(api GET "/audit-events?action=jira.issue_link&limit=5")
check --arg k "$issue_e" 'any(.items[]; .details.issue_key == $k and .details.recovered)' "$audit" "audit of the link"

log "Jira: an issue deleted in Jira becomes missing without failing the synchronization"
curl -fsS -X POST "$fakejira/delete" --data "$(jq -n --arg k "$issue_b" '{key: $k}')"
jira_sync
check '.items[0].missing' "$(api GET "/findings/${jf[B]}/jira-issues")" "deleted issue of B"
searches=$(curl -fsS "$fakejira/requests" | jq '[.[] | select(.path == "/rest/api/2/search")] | length')
jira_sync
check '.last_error == ""' "$(api GET "/settings/jira-connections/$connection")" "connection after the deletion"
check --argjson n "$searches" '[.[] | select(.path == "/rest/api/2/search")] | length == $n + 1' \
  "$(curl -fsS "$fakejira/requests")" "searches of the run after the deletion"
check --arg a "$issue_a" 'map(select(.key == $a))[0].comments | length == 1' "$(fake_issues)" "comments after further runs"

log "Assignment: product rules first, then CODEOWNERS; owners who cannot see are skipped"
outsider_password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf '%s\n' "$outsider_password" | "${compose[@]}" exec -T triagex \
  triagex user create --username e2e-outsider --display-name "E2E outsider" --password-stdin
member_id=$(api GET "/users?q=e2e-member" | jq -r '.items[] | select(.username == "e2e-member") | .id')
admin_id=$(api GET /auth/session | jq -r .user.id)
assign_report=$(mktemp --suffix .sarif)
codeowners=$(mktemp)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report" "$assign_report" "$codeowners"' EXIT
# assign_sarif PATH...: a SARIF report with one result per path.
assign_sarif() {
  jq -n --args '{version: "2.1.0", runs: [{
    tool: {driver: {name: "e2e-assign", rules: [$ARGS.positional[] | {id: ., shortDescription: {text: ("E2E assignment " + .)}}]}},
    results: [$ARGS.positional[] | {ruleId: ., level: "error", message: {text: "Result"},
      locations: [{physicalLocation: {artifactLocation: {uri: .}, region: {startLine: 1}}}]}]}]}' "$@" >"$assign_report"
}
assign_upload() {
  "$ctl" scan upload --format sarif --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-assign \
    --version main --wait --wait-timeout 5m -o json "$@" "$assign_report"
}
# assignee_of TITLE: the username of the assignee of the finding with the title, or "".
assignee_of() {
  api GET "/findings?q=$(jq -rn --arg t "$1" '$t | @uri')&limit=5" |
    jq -r --arg t "$1" 'first(.items[] | select(.title == $t)) | .assignee.username // ""'
}
# Findings before any rule: one stays unassigned until the rules are applied, one is
# assigned by hand and must stay so.
assign_sarif src/rule/early.go src/owned/manual.go
check '.status == "succeeded" and .stats.changes.new == 2' "$(assign_upload)" "scan before the rules"
manual=$(api GET "/findings?q=src%2Fowned%2Fmanual.go&limit=5" | jq '.items[] | select(.title == "E2E assignment src/owned/manual.go")')
api PUT "/findings/$(jq -r .id <<<"$manual")/assignee" "$(jq -n --argjson u "$admin_id" \
  --argjson r "$(jq .triage_revision <<<"$manual")" '{user_id: $u, revision: $r}')" >/dev/null
api PUT "/products/$product/assignment-rules" "$(jq -n --argjson u "$notified_id" \
  '{rules: [{pattern: "/src/rule/", assignee_id: $u}]}')" >/dev/null
cat >"$codeowners" <<'EOF'
# Owners of the end-to-end repository.
/src/owned/  @e2e-member
/src/hidden/ @e2e-outsider
/src/rule/   @e2e-member
/src/team/   @acme/payments
EOF
assign_sarif src/rule/early.go src/owned/manual.go src/rule/a.go src/owned/b.go src/hidden/c.go src/team/d.go src/none/e.go
scan=$(assign_upload --codeowners "$codeowners")
check '.status == "succeeded" and .stats.changes.new == 5 and .stats.changes.assigned == 2
  and .stats.assignment.codeowners_received and .stats.assignment.skipped_owners.not_assignable == 1
  and .stats.assignment.skipped_owners.team == 1' "$scan" "scan with CODEOWNERS"
for pair in "src/rule/a.go:e2e-notified" "src/owned/b.go:e2e-member" "src/hidden/c.go:" "src/team/d.go:" "src/none/e.go:" \
  "src/rule/early.go:" "src/owned/manual.go:e2e-admin"; do
  got=$(assignee_of "E2E assignment ${pair%%:*}")
  [[ $got == "${pair#*:}" ]] || {
    echo "assignee of ${pair%%:*} after the upload: \"$got\", want \"${pair#*:}\"" >&2
    exit 1
  }
done

log "Assignment: applying the rules assigns earlier unassigned findings, never assigned ones"
check '.last_run.state == "queued" or .last_run.state == "running" or .last_run.state == "done"' \
  "$(api POST "/products/$product/assignment-rules/apply")" "apply request"
for _ in $(seq 60); do
  api GET "/products/$product/assignment-rules" | jq -e '.last_run.state == "done"' >/dev/null && break
  sleep 1
done
check '.last_run.state == "done" and .last_run.assigned >= 1' "$(api GET "/products/$product/assignment-rules")" "apply run"
for pair in "src/rule/early.go:e2e-notified" "src/owned/manual.go:e2e-admin" "src/hidden/c.go:"; do
  got=$(assignee_of "E2E assignment ${pair%%:*}")
  [[ $got == "${pair#*:}" ]] || {
    echo "assignee of ${pair%%:*} after applying: \"$got\", want \"${pair#*:}\"" >&2
    exit 1
  }
done

# --- SBOMs and components ----------------------------------------------

log "SBOM: a CycloneDX SBOM with a vulnerability, then a real Trivy SBOM of an image"
sbom=$(mktemp --suffix .cdx.json)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report" "$assign_report" "$codeowners" "$sbom"' EXIT
jq -n '{bomFormat: "CycloneDX", specVersion: "1.6",
  metadata: {tools: {components: [{name: "e2e-sbom", version: "1"}]}, component: {"bom-ref": "root", type: "application", name: "shop"}},
  components: [
    {"bom-ref": "a", type: "library", name: "express", version: "4.17.1", purl: "pkg:npm/express@4.17.1", licenses: [{license: {id: "MIT"}}]},
    {"bom-ref": "b", type: "library", name: "=cmd|calc", version: "1.0.0", purl: "pkg:npm/%3Dcmd%7Ccalc@1.0.0"}],
  dependencies: [{ref: "root", dependsOn: ["a"]}, {ref: "a", dependsOn: ["b"]}],
  vulnerabilities: [{id: "CVE-2024-43796", ratings: [{source: {name: "nvd"}, severity: "medium"}], affects: [{ref: "a"}]}]}' >"$sbom"
scan=$("$ctl" scan upload --format cyclonedx --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-sbom \
  --version main --wait --wait-timeout 5m -o json "$sbom")
check '.status == "succeeded" and .stats.components == {reported: 2, added: 2, removed: 0} and .stats.changes.new == 1' "$scan" "SBOM scan"
sbom_version=$(jq -r .version.id <<<"$scan")
scan=$("$ctl" scan upload --format cyclonedx --wait --wait-timeout 5m -o json \
  internal/importer/parser/cyclonedx/testdata/reports/trivy-0.76.2-image-triagexctl.cdx.json)
check '.status == "succeeded" and .stats.components.reported == 11 and .stats.skipped.not_a_package == 1' "$scan" "Trivy SBOM scan"

log "SBOM: Syft's and Trivy's SPDX SBOMs of one image name the same version"
spdx_samples=internal/importer/parser/spdx/testdata/reports
syft=$("$ctl" scan upload --format spdx --wait --wait-timeout 5m -o json "$spdx_samples/syft-1.57.2-image-triagex.spdx.json")
# No license findings by default: the Debian packages are the
# distribution's, and Syft reports no licenses (NOASSERTION) for the Go modules.
check '.status == "succeeded" and .stats.components == {reported: 38, added: 38, removed: 0} and .stats.by_kind.license == 0' \
  "$syft" "Syft SPDX scan"
trivy=$("$ctl" scan upload --format spdx --wait --wait-timeout 5m -o json "$spdx_samples/trivy-0.76.2-image-triagex.spdx.json")
check '.status == "succeeded" and .stats.components.reported == 39' "$trivy" "Trivy SPDX scan"
[[ $(jq .version.id <<<"$syft") == $(jq .version.id <<<"$trivy") ]] || {
  echo "Syft and Trivy SBOMs of triagex:dev landed in different versions" >&2
  exit 1
}
# Side by side: each tool is its own scope. (The version also holds the image scan of
# the CI's Trivy report, whose packages are components of format trivy.)
check --argjson v "$(jq .version.id <<<"$syft")" '[.items[] | select(.version.id == $v and .format == "spdx") | .tool] | sort == ["syft", "trivy"]' \
  "$(api GET "/components/$(api GET "/components?q=pkg:golang/github.com/spf13/cobra" | jq -r '.items[0].id')/versions?version=v1.10.2")" \
  "versions containing cobra"

log "Components: search, the versions that contain one, the version's list and its CSV export"
found=$(api GET "/components?q=pkg:npm/expr")
check '.items | length == 1 and .[0].name == "express" and .[0].versions == 1' "$found" "component search"
express=$(jq -r '.items[0].id' <<<"$found")
check --arg v "$sbom_version" '.items | length == 1 and .[0].dependency == "direct" and .[0].version.id == ($v | tonumber)' \
  "$(api GET "/components/$express/versions")" "versions containing express"
check '.items | length == 2' "$(api GET "/versions/$sbom_version/components")" "version components"
csv=$(curl -fsS -b "$cookies" "$url/api/v1/versions/$sbom_version/components/export")
grep -q "^'=cmd|calc,1.0.0,npm," <<<"$csv" || {
  echo "the CSV export does not neutralize a formula cell:" >&2
  printf '%s\n' "$csv" >&2
  exit 1
}
check '.items | length >= 1' "$(api GET "/audit-events?action=component.export&limit=5")" "audit of the component export"

# --- License policy ----------------------------------------------------

log "Licenses: the default policy rates the components of an SBOM"
# Whether the first evaluation is still pending depends on when the job last ran.
check '.revision == 0 and .updated_by == null and
  ([.document.licenses[] | select(.id == "GPL-3.0-only")][0].category == "denied")' \
  "$(api GET /license-policy)" "default license policy"
check '.list_version == "3.29.0" and ([.licenses[] | select(.id == "MIT")] | length == 1)' \
  "$(api GET /license-policy/spdx-licenses)" "SPDX license list"
licensed=$(mktemp --suffix .cdx.json)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report" "$assign_report" "$codeowners" "$sbom" "$licensed"' EXIT
jq -n '{bomFormat: "CycloneDX", specVersion: "1.6",
  metadata: {tools: {components: [{name: "e2e-licenses", version: "1"}]}},
  components: [
    {"bom-ref": "a", type: "library", name: "left-pad", version: "1.3.0", purl: "pkg:npm/left-pad@1.3.0", licenses: [{expression: "WTFPL"}]},
    {"bom-ref": "b", type: "library", name: "gpl-lib", version: "2.0.0", purl: "pkg:npm/gpl-lib@2.0.0", licenses: [{license: {id: "GPL-3.0-only"}}]},
    {"bom-ref": "c", type: "library", name: "acme-sdk", version: "1.0.0", purl: "pkg:npm/acme-sdk@1.0.0", licenses: [{license: {name: "Acme Commercial License"}}]},
    {"bom-ref": "d", type: "library", name: "dual", version: "1.0.0", purl: "pkg:npm/dual@1.0.0", licenses: [{expression: "MIT OR GPL-3.0-only"}]}]}' >"$licensed"
scan=$("$ctl" scan upload --format cyclonedx --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-licenses \
  --version main --wait --wait-timeout 5m -o json "$licensed")
check '.status == "succeeded" and .stats.by_kind.license == 2 and .stats.by_severity.high >= 1' "$scan" "SBOM scan with licenses"
license_asset=$(jq -r .asset.id <<<"$scan")
check '[.items[] | [.package, .rule_id, .severity]] | sort ==
  [["pkg:npm/acme-sdk", "unrecognized", "medium"], ["pkg:npm/gpl-lib", "GPL-3.0-only", "high"]]' \
  "$(api GET "/findings?kind=license&status=open&asset_id=$license_asset&limit=50")" "license findings"

log "Licenses: a policy change re-evaluates the stored components in the background"
policy=$(api GET /license-policy)
changed=$(jq '{revision, document: (.document | .licenses |= map(if .id == "GPL-3.0-only" then .category = "allowed" else . end))}' <<<"$policy")
check '.revision == 1 and .evaluation_pending == true and .updated_by.username == "e2e-admin"' \
  "$(api PUT /license-policy "$changed")" "changed license policy"
# The old revision is stale now.
code=$(curl -sS -o /dev/null -w '%{http_code}' -b "$cookies" -X PUT -H 'Content-Type: application/json' \
  --data "$changed" "$url/api/v1/license-policy")
[[ $code == 409 ]] || {
  echo "a stale license policy change returned $code, want 409" >&2
  exit 1
}
# The license.reevaluate job runs every minute.
for _ in $(seq 180); do
  [[ $(api GET /license-policy | jq .evaluation_pending) == false ]] && break
  sleep 1
done
check '.evaluation_pending == false' "$(api GET /license-policy)" "license policy after the re-evaluation"
check '[.items[] | .package] == ["pkg:npm/acme-sdk"]' \
  "$(api GET "/findings?kind=license&status=open&asset_id=$license_asset&limit=50")" "license findings after the change"
gpl=$(api GET "/findings?kind=license&asset_id=$license_asset&package=pkg:npm/gpl-lib&limit=1" | jq -r '.items[0].id')
check 'any(.items[]; .type == "occurrence_mitigated" and .details.reason == "license_policy")' \
  "$(api GET "/findings/$gpl/events")" "history of the mitigated license finding"
check '.items | length >= 1' "$(api GET "/audit-events?action=license_policy.update&limit=5")" "audit of the license policy change"

# --- Vulnerability intelligence ----------------------------------------
log "Vulnerability intelligence: KEV and EPSS files, filters, sort and gates"
# The sample report in an asset of its own: all its findings are new. Nothing is
# loaded yet, so kev and epss>= rules cannot be evaluated and fail.
rc=0
scan=$("$ctl" scan upload --format trivy --asset-type repository --asset https://github.com/synt0x-lab/triagex-e2e-intel \
  --version main --fail-on new:kev --fail-on "new:epss>=0.5" -o json "$sample") || rc=$?
[[ $rc -eq 5 ]] || {
  echo "exit code $rc, want 5: kev and epss gates without intelligence" >&2
  exit 1
}
check '(.gate.passed | not) and (.gate.rules | length) == 2 and all(.gate.rules[]; (.passed | not) and .intel.loaded == false)' \
  "$scan" "kev and epss gates without intelligence"
intel_scan=$(jq -r .scan.id <<<"$scan")
intel_version=$(jq -r .scan.version.id <<<"$scan")
cves=$(api GET "/findings?version_id=$intel_version&triage=active&limit=200" |
  jq -c '[.items[].vulnerability_id | select(. != null and startswith("CVE-"))] | unique')
check 'length >= 2' "$cves" "CVEs of the sample report"
kev_cve=$(jq -r '.[0]' <<<"$cves")
epss_cve=$(jq -r '.[1]' <<<"$cves")
today=$(date -u +%F)
kev_file=$(mktemp --suffix .json)
epss_file=$(mktemp --suffix .csv)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report" "$assign_report" "$codeowners" "$sbom" "$licensed" "$kev_file" "$epss_file"' EXIT
jq -n --arg cve "$kev_cve" --arg today "$today" '{title: "CISA Catalog of Known Exploited Vulnerabilities",
  catalogVersion: ($today | gsub("-"; ".")), dateReleased: ($today + "T12:00:00.000Z"), count: 1,
  vulnerabilities: [{cveID: $cve, vendorProject: "E2E", product: "Sample", vulnerabilityName: "E2E exploited vulnerability",
    dateAdded: $today, shortDescription: "", requiredAction: "Apply updates per vendor instructions.",
    dueDate: $today, knownRansomwareCampaignUse: "Known", notes: "", cwes: []}]}' >"$kev_file"
printf '#model_version:v2025.03.14,score_date:%sT00:00:00Z\ncve,epss,percentile\n%s,0.61234,0.98100\n%s,0.00321,0.12000\n' \
  "$today" "$epss_cve" "$kev_cve" >"$epss_file"
# load KIND FILE: uploads a file as it is, prints the body.
load() {
  curl -fsS -b "$cookies" -X POST -H 'Content-Type: application/octet-stream' --data-binary @"$2" "$url/api/v1/intel/$1"
}
check '.unchanged == false and .load.entries == 1 and .load.source == "upload"' "$(load kev "$kev_file")" "KEV load"
check '.unchanged == true' "$(load kev "$kev_file")" "the same KEV catalog again"
check '.unchanged == false and .load.entries == 2' "$(load epss "$epss_file")" "EPSS load"
code=$(curl -sS -o /dev/null -w '%{http_code}' -b "$cookies" -X POST -H 'Content-Type: application/octet-stream' \
  --data-binary 'cve,epss,percentile' "$url/api/v1/intel/epss")
[[ $code == 422 ]] || {
  echo "an EPSS file without its comment line returned $code, want 422" >&2
  exit 1
}
# Every load enqueues the intel.apply job.
for _ in $(seq 120); do
  [[ $(api GET /intel | jq '.kev.applying or .epss.applying') == false ]] && break
  sleep 1
done
check '.kev.current.entries == 1 and .epss.current.entries == 2 and (.kev.stale | not) and (.epss.stale | not)
  and (.kev.applying | not) and (.epss.applying | not) and .download_enabled == false' "$(api GET /intel)" "intelligence status"
check "(.items | length) >= 1 and all(.items[]; .kev and .vulnerability_id == \"$kev_cve\")" \
  "$(api GET "/findings?version_id=$intel_version&kev=true&limit=50")" "KEV findings"
check "(.items | length) >= 1 and all(.items[]; .vulnerability_id == \"$epss_cve\" and .epss.score == \"0.61234\" and (.kev | not))" \
  "$(api GET "/findings?version_id=$intel_version&epss_min=0.5&limit=50")" "findings with an EPSS score of at least 0.5"
check ".items[0].vulnerability_id == \"$epss_cve\" and ([.items[] | .epss.score] | unique | sort) == [\"0.00321\", \"0.61234\"]" \
  "$(api GET "/findings?version_id=$intel_version&sort=-epss&limit=50")" "findings by EPSS"
kev_finding=$(api GET "/findings?version_id=$intel_version&kev=true&limit=1" | jq -r '.items[0].id')
check '.kev and .kev_entry.name == "E2E exploited vulnerability" and .kev_entry.ransomware and .epss.percentile == "0.12000"' \
  "$(api GET "/findings/$kev_finding")" "KEV entry of a finding"
check '(.items | length) >= 2' "$(api GET "/audit-events?action=intel.load&limit=5")" "audit of the loads"
expect_exit 5 "$ctl" scan gate "$intel_scan" --fail-on new:kev
expect_exit 5 "$ctl" scan gate "$intel_scan" --fail-on "active:epss>=0.5"
expect_exit 0 "$ctl" scan gate "$intel_scan" --fail-on "active:epss>=0.7"
# Current data: no warning, so --strict changes nothing.
check '.passed and .rules[0].intel.loaded and (.rules[0].intel.stale | not) and .rules[0].intel.file_date != null' \
  "$("$ctl" scan gate "$intel_scan" --fail-on "active:epss>=0.7" --strict -o json)" "EPSS gate data"
expect_exit 2 "$ctl" scan gate "$intel_scan" --fail-on "active:epss>=0.12"

# --- Risk score --------------------------------------------------------
log "Risk score: breakdown, policy change, filters, weighed tags and gates"
# The list sorts by risk by default; every finding has a score.
check '(.items | length) >= 2 and all(.items[]; .risk.score >= 0 and .risk.score <= 100)
  and ([.items[].risk.score] == ([.items[].risk.score] | sort | reverse))' \
  "$(api GET "/findings?version_id=$intel_version&limit=200")" "findings by risk (the default sort)"
before=$(api GET "/findings/$kev_finding")
check '.risk_breakdown.threat_source == "kev" and .risk_breakdown.threat == 30 and .risk_breakdown.formula_version == 1
  and .risk_breakdown.score == .risk.score and (.risk_breakdown.pending | not)' "$before" "risk breakdown of the KEV finding"
# Context changes of the earlier sections (tags, exposure) wait for the periodic job,
# which the runner schedules every minute.
for _ in $(seq 120); do
  [[ $(api GET /risk-policy | jq .pending_products) == 0 ]] && break
  sleep 1
done
policy=$(api GET /risk-policy)
check '.revision == 0 and .formula_version == 1 and .pending_products == 0 and .document.kev == 30
  and .document.priorities.p1 == 80 and (.document.tags | length) == 0' "$policy" "default risk policy"
# KEV counts nothing, the tag of the tagged product weighs +5, P1 starts at 90.
changed=$(jq -c '{revision: .revision, document: (.document | .kev = 0 | .tags = [{tag: "e2e:tagged", modifier: 5}]
  | .priorities.p1 = 90)}' <<<"$policy")
check '.revision == 1 and .pending_products >= 1 and .document.kev == 0' \
  "$(api PUT /risk-policy "$changed")" "risk policy change"
api_status PUT /risk-policy "$changed" >/dev/null
[[ $(<"$last_status") == 409 ]] || {
  echo "a stale risk policy revision returned $(<"$last_status"), want 409" >&2
  exit 1
}
# The change enqueues the risk.recompute job.
for _ in $(seq 120); do
  [[ $(api GET /risk-policy | jq .pending_products) == 0 ]] && break
  sleep 1
done
check '.pending_products == 0' "$(api GET /risk-policy)" "risk recompute finished"
check --argjson before "$(jq .risk.score <<<"$before")" '.risk_breakdown.threat_source == "kev" and .risk_breakdown.threat == 0
  and .risk.score == .risk_breakdown.score and .risk.score < $before and (.risk_breakdown.pending | not)' \
  "$(api GET "/findings/$kev_finding")" "KEV finding scored again"
check '(.items | length) >= 1 and all(.items[]; .risk.priority == "p4" and .risk.score < 35)' \
  "$(api GET "/findings?version_id=$intel_version&priority=p4&limit=50")" "findings of priority P4"
top=$(api GET "/findings?version_id=$intel_version&triage=active&limit=1" | jq '.items[0].risk.score')
check --argjson top "$top" '(.items | length) >= 1 and all(.items[]; .risk.score >= $top)' \
  "$(api GET "/findings?version_id=$intel_version&risk_min=$top&limit=50")" "findings with a risk score of at least $top"
check '(.items | length) >= 1' "$(api GET "/audit-events?action=risk_policy.update&limit=5")" "audit of the risk policy change"
# A tag the policy weighs cannot be deleted.
tagged=$(api GET /tags | jq -r '.items[] | select(.name == "e2e:tagged") | .id')
check '.errors[0].value.reason == "tag_in_risk_policy"' "$(api_status DELETE "/tags/$tagged")" "deleting a weighed tag"
[[ $(<"$last_status") == 409 ]] || {
  echo "deleting a weighed tag returned $(<"$last_status"), want 409" >&2
  exit 1
}
expect_exit 5 "$ctl" scan gate "$intel_scan" --fail-on "active:risk>=$top"
if ((top < 100)); then
  expect_exit 0 "$ctl" scan gate "$intel_scan" --fail-on "active:risk>=$((top + 1))"
  # Recomputed: no pending warning, so --strict changes nothing.
  check '.passed and (.rules[0].risk_pending | not)' \
    "$("$ctl" scan gate "$intel_scan" --fail-on "active:risk>=$((top + 1))" --strict -o json)" "risk gate after the recompute"
fi
if ((top < 90)); then
  expect_exit 0 "$ctl" scan gate "$intel_scan" --fail-on new:p1
fi
expect_exit 2 "$ctl" scan gate "$intel_scan" --fail-on "active:risk>=101"
expect_exit 2 "$ctl" scan gate "$intel_scan" --fail-on new:p4

log "Attachments: upload, binding, download, preview, refusal, purge"
attach_dir=$(mktemp -d)
trap 'rm -f "$cookies" "$gated" "$summary" "$member_cookies" "$hosts" "$notified_cookies" "$formula" "$last_status" "$jira_report" "$assign_report" "$codeowners" "$sbom" "$licensed" "$kev_file" "$epss_file"; rm -rf "$attach_dir"' EXIT
printf 'GET /search?q=%%27%%20OR%%201=1 HTTP/1.1\r\nHost: shop.example.test\r\n\r\n' >"$attach_dir/request.http"
# A PNG of one pixel.
base64 -d >"$attach_dir/screenshot.png" <<<'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
printf '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' >"$attach_dir/logo.svg"
cp "$attach_dir/logo.svg" "$attach_dir/logo.png"
# attach FILE: uploads FILE for the KEV finding, prints the body, the status to $last_status.
attach() {
  local out
  out=$(curl -sS -b "$cookies" -c "$cookies" -w '\n%{http_code}' -F "file=@$1" "$url/api/v1/findings/$kev_finding/attachments")
  tail -n 1 <<<"$out" >"$last_status"
  sed '$d' <<<"$out"
}
want_status() {
  [[ $(<"$last_status") == "$1" ]] || {
    echo "$2 returned $(<"$last_status"), want $1" >&2
    exit 1
  }
}
request=$(attach "$attach_dir/request.http")
want_status 201 "uploading a text file"
check --arg sha "$(sha256sum "$attach_dir/request.http" | cut -d' ' -f1)" \
  '.kind == "text" and .sha256 == $sha and (.parent | not) and (.previewable | not)' "$request" "pending text attachment"
image=$(attach "$attach_dir/screenshot.png")
want_status 201 "uploading an image"
check '.kind == "image" and .media_type == "image/png" and .previewable and .width == 1 and .height == 1' "$image" "image attachment"
for refused in logo.svg logo.png; do
  check '.status == 422' "$(attach "$attach_dir/$refused")" "uploading $refused"
  want_status 422 "uploading $refused"
done
request_id=$(jq .id <<<"$request")
image_id=$(jq .id <<<"$image")
comment=$(api POST "/findings/$kev_finding/comments" "$(jq -n --argjson r "$request_id" --argjson i "$image_id" \
  '{body: "Reproduced, see the request and the screenshot", attachment_ids: [$r, $i]}')" | jq .id)
check --argjson c "$comment" '(.items | length) == 2 and all(.items[]; .parent.type == "comment" and .parent.id == $c and .bound_at)' \
  "$(api GET "/findings/$kev_finding/attachments")" "attachments bound to the comment"
# A bound file cannot be bound again.
api_status POST "/findings/$kev_finding/comments" "$(jq -n --argjson r "$request_id" '{body: "again", attachment_ids: [$r]}')" >/dev/null
want_status 422 "binding a bound attachment"
headers=$(curl -fsS -b "$cookies" -D - -o "$attach_dir/downloaded" "$url/api/v1/attachments/$request_id/download")
grep -qi '^content-type: application/octet-stream' <<<"$headers" &&
  grep -qi '^content-disposition: attachment; filename=request.http' <<<"$headers" &&
  grep -qi '^x-content-type-options: nosniff' <<<"$headers" || {
  echo "unexpected download headers:" >&2
  echo "$headers" >&2
  exit 1
}
cmp -s "$attach_dir/request.http" "$attach_dir/downloaded" || {
  echo "the downloaded attachment differs from the upload" >&2
  exit 1
}
headers=$(curl -fsS -b "$cookies" -D - -o /dev/null "$url/api/v1/attachments/$image_id/preview")
grep -qi '^content-type: image/png' <<<"$headers" &&
  grep -qi "^content-security-policy: default-src 'none'; sandbox" <<<"$headers" &&
  grep -qi '^content-disposition: inline' <<<"$headers" || {
  echo "unexpected preview headers:" >&2
  echo "$headers" >&2
  exit 1
}
api_status GET "/attachments/$request_id/preview" >/dev/null
want_status 404 "previewing a text file"
check '.reports > 0 and .attachments > 0 and .used == .reports + .attachments' \
  "$(api GET "/products/$product" | jq .report_storage)" "product storage with attachments"
api_status POST "/attachments/$request_id/purge" '{"reason": "Shows a session cookie"}' >/dev/null
want_status 204 "purging an attachment"
check --argjson r "$request_id" '.items[] | select(.id == $r) | .removal == "purged" and .removal_reason == "Shows a session cookie"' \
  "$(api GET "/findings/$kev_finding/attachments")" "placeholder of the purged attachment"
api_status GET "/attachments/$request_id/download" >/dev/null
want_status 410 "downloading a purged attachment"
check --argjson r "$request_id" 'any(.items[]; .type == "attachment_removed" and .details.attachment_id == $r and .details.removal == "purged")' \
  "$(api GET "/findings/$kev_finding/events?limit=20")" "finding event of the purge"
check '[.items[].action] as $a | ($a | index("attachment.upload")) and ($a | index("attachment.download")) and ($a | index("attachment.purge"))' \
  "$(api GET "/audit-events?category=attachment&limit=20")" "audit of attachments"


log "Manual findings and assessments: entry, retest, drafts, publication"
manual_asset=$(api GET "/scans/$intel_scan" | jq -r .asset.id)
score=$(api POST /cvss/score '{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}')
check '.score == 9.8 and .severity == "critical"' "$score" "CVSS score"
manual=$(api POST /findings "$(jq -n --argjson a "$manual_asset" --argjson v "$intel_version" '{
  asset_id: $a, version_ids: [$v], kind: "vulnerability", title: "SQL injection in search",
  description: "The `q` parameter reaches the query.\n\n<script>alert(1)</script>",
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}')" | jq -r .id)
check '.source_type == "manual" and .severity == "critical"' "$(api GET "/findings/$manual")" "manual finding"
check '.can_edit and .content.severity_source == "cvss" and (.content.description | contains("<script>"))' \
  "$(api GET "/findings/$manual/manual")" "manual finding content, stored as written"
retest=$(api POST "/findings/$manual/retests" "$(jq -n --argjson v "$intel_version" '{version_id: $v, result: "fixed", note: "Parameterized"}')")
check '.changed' "$retest" "retest fixed"
api_status GET "/scans/$(jq -r .scan_id <<<"$retest")/report" >/dev/null
want_status 404 "report of a manual scan"
assessment=$(api POST /assessments "$(jq -n --argjson p "$product" '{
  name: "E2E pentest", type: "pentest", status: "in_progress", product_ids: [$p],
  scope: "| Host | In scope |\n|---|---|\n| shop | yes |"}')" | jq -r .id)
draft=$(api POST "/assessments/$assessment/drafts" "$(jq -n --argjson a "$manual_asset" '{
  asset_id: $a, kind: "weakness", title: "Verbose errors", severity: "low"}')" | jq -r .id)
check --argjson d "$draft" 'any(.items[]; .id == $d)' "$(api GET "/assessments/$assessment/drafts")" "draft listed"
check '.items | length == 0' "$(api GET "/assessments/$assessment/findings")" "nothing published yet"
published=$(api POST "/assessments/$assessment/publish" "$(jq -n --argjson d "$draft" '{draft_ids: [$d]}')")
check '(.published | length) == 1 and (.scan_ids | length) == 1' "$published" "drafts published"
check '.items | length == 1' "$(api GET "/assessments/$assessment/findings")" "published finding of the assessment"
api_status PUT "/drafts/$draft" "$(jq -n --argjson a "$manual_asset" '{asset_id: $a, kind: "weakness", title: "x", severity: "low", revision: 0}')" >/dev/null
want_status 409 "changing a published draft"
api_status DELETE "/assessments/$assessment" >/dev/null
want_status 409 "deleting an assessment with published findings"
check '[.items[].action] as $a | ($a | index("assessment.create")) and ($a | index("assessment.publish"))' \
  "$(api GET "/audit-events?category=assessment&limit=20")" "audit of assessments"

log "OK: $uploaded reports imported, quality gate checked, ZAP, Burp Suite and Nessus reports, notifications, exports, Jira, assignment rules, components, licenses, intelligence, risk score, attachments and assessments checked"
