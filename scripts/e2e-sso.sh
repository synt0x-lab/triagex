#!/usr/bin/env bash
# End-to-end test of single sign-on against the Keycloak realm of the
# Compose profile sso (deploy/compose/keycloak/triagex-realm.json). Expects the stack
# to run with plain-HTTP cookies and the issuer set:
#
#   TRIAGEX_SECURE_COOKIE=false TRIAGEX_OIDC_ISSUER=http://keycloak:8180/realms/triagex \
#     docker compose -f deploy/compose/docker-compose.yml --profile sso up -d --build --wait
#   scripts/e2e-sso.sh
#
# The browser is played with curl: the server's redirect to Keycloak, Keycloak's login
# form, the redirect back to the callback. curl reaches the name keycloak through
# --resolve, so no /etc/hosts entry is needed. Checked: group mappings give roles at
# the login, the session is an SSO session, the account carries the identity, logout
# returns Keycloak's logout address, a forged state is refused, unlinking and linking
# with the CLI work, the local login setting keeps passwords for instance
# administrators only, and a linked person cannot log in with a password unless they
# are an instance administrator.
#
# Needs: bash, curl, jq, docker.
set -euo pipefail

url=${TRIAGEX_URL:-http://127.0.0.1:8080}
issuer=${TRIAGEX_OIDC_ISSUER:-http://keycloak:8180/realms/triagex}
compose=(docker compose -f deploy/compose/docker-compose.yml)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
admin_cookies=$work/admin

log() { printf '\n=== %s\n' "$*" >&2; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# api COOKIES METHOD PATH [JSON]: calls the API, prints the body.
api() {
  local args=(-fsS -b "$1" -c "$1" -X "$2" "$url/api/v1$3")
  if [[ $# -gt 3 ]]; then
    args+=(-H 'Content-Type: application/json' --data "$4")
  fi
  curl "${args[@]}"
}

# status COOKIES METHOD PATH [JSON]: prints the HTTP status of a call.
status() {
  local args=(-sS -o /dev/null -w '%{http_code}' -b "$1" -c "$1" -X "$2" "$url/api/v1$3")
  if [[ $# -gt 3 ]]; then
    args+=(-H 'Content-Type: application/json' --data "$4")
  fi
  curl "${args[@]}"
}

# location HEADERS: the Location header of a saved response.
location() { tr -d '\r' <"$1" | sed -n 's/^[Ll]ocation: //p' | tail -1; }

# keycloak curl arguments: the name keycloak resolves to the published port.
kc_host=$(sed -E 's#^https?://([^/:]+).*#\1#' <<<"$issuer")
kc_port=$(sed -E 's#^https?://[^/:]+:([0-9]+).*#\1#' <<<"$issuer")
kc=(--resolve "$kc_host:$kc_port:127.0.0.1")

# sso_login COOKIES USERNAME PASSWORD: the whole browser login; prints the address
# the callback redirects to.
sso_login() {
  local jar=$1 kc_jar=$work/kc-$2 headers=$work/headers
  curl -sS -o /dev/null -D "$headers" -b "$jar" -c "$jar" "$url/api/v1/auth/oidc/start?return_to=%2Ffindings"
  local auth_url
  auth_url=$(location "$headers")
  [[ $auth_url == "$issuer"/protocol/openid-connect/auth\?* ]] || fail "start redirected to $auth_url"
  grep -q 'code_challenge_method=S256' <<<"$auth_url" || fail "no PKCE in $auth_url"
  local form action callback
  form=$(curl -fsS -D "$headers" "${kc[@]}" -b "$kc_jar" -c "$kc_jar" "$auth_url")
  callback=$(location "$headers")
  # Still logged in at Keycloak: it redirects back at once, without the form.
  if [[ -z $callback ]]; then
    action=$(sed -n 's/.*id="kc-form-login"[^>]*action="\([^"]*\)".*/\1/p; s/.*action="\([^"]*\)"[^>]*id="kc-form-login".*/\1/p' <<<"$form" | head -1 | sed 's/&amp;/\&/g')
    [[ -n $action ]] || fail "no login form at Keycloak"
    curl -sS -o /dev/null -D "$headers" "${kc[@]}" -b "$kc_jar" -c "$kc_jar" \
      --data-urlencode "username=$2" --data-urlencode "password=$3" --data-urlencode credentialId= "$action"
    callback=$(location "$headers")
  fi
  [[ $callback == */api/v1/auth/oidc/callback\?* ]] || fail "Keycloak redirected to $callback"
  # The redirect URI names localhost; the script may reach the server elsewhere.
  callback="$url/api/v1/auth/oidc/callback?${callback#*\?}"
  curl -sS -o /dev/null -D "$headers" -b "$jar" -c "$jar" "$callback"
  location "$headers"
}

log "Administrator for the test"
password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf '%s\n' "$password" | "${compose[@]}" exec -T triagex \
  triagex user create --username e2e-sso-admin --display-name "E2E SSO administrator" --password-stdin
"${compose[@]}" exec -T triagex triagex role grant --username e2e-sso-admin --role instance_admin
"${compose[@]}" exec -T triagex triagex role grant --username e2e-sso-admin --role security_lead
"${compose[@]}" exec -T triagex triagex auth mfa-policy optional
admin_login() { api "$admin_cookies" POST /auth/login "$(jq -n --arg p "$password" '{username: "e2e-sso-admin", password: $p}')"; }
admin_login | jq -e '.status == "authenticated"' >/dev/null

log "The login page offers single sign-on"
curl -fsS "$url/api/v1/auth/config" | jq -e '.sso.enabled and .local_login == "everyone"' >/dev/null ||
  fail "single sign-on is not configured"

log "Group mappings"
team=$(api "$admin_cookies" POST /teams '{"slug": "payments", "name": "Payments"}' | jq -r .id)
api "$admin_cookies" POST /settings/group-mappings "$(jq -n --argjson t "$team" \
  '{group: "payments-dev", role: "team_member", scope_type: "team", scope_id: $t}')" >/dev/null
api "$admin_cookies" POST /settings/group-mappings '{"group": "triagex-security-leads", "role": "security_lead", "scope_type": "global"}' >/dev/null
[[ $(status "$admin_cookies" POST /settings/group-mappings '{"group": "ops", "role": "instance_admin", "scope_type": "global"}') == 422 ]] ||
  fail "a group was mapped to instance_admin"

log "Login of dev through Keycloak: an account with the team role of the group"
dev_cookies=$work/dev
target=$(sso_login "$dev_cookies" dev dev-dev-password)
[[ $target == /findings ]] || fail "the callback redirected to $target"
session=$(api "$dev_cookies" GET /auth/session)
jq -e --argjson t "$team" '.sso and .user.username == "dev" and .user.display_name == "Dana Developer"
  and any(.user.permissions[]; .permission == "finding.view" and .scope_type == "team" and .scope_id == $t)' \
  <<<"$session" >/dev/null || fail "session of dev: $session"
dev_id=$(jq -r .user.id <<<"$session")
api "$admin_cookies" GET "/users/$dev_id" | jq -e --arg i "$issuer" '.email == "dev@example.com" and .admin.identity.issuer == $i' >/dev/null ||
  fail "dev has no identity or not the IdP's e-mail address"
api "$admin_cookies" GET "/role-assignments?user_id=$dev_id" | jq -e 'all(.items[]; .source == "oidc")' >/dev/null ||
  fail "the roles of dev are not from group mappings"

log "Login of lead: the global role of the group"
lead_cookies=$work/lead
sso_login "$lead_cookies" lead lead-dev-password >/dev/null
api "$lead_cookies" GET /auth/session | jq -e 'any(.user.permissions[]; .permission == "team.create" and .scope_type == "global")' >/dev/null ||
  fail "lead did not get security_lead"

log "CLI: unlinking ends the sessions; a prepared link logs in to the same account"
dev_subject=$(api "$admin_cookies" GET "/users/$dev_id" | jq -r .admin.identity.subject)
"${compose[@]}" exec -T triagex triagex user unlink-identity --username dev
[[ $(status "$dev_cookies" GET /auth/session) == 401 ]] || fail "dev's session survived the unlinking"
"${compose[@]}" exec -T triagex triagex user link-identity --username dev --subject "$dev_subject"
rm -f "$dev_cookies"
sso_login "$dev_cookies" dev dev-dev-password >/dev/null
api "$dev_cookies" GET /auth/session | jq -e --argjson id "$dev_id" '.user.id == $id and any(.user.permissions[]; .permission == "finding.view")' >/dev/null ||
  fail "the login after linking did not reach dev's account with the group role"

log "Logout returns Keycloak's logout address"
logout_url=$(api "$dev_cookies" POST /auth/logout | jq -r .logout_url)
[[ $logout_url == "$issuer"/protocol/openid-connect/logout\?* && $logout_url == *id_token_hint=* ]] ||
  fail "logout_url = $logout_url"
[[ $(status "$dev_cookies" GET /auth/session) == 401 ]] || fail "the session survived the logout"
# Keycloak accepts the hint (the decrypted ID token) and returns to the login page.
curl -sS -o /dev/null -D "$work/logout-headers" "${kc[@]}" -b "$work/kc-dev" -c "$work/kc-dev" "$logout_url"
[[ $(location "$work/logout-headers") == */login ]] ||
  fail "Keycloak's logout did not return to the login page: $(tr -d '\r' <"$work/logout-headers" | head -1)"

log "A forged state is refused"
forged_cookies=$work/forged
headers=$work/forged-headers
curl -sS -o /dev/null -D "$headers" -b "$forged_cookies" -c "$forged_cookies" "$url/api/v1/auth/oidc/start"
curl -sS -o /dev/null -D "$headers" -b "$forged_cookies" -c "$forged_cookies" "$url/api/v1/auth/oidc/callback?code=x&state=forged"
[[ $(location "$headers") == "/login?sso_error=failed" ]] || fail "forged state redirected to $(location "$headers")"

log "Local login for instance administrators only (break glass)"
local_password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
api "$admin_cookies" POST /users "$(jq -n --arg p "$local_password" \
  '{username: "e2e-local", display_name: "Local user", password: $p}')" >/dev/null
api "$admin_cookies" PUT /settings/auth '{"mfa": "optional", "local_login": "instance_admins_only"}' |
  jq -e '.local_login == "instance_admins_only"' >/dev/null
[[ $(status "$work/local" POST /auth/login "$(jq -n --arg p "$local_password" '{username: "e2e-local", password: $p}')") == 401 ]] ||
  fail "a local user logged in with a password"
rm -f "$admin_cookies"
admin_login | jq -e '.status == "authenticated"' >/dev/null || fail "the administrator cannot log in with the password"
api "$admin_cookies" PUT /settings/auth '{"mfa": "optional", "local_login": "everyone"}' >/dev/null
api "$admin_cookies" GET "/audit-events?action=auth.login&outcome=denied&limit=10" |
  jq -e 'any(.items[]; .details.reason == "local_login_disabled")' >/dev/null || fail "the refused local login is not audited"

log "Leavers: a linked person logs in through the identity provider only"
api "$admin_cookies" GET /settings/auth | jq -e '.sso_inactive_days == 90' >/dev/null ||
  fail "the SSO inactivity setting is not 90 days by default"
"${compose[@]}" exec -T triagex triagex user link-identity --username e2e-local --subject e2e-local-subject
[[ $(status "$work/local" POST /auth/login "$(jq -n --arg p "$local_password" '{username: "e2e-local", password: $p}')") == 401 ]] ||
  fail "a linked local account logged in with its password"
api "$admin_cookies" GET "/audit-events?action=auth.login&outcome=denied&limit=10" |
  jq -e 'any(.items[]; .details.reason == "sso_account")' >/dev/null || fail "the refused password login of a linked account is not audited"
local_id=$(api "$admin_cookies" GET "/users?q=e2e-local" | jq -r '.items[] | select(.username == "e2e-local") | .id')
[[ $(status "$admin_cookies" POST "/users/$local_id/password" '{"password": "a-new-password-for-a-linked-account"}') == 409 ]] ||
  fail "an administrator set the password of a linked account"
# The break glass: an instance administrator with an identity keeps the password.
"${compose[@]}" exec -T triagex triagex user link-identity --username e2e-sso-admin --subject e2e-sso-admin-subject
rm -f "$admin_cookies"
admin_login | jq -e '.status == "authenticated"' >/dev/null || fail "the linked instance administrator cannot log in with the password"
"${compose[@]}" exec -T triagex triagex user unlink-identity --username e2e-sso-admin
# Unlinking restores the password login.
"${compose[@]}" exec -T triagex triagex user unlink-identity --username e2e-local
[[ $(status "$work/local" POST /auth/login "$(jq -n --arg p "$local_password" '{username: "e2e-local", password: $p}')") == 200 ]] ||
  fail "the password login does not work after unlinking"

log "OK: single sign-on checked against Keycloak"
