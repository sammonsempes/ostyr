#!/usr/bin/env bash
# Usage: web-proof.sh <ca-file>   (as root in the compose directory inside the lab VM, after lab-enrol.sh enrolled the test users)
# Fetches the passkey sign-in page of the web service over TLS, signs in as lab-web (an analyst) through /login/passkey/start and /finish with the CSRF header and lists the
# alerts through the UI, then answers a second start with a key that is not lab-web's, and posts a password form. Prints "name value" lines.
set -euo pipefail
umask 077

readonly CA_FILE="${1:?usage: web-proof.sh <ca-file>}"
readonly BASE="${PROOF_BASE:-https://localhost:19443}"
readonly USER_NAME=lab-web
readonly PLAIN_TIMEOUT_SECONDS=5
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

fresh_csrf() {
    local jar="$1" page
    page="$(curl --silent --fail --cacert "$CA_FILE" --cookie-jar "$jar" "$BASE/login")"
    printf '%s' "$page" | sed -n 's/.*data-csrf="\([^"]*\)".*/\1/p' | head -n 1
}

post_json() {
    local jar="$1" csrf="$2" path="$3" body="$4" output="$5"
    printf 'X-CSRF-Token: %s\n' "$csrf" >"$scratch/csrf-header"
    curl --silent --output "$output" --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" --cookie-jar "$jar" -H "@$scratch/csrf-header" \
        -H 'Content-Type: application/json' --data-binary "@$body" "$BASE$path"
}

sign_in_status() {
    local jar="$1" mode="${2:-}" csrf
    csrf="$(fresh_csrf "$jar")"
    printf '{"username":"%s"}' "$USER_NAME" >"$scratch/start-body"
    post_json "$jar" "$csrf" /login/passkey/start "$scratch/start-body" "$scratch/started" >/dev/null
    lab_signed_finish "$USER_NAME" "$scratch/started" "$scratch/finish-body" "$mode"
    post_json "$jar" "$csrf" /login/passkey/finish "$scratch/finish-body" "$scratch/finished"
}

printf 'login_page %s\n' "$(curl --silent --fail --cacert "$CA_FILE" "$BASE/login" | grep -c 'id="passkey-form"')"
jar="$scratch/jar"
printf 'login_status %s\n' "$(sign_in_status "$jar")"
printf 'alerts_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" "$BASE/alerts")"
printf 'events_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" "$BASE/events")"
printf 'wrong_key_status %s\n' "$(sign_in_status "$scratch/wrong_jar" wrong)"
printf 'password_post_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie-jar "$scratch/form_jar" \
    --data-urlencode "csrf=x" --data-urlencode "username=$USER_NAME" --data-urlencode "password=Aa1!not-a-password" "$BASE/login")"
printf 'plain_http_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time "$PLAIN_TIMEOUT_SECONDS" "http://${BASE#https://}/login" || true)"
