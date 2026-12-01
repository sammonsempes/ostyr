#!/usr/bin/env bash
# Usage: web-proof.sh <ca-file>   (as root in the compose directory inside the lab VM, after zitadel-users.sh made the test users)
# Fetches the sign-in page of the web service over TLS, signs in as lab-web (an analyst; the web service forwards the password and the TOTP code to Zitadel through core-api)
# with the right password and lists the alerts through the UI, then, in the next TOTP step so that the code is fresh and only the password is wrong, with a wrong password. Prints "name value" lines.
set -euo pipefail
umask 077

readonly CA_FILE="${1:?usage: web-proof.sh <ca-file>}"
readonly BASE=https://localhost:9443
readonly USER_NAME=lab-web
readonly PLAIN_TIMEOUT_SECONDS=5
readonly TOTP_STEP_SECONDS=30
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

fresh_csrf() {
    local jar="$1" page
    page="$(curl --silent --fail --cacert "$CA_FILE" --cookie-jar "$jar" "$BASE/login")"
    printf '%s' "$page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p'
}

sign_in_status() {
    local jar="$1" csrf="$2" password_file="$3"
    curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" --cookie-jar "$jar" \
        --data-urlencode "csrf=$csrf" --data-urlencode "username=$USER_NAME" --data-urlencode "password@$password_file" --data-urlencode "totp_code@$scratch/code" "$BASE/login"
}

printf '%s' "$(lab_user_field "$USER_NAME" 2)" >"$scratch/password"
printf 'wrong-%s' "$(cat "$scratch/password")" >"$scratch/wrong_password"
printf '%s' "$(lab_totp_code "$USER_NAME")" >"$scratch/code"
printf 'login_page %s\n' "$(curl --silent --fail --cacert "$CA_FILE" "$BASE/login" | grep -c 'action="/login"')"
jar="$scratch/jar"
printf 'login_status %s\n' "$(sign_in_status "$jar" "$(fresh_csrf "$jar")" "$scratch/password")"
printf 'alerts_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" "$BASE/alerts")"
sleep "$((TOTP_STEP_SECONDS - $(date +%s) % TOTP_STEP_SECONDS + 1))"
printf '%s' "$(lab_totp_code "$USER_NAME")" >"$scratch/code"
wrong_jar="$scratch/wrong_jar"
printf 'wrong_password_status %s\n' "$(sign_in_status "$wrong_jar" "$(fresh_csrf "$wrong_jar")" "$scratch/wrong_password")"
printf 'plain_http_status %s\n' "$(curl --silent --output /dev/null --write-out '%{http_code}' --max-time "$PLAIN_TIMEOUT_SECONDS" http://localhost:9443/login || true)"
