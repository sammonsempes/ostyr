#!/bin/bash -p
# Usage: install-proof.sh <public-host>   (as root in the compose directory, after install.sh, inside the lab VM)
# Signs in to the web service like a browser would (login page, CSRF token, password and TOTP code from secrets/admin-credentials; Zitadel checks both), lists the alerts
# through the UI, reads back the tenant organisation's lockout and password policies through the machine key, and checks that the passphrase and the TOTP secret are in
# no container's inspect output and no container log. Prints "name value" lines.
set -euo pipefail
if [ "${OSTYR_PROOF_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_PROOF_CLEAN=1 /bin/bash -p "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/${BASH_SOURCE[0]##*/}" "$@"
fi
PATH=/usr/bin:/bin

readonly PUBLIC_HOST="${1:?usage: install-proof.sh <public-host>}"
readonly CREDENTIALS=secrets/admin-credentials
readonly CA_FILE=secrets/ca.crt
readonly BASE="https://$PUBLIC_HOST:9443"
readonly TESTS_DIR="${BASH_SOURCE[0]%/*}"
readonly CONTAINER_LOGS=/var/lib/docker/containers
readonly EXPECTED_LOGIN_STATUS=303
readonly EXPECTED_ALERTS_STATUS=200
readonly EXPECTED_WRONG_STATUS=401
readonly EXPECTED_LOCKOUT='lockout 0/0'
readonly EXPECTED_COMPLEXITY='complexity 8 true true true true'
readonly ADMIN_SERVICE=zitadeladmin
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
scratch="$(mktemp -d)"
jar="$scratch/jar"
trap 'rm -rf "$scratch"' EXIT

passphrase="$(sed -n 's/^passphrase: //p' "$CREDENTIALS")"
secret="$(sed -n 's/^secret //p' "$CREDENTIALS")"
[ -n "$passphrase" ] && [ -n "$secret" ] || { echo "install-proof: the credentials file holds no passphrase or no secret" >&2; exit 1; }
printf 'credentials_mode %s\n' "$(stat -c %u:%a "$CREDENTIALS")"
printf '%s\n' "$secret" >"$scratch/secret_pattern"
code="$(python3 -I "$TESTS_DIR/totp-code.py" "$scratch/secret_pattern")"
[ -n "$code" ] || { echo "install-proof: no TOTP code was computed" >&2; exit 1; }
printf '%s\n' "$passphrase" >"$scratch/password_pattern"
printf '%s' "$passphrase" >"$scratch/password"
printf 'wrong-%s' "$passphrase" >"$scratch/wrong_password"
printf '%s' "$code" >"$scratch/totp_code"
page="$(curl -q --noproxy '*' --silent --fail --cacert "$CA_FILE" --cookie-jar "$jar" "$BASE/login")"
csrf="$(printf '%s' "$page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p')"
[ -n "$csrf" ] || { echo "install-proof: no CSRF token on the login page" >&2; exit 1; }
printf 'login_page %s\n' "$(printf '%s' "$page" | grep -c 'action="/login"')"
status="$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" --cookie-jar "$jar" \
    --data-urlencode "csrf=$csrf" --data-urlencode username=admin --data-urlencode "password@$scratch/password" --data-urlencode "totp_code@$scratch/totp_code" "$BASE/login")"
printf 'login_status %s\n' "$status"
alerts_status="$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" "$BASE/alerts")"
printf 'alerts_status %s\n' "$alerts_status"
[ "$status" = "$EXPECTED_LOGIN_STATUS" ] || { echo "install-proof: FAIL the good login gave $status, expected $EXPECTED_LOGIN_STATUS" >&2; exit 1; }
[ "$alerts_status" = "$EXPECTED_ALERTS_STATUS" ] || { echo "install-proof: FAIL alerts gave $alerts_status, expected $EXPECTED_ALERTS_STATUS" >&2; exit 1; }
wrong_jar="$scratch/wrong_jar"
wrong_page="$(curl -q --noproxy '*' --silent --fail --cacert "$CA_FILE" --cookie-jar "$wrong_jar" "$BASE/login")"
wrong_csrf="$(printf '%s' "$wrong_page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p')"
[ -n "$wrong_csrf" ] || { echo "install-proof: no CSRF token on the second login page" >&2; exit 1; }
wrong_status="$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$wrong_jar" --cookie-jar "$wrong_jar" \
    --data-urlencode "csrf=$wrong_csrf" --data-urlencode username=admin --data-urlencode "password@$scratch/wrong_password" --data-urlencode "totp_code@$scratch/totp_code" "$BASE/login")"
printf 'wrong_password_status %s\n' "$wrong_status"
[ "$wrong_status" = "$EXPECTED_WRONG_STATUS" ] || { echo "install-proof: FAIL the wrong passphrase gave $wrong_status, expected $EXPECTED_WRONG_STATUS" >&2; exit 1; }
log_files_holding() {
    local status=0 files
    files="$(grep -rlF -f "$1" "$CONTAINER_LOGS")" || status=$?
    [ "$status" -le 1 ] || { echo "install-proof: FAIL the container log scan failed with status $status" >&2; exit 1; }
    printf '%s' "$files" | grep -c . || true
}

mapfile -t containers < <(docker ps -aq)
inspect="$(docker inspect "${containers[@]}")"
printf 'ostyr-platform' >"$scratch/control_pattern"
inspect_control="$(grep -cF -f "$scratch/control_pattern" <<<"$inspect" || true)"
passphrase_in_inspect="$(grep -cF -f "$scratch/password_pattern" <<<"$inspect" || true)"
secret_in_inspect="$(grep -cF -f "$scratch/secret_pattern" <<<"$inspect" || true)"
log_files="$(find "$CONTAINER_LOGS" -type f | wc -l)"
passphrase_in_logs="$(log_files_holding "$scratch/password_pattern")"
secret_in_logs="$(log_files_holding "$scratch/secret_pattern")"
printf 'inspect_control %s\n' "$inspect_control"
printf 'passphrase_in_inspect %s\n' "$passphrase_in_inspect"
printf 'totp_secret_in_inspect %s\n' "$secret_in_inspect"
printf 'container_log_files %s\n' "$log_files"
printf 'passphrase_in_container_logs %s\n' "$passphrase_in_logs"
printf 'totp_secret_in_container_logs %s\n' "$secret_in_logs"
policy="$(docker compose run --rm -T --no-deps "$ADMIN_SERVICE" /bin/sh "$ADMIN_SCRIPT" policies </dev/null)"
printf '%s\n' "$policy" | sed 's/^/policy_/'
[ "$inspect_control" -gt 0 ] || { echo "install-proof: FAIL the inspect scan found no known text, so it cannot see a leak" >&2; exit 1; }
[ "$passphrase_in_inspect" = 0 ] || { echo "install-proof: FAIL the passphrase is in docker inspect" >&2; exit 1; }
[ "$secret_in_inspect" = 0 ] || { echo "install-proof: FAIL the TOTP secret is in docker inspect" >&2; exit 1; }
[ "$log_files" -gt 0 ] || { echo "install-proof: FAIL no container log file was scanned" >&2; exit 1; }
[ "$passphrase_in_logs" = 0 ] || { echo "install-proof: FAIL the passphrase is in a container log" >&2; exit 1; }
[ "$secret_in_logs" = 0 ] || { echo "install-proof: FAIL the TOTP secret is in a container log" >&2; exit 1; }
grep -qxF "$EXPECTED_LOCKOUT" <<<"$policy" || { echo "install-proof: FAIL the lockout policy is not $EXPECTED_LOCKOUT" >&2; exit 1; }
grep -qxF "$EXPECTED_COMPLEXITY" <<<"$policy" || { echo "install-proof: FAIL the password complexity policy is not $EXPECTED_COMPLEXITY" >&2; exit 1; }
