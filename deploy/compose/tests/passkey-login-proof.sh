#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/passkey-login-proof.sh <ca-file> [unknown] < admin-enrolment-link   (run by compose-lab.sh inside the VM, after lab-enrol.sh)
# Redeems the administrator's single-use link from install.sh (read from standard input, never a file or an argument) with a software authenticator, signs the administrator in
# through the web service on 9443 and lists /alerts with the session cookie, proves the three password refusals (Zitadel session check, core-api /auth/login, web POST /login),
# and compares an unknown user, an inactive user and a passkey-less human with the administrator: the start replies carry the same key set and lengths, and the finish with a
# wrong key is byte-identical, while the platform log holds no decoy warning. With "unknown" it makes one unknown-user start and finish and prints only the warning count.
# Prints "name value" lines. Every request goes through curl --resolve lab.example, the public name.
set -uo pipefail
umask 077

readonly CA_FILE="${1:?usage: passkey-login-proof.sh <ca-file> [unknown]}"
readonly MODE="${2:-full}"
readonly HOST=lab.example
readonly API="https://$HOST:8443"
readonly WEB="https://$HOST:9443"
readonly ADMIN=admin
readonly WARNING='zitadel passkey decoy user has no usable passkey'
readonly RATE_PAUSE_SECONDS=61
readonly WRONG_PASSWORD='Aa1!wrong-password-never-set'
readonly UNKNOWN_USER=nobody-here
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"
work="$(mktemp -d "$PWD/.passkey-login-proof.XXXXXX")"
readonly work
trap 'rm -rf "$work"' EXIT

curl_resolved() {
    curl --noproxy '*' --silent --cacert "$CA_FILE" --resolve "$HOST:8443:127.0.0.1" --resolve "$HOST:9443:127.0.0.1" "$@"
}

decoy_warnings() {
    docker compose --profile passkey logs platform 2>&1 | grep -cF -e "$WARNING"
}

start_for() {
    printf '{"username":"%s"}' "$1" >"$work/start-body"
    curl_resolved --output "$2" --write-out '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$work/start-body" "$API/auth/passkey/start"
}

wrong_finish_for() {
    local started="$work/started-$1"
    start_for "$1" "$started" >/dev/null
    python3 -I "$LAB_TESTS_DIR/lab-passkey.py" sign-wrong "$LAB_KEYS_DIR/$ADMIN.json" "$LAB_ORIGIN" <"$started" >"$work/finish-$1"
    curl_resolved --output "$work/finished-$1" --write-out '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$work/finish-$1" "$API/auth/passkey/finish"
}

if [[ "$MODE" == unknown ]]; then
    wrong_finish_for "$UNKNOWN_USER" >/dev/null
    printf 'decoy_warnings %s\n' "$(decoy_warnings)"
    exit 0
fi

sleep "$RATE_PAUSE_SECONDS"
install -d -m 0700 "$LAB_KEYS_DIR"
printf 'admin_enrol %s\n' "$(python3 -I "$LAB_TESTS_DIR/lab-passkey.py" enrol "$HOST" 127.0.0.1 "$CA_FILE" "$LAB_KEYS_DIR/$ADMIN.json")"

jar="$work/jar"
page="$(curl_resolved --fail --cookie-jar "$jar" "$WEB/login")"
csrf="$(printf '%s' "$page" | sed -n 's/.*data-csrf="\([^"]*\)".*/\1/p' | head -n 1)"
printf 'X-CSRF-Token: %s\n' "$csrf" >"$work/csrf-header"
web_post() {
    curl_resolved --output "$2" --write-out '%{http_code}' --cookie "$jar" --cookie-jar "$jar" -H "@$work/csrf-header" -H 'Content-Type: application/json' --data-binary "@$1" "$WEB$3"
}
printf '{"username":"%s"}' "$ADMIN" >"$work/web-start-body"
web_post "$work/web-start-body" "$work/web-started" /login/passkey/start >/dev/null
lab_signed_finish "$ADMIN" "$work/web-started" "$work/web-finish"
printf 'admin_web_login %s\n' "$(web_post "$work/web-finish" "$work/web-finished" /login/passkey/finish)"
printf 'admin_alerts_status %s\n' "$(curl_resolved --output /dev/null --write-out '%{http_code}' --cookie "$jar" "$WEB/alerts")"

zitadel_address="$(docker inspect -f '{{(index .NetworkSettings.Networks "ostyr_zitadel_net").IPAddress}}' "$(docker compose --profile passkey ps -q zitadel)")"
{
    printf 'Authorization: Bearer '
    cat secrets/zitadel-passkey/enrol-client.pat
    printf '\n'
} >"$work/enrol-header"
{
    printf 'Authorization: Bearer '
    cat secrets/zitadel-out/login-client.pat
    printf '\n'
} >"$work/login-header"
zitadel_post() {
    curl --noproxy '*' --silent --cacert "$CA_FILE" --resolve "zitadel:8080:$zitadel_address" -H "@$2" -H 'Content-Type: application/json' --data "$3" "https://zitadel:8080$1"
}
login_name_of() {
    zitadel_post /v2/users "$work/enrol-header" '{"queries":[{"userNameQuery":{"userName":"'"$1"'","method":"TEXT_QUERY_METHOD_EQUALS"}}]}' | jq -r '.result[0].preferredLoginName'
}
password_check_code() {
    local login_name status
    login_name="$(login_name_of "$1")"
    status="$(curl --noproxy '*' --silent --output "$work/password-reply" --write-out '%{http_code}' --cacert "$CA_FILE" --resolve "zitadel:8080:$zitadel_address" -H "@$work/login-header" \
        -H 'Content-Type: application/json' --data '{"checks":{"user":{"loginName":"'"$login_name"'"},"password":{"password":"'"$WRONG_PASSWORD"'"}},"lifetime":"60s"}' https://zitadel:8080/v2/sessions)"
    printf '%s %s' "$status" "$(jq -r '.message // ""' "$work/password-reply" | sed -nE 's/.*\((COMMAND-[A-Za-z0-9]+)\).*/\1/p')"
}
printf 'zitadel_password_admin %s\n' "$(password_check_code "$ADMIN")"
printf 'zitadel_password_user %s\n' "$(password_check_code lab-analyst)"

printf '{"username":"%s","password":"%s"}' "$ADMIN" "$WRONG_PASSWORD" >"$work/login-body"
printf 'api_password_login %s\n' "$(curl_resolved --output /dev/null --write-out '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$work/login-body" "$API/auth/login")"
printf 'api_password_audited %s\n' "$(docker run --rm -v ostyr_state:/s:ro ostyr-zitadel-init:local grep -c password_disabled /s/audit.log </dev/null)"
printf 'web_password_post %s\n' "$(curl_resolved --output /dev/null --write-out '%{http_code}' --cookie "$jar" --data-urlencode "csrf=$csrf" --data-urlencode "username=$ADMIN" \
    --data-urlencode "password=$WRONG_PASSWORD" "$WEB/login")"

shape_of() {
    jq -c '[(keys), (.challenge_id | length), (.options | keys), (.options.publicKey | keys), (.options.publicKey.challenge | length), .options.publicKey.rpId, .options.publicKey.timeout,
        .options.publicKey.userVerification]' "$1"
}
status_of_admin="$(wrong_finish_for "$ADMIN")"
for name in "$UNKNOWN_USER" lab-inactive lab-nopasskey; do
    finish_status="$(wrong_finish_for "$name")"
    printf 'start_shape_%s %s\n' "$name" "$([[ "$(shape_of "$work/started-$name")" == "$(shape_of "$work/started-$ADMIN")" ]] && echo same || echo different)"
    printf 'finish_%s %s\n' "$name" "$([[ "$finish_status" == "$status_of_admin" ]] && cmp -s "$work/finished-$name" "$work/finished-$ADMIN" && echo identical || echo different)"
done
printf 'admin_wrong_key_finish %s\n' "$status_of_admin"
printf 'decoy_warnings %s\n' "$(decoy_warnings)"
