#!/usr/bin/env bash
# Usage (on the client VM, copied by v0-flow.sh next to ca.crt, softauth.py and lab-passkey.py in one directory):
#   v0-web-client.sh <dir> enrol <server-ip>     < enrolment link   redeems the administrator's single-use link with a software passkey (key file in <dir>)
#   v0-web-client.sh <dir> login <server-ip>                        signs in through /login/passkey/start and /finish, cookie jar in <dir>
#   v0-web-client.sh <dir> get <path>                               prints the status line, then the body, of one page with the session cookie
#   v0-web-client.sh <dir> anonymous <path>                         prints the status of one page with no cookie
#   v0-web-client.sh <dir> find-event <process> <from-ms> <to-ms>   walks /events newest-first inside [from-ms - 5 s, to-ms + 5 s] until the process row
#   v0-web-client.sh <dir> triage <alert-id> <status>               posts the triage form of one alert with the page's own CSRF token and prints the status and the Location
# The link reaches python on standard input only, the signed assertions go through files, nothing secret is in an argument.
set -euo pipefail
umask 077

readonly WORK_DIR="${1:?usage: v0-web-client.sh <dir> <command> ...}"
readonly COMMAND="${2:?usage: v0-web-client.sh <dir> <command> ...}"
readonly HOST=ostyr.lab
readonly WEB_PORT=9443
readonly WEB="https://$HOST:$WEB_PORT"
readonly ORIGIN="https://$HOST:$WEB_PORT"
readonly CA_FILE="$WORK_DIR/ca.crt"
readonly KEY_FILE="$WORK_DIR/admin.json"
readonly JAR="$WORK_DIR/jar"
readonly ID_PATTERN='^[A-Za-z0-9_-]{1,64}$'
readonly EVENT_MARGIN_MS=5000
readonly EVENT_PAGES_CAP=1000
readonly MS_PATTERN='^[0-9]{13}$'
readonly PAGE_PAUSE_SECONDS=3
readonly LIMIT_PAUSE_SECONDS=45
readonly STATUS_PATTERN='^(acknowledged|closed|false_positive)$'

web_curl() {
    curl --noproxy '*' --silent --max-time 30 --cacert "$CA_FILE" --resolve "$HOST:$WEB_PORT:$SERVER_IP" "$@"
}

csrf_of_page() {
    sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p;s/.*data-csrf="\([^"]*\)".*/\1/p' | head -n 1
}

SERVER_IP="${3:-}"

case "$COMMAND" in
enrol)
    python3 -I "$WORK_DIR/lab-passkey.py" enrol "$HOST" "$SERVER_IP" "$CA_FILE" "$KEY_FILE"
    ;;
login)
    rm -f "$JAR"
    page="$(web_curl --fail --cookie-jar "$JAR" "$WEB/login")"
    csrf="$(printf '%s' "$page" | csrf_of_page)"
    [[ -n "$csrf" ]] || { echo "v0-web-client: the sign-in page holds no CSRF token" >&2; exit 1; }
    printf 'X-CSRF-Token: %s\n' "$csrf" >"$WORK_DIR/csrf-header"
    printf '{"username":"admin"}' >"$WORK_DIR/start-body"
    web_curl --fail --cookie "$JAR" --cookie-jar "$JAR" -H "@$WORK_DIR/csrf-header" -H 'Content-Type: application/json' --data-binary "@$WORK_DIR/start-body" \
        "$WEB/login/passkey/start" >"$WORK_DIR/started"
    python3 -I "$WORK_DIR/lab-passkey.py" sign "$KEY_FILE" "$ORIGIN" <"$WORK_DIR/started" >"$WORK_DIR/finish-body"
    status="$(web_curl --output "$WORK_DIR/finished" --write-out '%{http_code}' --cookie "$JAR" --cookie-jar "$JAR" -H "@$WORK_DIR/csrf-header" \
        -H 'Content-Type: application/json' --data-binary "@$WORK_DIR/finish-body" "$WEB/login/passkey/finish")"
    printf 'login_status %s\n' "$status"
    ;;
get)
    SERVER_IP="$(getent hosts "$HOST" | awk '{print $1}' | head -n 1)"
    web_curl --write-out '\nstatus %{http_code}\n' --cookie "$JAR" "$WEB${3:?usage: get <path>}"
    ;;
anonymous)
    SERVER_IP="$(getent hosts "$HOST" | awk '{print $1}' | head -n 1)"
    web_curl --output /dev/null --write-out '%{http_code} %{redirect_url}\n' "$WEB${3:?usage: anonymous <path>}"
    ;;
find-event)
    SERVER_IP="$(getent hosts "$HOST" | awk '{print $1}' | head -n 1)"
    process_name="${3:?usage: find-event <process name> <from-ms> <to-ms>}"
    from_ms="${4:?usage: find-event <process name> <from-ms> <to-ms>}"
    to_ms="${5:?usage: find-event <process name> <from-ms> <to-ms>}"
    [[ "$process_name" =~ ^[a-z][a-z-]{0,14}$ && "$from_ms" =~ $MS_PATTERN && "$to_ms" =~ $MS_PATTERN ]] || { echo "v0-web-client: bad find-event argument" >&2; exit 1; }
    row_pattern="<tr>(<td>[^<]*</td>){6}<td>ostyr\.exec</td>(<td>[^<]*</td>){4}<td>$process_name</td></tr>"
    cursor_pattern='name="cursor" value="([0-9.]+)"'
    cursor="$((from_ms - EVENT_MARGIN_MS)).$((to_ms + EVENT_MARGIN_MS)).0"
    row=""
    pages=0
    while [[ -z "$row" && -n "$cursor" && "$pages" -lt "$EVENT_PAGES_CAP" ]]; do
        status="$(web_curl --output "$WORK_DIR/events-page" --write-out '%{http_code}' --get --cookie "$JAR" --data-urlencode "cursor=$cursor" "$WEB/events")"
        if [[ "$status" != 200 ]]; then
            printf 'find-event: the page answered %s, waiting\n' "$status" >&2
            sleep "$LIMIT_PAUSE_SECONDS"
            exit 1
        fi
        page="$(<"$WORK_DIR/events-page")"
        sleep "$PAGE_PAUSE_SECONDS"
        [[ ! "$page" =~ $row_pattern ]] || row="${BASH_REMATCH[0]}"
        cursor=""
        [[ ! "$page" =~ $cursor_pattern ]] || cursor="${BASH_REMATCH[1]}"
        pages=$((pages + 1))
    done
    printf '%s\n' "$row"
    [[ -n "$row" ]]
    ;;
triage)
    SERVER_IP="$(getent hosts "$HOST" | awk '{print $1}' | head -n 1)"
    alert_id="${3:?usage: triage <alert-id> <status>}"
    triage_status="${4:?usage: triage <alert-id> <status>}"
    [[ "$alert_id" =~ $ID_PATTERN && "$triage_status" =~ $STATUS_PATTERN ]] || { echo "v0-web-client: bad alert id or status" >&2; exit 1; }
    page="$(web_curl --fail --cookie "$JAR" "$WEB/alerts/$alert_id")"
    csrf="$(printf '%s' "$page" | csrf_of_page)"
    version="$(printf '%s' "$page" | sed -n 's/.*name="version" value="\([0-9]*\)".*/\1/p' | head -n 1)"
    [[ -n "$csrf" ]] || { echo "v0-web-client: the alert page holds no CSRF token" >&2; exit 1; }
    version_option=()
    [[ -z "$version" ]] || version_option=(--data-urlencode "version=$version")
    web_curl --output /dev/null --write-out 'triage_status %{http_code}\ntriage_location %header{location}\n' --cookie "$JAR" --data-urlencode "csrf=$csrf" "${version_option[@]}" \
        --data-urlencode "status=$triage_status" --data-urlencode 'note=V0 flow proof' "$WEB/alerts/$alert_id/triage"
    ;;
*)
    echo "v0-web-client: unknown command" >&2
    exit 2
    ;;
esac
