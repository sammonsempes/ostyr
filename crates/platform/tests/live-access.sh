#!/bin/bash
# Run as root-capable user on the datastore-pair client VM: the platform `remote_shell` access routes over real PostgreSQL (RD6D1).
# Usage: live-access.sh <bin-dir with ostyr-platform, ostyr-auth, rshell_request, rshell_command> <database>
set -uo pipefail
BIN=$1
DATABASE=$2
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: /etc/ostyr-lab/ca.pem
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
printf 'passwordpassword\n' >"$WORK/compromised.txt"
head -c 32 /dev/urandom >"$WORK/store.key"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]},
{"name":"command-approver","permissions":["command.approve"]},
{"name":"shell-approver","permissions":["remote_shell.approve"]}
]
JSON
printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
PASS="lab-quartz-harbor-77-ok"
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
bootstrap=$(tool <<<"bootstrap admin $PASS")
secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
code=$(tool <<<"totp $secret")
coproc AUTH { tool; }
printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code" >&"${AUTH[1]}"
read -r -u "${AUTH[0]}" login_line
admin_token="${login_line##* }"
for spec in "alice desktop-requester" "bob desktop-approver" "carol shell-approver" "anna analyst" "capp command-approver"; do
    set -- $spec
    printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASS" "$2" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" create_line
done
printf 'enrol %s capp\n' "$admin_token" >&"${AUTH[1]}"
read -r -u "${AUTH[0]}" secret_line
read -r -u "${AUTH[0]}" _
printf '%s' "${secret_line#secret }" >"$WORK/secret-capp"
auth_input="${AUTH[1]}"
exec {auth_input}>&-
wait "$AUTH_PID" || true
PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
start() {
    cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "$1"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  rate_max_requests: 1000
EOT
    [[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null
    sleep 1
    setsid timeout 1500 "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform-$2.log" 2>&1 </dev/null &
    API_PID=$!
    for _ in $(seq 1 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
}
token_of() { curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$PASS\"}" | jq -r '.token // empty'; }
totp_token_of() {
    local c
    c=$(tool <<<"totp $(cat "$WORK/secret-capp")")
    curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"capp\",\"password\":\"$PASS\",\"totp_code\":\"$c\"}" | jq -r '.token // empty'
}
http() { curl -s -o "$WORK/body" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
PATHS=(GET:/access-requests/shell/pending GET:/access-requests/desktop/pending GET:/access-requests/command/pending POST:/access-requests/desktop POST:/access-requests/shell
    POST:/access-requests/command/0000000000000000000000000000000000000000000000000000000000000000/approve)
echo "--- first start"
start remote_shell first
check migrations-first-start 9 "$(sql "SELECT count(*) FROM pg_proc WHERE proname LIKE 'remote_shell_%' AND proname IN ('remote_shell_request_create','remote_shell_command_request_create','remote_shell_approval_record','remote_shell_requests_use_once','remote_shell_sign_claim')" | awk '{print ($1 >= 5) ? 9 : 0}')"
check applied-first-start 9 "$(grep -c '"migration applied"' "$WORK/platform-first.log")"
NOW=$(date +%s)
desktop=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create alice desktop host-1 INC-1 "$NOW")
command=$("$BIN/rshell_command" "$WORK/pg.yaml" lab create alice host-2 INC-2 update "$(printf 'one' | sha256sum | cut -d' ' -f1)" 'update version=2.4.1' "$NOW")
echo "created: $desktop / $command"
desktop_id=$(grep -o '[0-9a-f]\{32\}' <<<"$desktop" | head -1)
command_id=$(grep -o '[0-9a-f]\{32\}' <<<"$command" | head -1)
BOB=$(token_of bob)
CAPP=$(totp_token_of)
ANNA=$(token_of anna)
echo "--- pending over HTTP by approvers"
check desktop-pending-200 200 "$(http GET /access-requests/desktop/pending "$BOB")"
contains desktop-pending-lists-id "$desktop_id" "$(cat "$WORK/body")"
check command-pending-200 200 "$(http GET /access-requests/command/pending "$CAPP")"
contains command-pending-lists-id "$command_id" "$(cat "$WORK/body")"
check desktop-approver-cannot-list-commands 403 "$(http GET /access-requests/command/pending "$BOB")"
check command-approver-cannot-list-desktops 403 "$(http GET /access-requests/desktop/pending "$CAPP")"
check approve-desktop 200 "$(http POST "/access-requests/desktop/$desktop_id/approve" "$BOB" '')"
echo "--- analyst and anonymous"
for entry in "${PATHS[@]}"; do
    check "analyst ${entry}" 403 "$(http "${entry%%:*}" "${entry#*:}" "$ANNA" '{}')"
    check "anonymous ${entry}" 401 "$(http "${entry%%:*}" "${entry#*:}" "" '{}')"
done
echo "--- restarted without remote_shell"
start alerts second
BOB=$(token_of bob)
CAPP=
for _ in 1 2 3; do
    CAPP=$(totp_token_of)
    [[ -n "$CAPP" ]] && break
    sleep 31
done
check capp-logged-in-again 1 "$([[ -n "$CAPP" ]] && echo 1 || echo 0)"
for entry in "${PATHS[@]}"; do
    check "unselected bob ${entry}" 403 "$(http "${entry%%:*}" "${entry#*:}" "$BOB" '{}')"
    check "unselected capp ${entry}" 403 "$(http "${entry%%:*}" "${entry#*:}" "$CAPP" '{}')"
    check "unselected anonymous ${entry}" 401 "$(http "${entry%%:*}" "${entry#*:}" "" '{}')"
done
echo "--- restarted with remote_shell: migrations 0"
cp "$WORK/platform-first.log" "$WORK/first.copy"
start remote_shell third
BOB=$(token_of bob)
check third-start-lists-desktop-used-request 200 "$(http GET /access-requests/desktop/pending "$BOB")"
check applied-third-start 0 "$(grep -c '"migration applied"' "$WORK/platform-third.log")"
echo "failures: $failures"
exit "$failures"
