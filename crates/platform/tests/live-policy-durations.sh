#!/bin/bash
# Run on the datastore-pair client VM: a duration changed alone in the desktop or the command policy file, over real PostgreSQL and NATS (RDPR1).
# The passkey proofs are seeded 5 s old through the example rd_serve, which serves the platform in its own process; it is started once and never again.
# The database is empty and belongs to the user of datastore.env (`createdb -O` on the datastore VM), one for each run.
# Usage: live-policy-durations.sh <bin-dir with rd_serve and ostyr-auth> <database> <nats-password-file> before|after
# `before` shows the fault on a platform older than RDPR1; `after` runs the proof and the attacks (about 18 minutes: it waits for a request to die).
set -uo pipefail
BIN=$1
DATABASE=$2
NATS_PASSWORD=$(cat "$3")
PHASE=$4
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
umask 077
CA=/etc/ostyr-lab/ca.pem
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$NATS_PASSWORD" >"$WORK/nats.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $CA
EOT
cat >"$WORK/nats.yaml" <<EOT
url: tls://$DATASTORE_DOMAIN:$NATS_PORT
tls_first: true
ca_file: $CA
user: admin
password_file: $WORK/nats.password
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=$CA
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
export NATS_PASSWORD
N() { nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$CA" --user admin "$@"; }
N stream rm orders -f >/dev/null 2>&1
N stream add orders --subjects 'orders.>' --storage file --retention limits --max-msgs-per-subject 64 --discard old --defaults >/dev/null 2>&1
stream_count() { N stream info orders --json | jq -r '.state.messages'; }
check stream-empty 0 "$(stream_count)"
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
for role in routine desktop policy relay; do seed >"$WORK/$role.seed"; done
key() { printf '  - id: %s-1\n    class: %s\n    public_key: %s\n    not_before: 0\n    not_after: 4000000000\n' "$1" "$2" "$(pub "$(cat "$WORK/$1.seed")")"; }
{
    echo keys:
    key routine routine
    echo '    actions: [ping, collect_status]'
    key desktop sensitive
    echo '    actions: [open_desktop]'
    key policy sensitive
    echo '    actions: [change_policy]'
} >"$WORK/keys.yaml"
{
    echo keys:
    key relay relay
} >"$WORK/relay-keys.yaml"
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/ca.key"
openssl req -x509 -new -key "$WORK/ca.key" -days 2 -subj /CN=agent-ca -out "$WORK/agent-ca.pem" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
printf 'revoked_serials: []\n' >"$WORK/revoked.yaml"
{
    printf 'tenant: lab\nagents:\n'
    for i in 1 2 3 4 5 6; do printf '  - agent_id: agent%s\n    asset: host-%s\n    criticality: critical\n' "$i" "$i"; done
} >"$WORK/agents.yaml"
{
    printf 'tenant: lab\nentries:\n'
    for i in 1 2 3 4 5 6; do printf '  - asset: host-%s\n    agent_id: agent%s\n    peer: peernum0%s\n    consent: required\n' "$i" "$i" "$i"; done
} >"$WORK/peers.yaml"
mkdir "$WORK/policies"
printf 'settings:\n  poll_seconds: 90\n' >"$WORK/policies/web-1.yaml"
DESKTOP=$WORK/desktop-policy.yaml
COMMANDS=$WORK/command-policy.yaml
printf 'dual_approval_from: critical\n' >"$DESKTOP"
printf 'dual_approval_from: critical\n' >"$COMMANDS"
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"desktop-requester","permissions":["remote_desktop.open"]},
{"name":"desktop-approver","permissions":["remote_desktop.approve"]},
{"name":"command-requester","permissions":["command.change_policy"]},
{"name":"command-approver","permissions":["command.approve"]}
]
JSON
printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
PASS="lab-quartz-harbor-77-ok"
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
bootstrap=$(tool <<<"bootstrap admin $PASS")
code=$(tool <<<"totp $(awk '$1 == "secret" {print $2}' <<<"$bootstrap")")
coproc AUTH { tool; }
printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code" >&"${AUTH[1]}"
read -r -u "${AUTH[0]}" login_line
admin_token="${login_line##* }"
for spec in "alice desktop-requester" "carol desktop-requester" "erin desktop-requester" "bob desktop-approver" "cora command-requester" "capp command-approver"; do
    set -- $spec
    printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASS" "$2" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" _
    printf 'enrol %s %s\n' "$admin_token" "$1" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" secret_line
    read -r -u "${AUTH[0]}" _
    printf '%s' "${secret_line#secret }" >"$WORK/secret-$1"
done
auth_input="${AUTH[1]}"
exec {auth_input}>&-
wait "$AUTH_PID" || true
PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "remote_shell, commands, remote_desktop"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  rate_max_requests: 1000
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.policy_seed_file: $WORK/policy.seed
  commands.policy_key_id: policy-1
  commands.policies_dir: $WORK/policies
  commands.approval_policy_file: $COMMANDS
  commands.agent_map_file: $WORK/agents.yaml
  commands.desktop_seed_file: $WORK/desktop.seed
  commands.desktop_key_id: desktop-1
  remote_desktop.peer_map_file: $WORK/peers.yaml
  remote_desktop.policy_file: $DESKTOP
  remote_desktop.agents_file: $WORK/agents.yaml
  remote_desktop.agent_ca_file: $WORK/agent-ca.pem
  remote_desktop.revocation_file: $WORK/revoked.yaml
  remote_desktop.relay_seed_file: $WORK/relay.seed
  remote_desktop.relay_key_id: relay-1
  remote_desktop.relay_keys_file: $WORK/relay-keys.yaml
EOT
mkfifo "$WORK/feed"
exec {FEED}<>"$WORK/feed"
timeout 1h "$BIN/rd_serve" "$WORK/module.yaml" <"$WORK/feed" >"$WORK/platform.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
platform_pid() { tr -d ' ' <"/proc/$API_PID/task/$API_PID/children"; }
FIRST_PID=$(platform_pid)
echo "INFO platform pid $FIRST_PID"
check platform-runs rd_serve "$(cat "/proc/$FIRST_PID/comm")"
login_of() {
    curl -s -X POST "$U/auth/login" -H 'content-type: application/json' \
        -d "{\"username\":\"$1\",\"password\":\"$PASS\",\"totp_code\":\"$(tool <<<"totp $(cat "$WORK/secret-$1")")\"}" | jq -r '.token // empty'
}
declare -A TOKEN
for user in alice carol erin bob cora capp; do TOKEN[$user]=$(login_of "$user"); done
check logins 6 "$(for user in "${!TOKEN[@]}"; do [[ -n "${TOKEN[$user]}" ]] && echo x; done | wc -l)"
post() { curl -s -m 30 -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer ${TOKEN[$1]}" -H 'content-type: application/json' -d "$3" "$U$2"; }
answer_of() { jq -r '.error.code // .state // "ok"' "$WORK/body"; }
# prove <user> <request>: a passkey proof 5 s old; a proof older than its request is refused, so the request ages first.
prove() {
    printf 'proof lab %s %s\n' "$1" "$2" >&"$FEED"
    for _ in $(seq 1 100); do grep -q "^seeded lab $1 $2\$" "$WORK/platform.log" && break; sleep 0.1; done
    grep -q "^seeded lab $1 $2\$" "$WORK/platform.log" || { echo "FAIL proof $1 $2 not seeded"; failures=$((failures + 1)); }
}
# desktop_request <user> <host>: requested by the user and approved by bob; the id is in ID.
desktop_request() {
    check "request-desktop-$2" 201 "$(post "$1" /access-requests/desktop "{\"asset\":\"$2\",\"ticket\":\"INC-1\"}")"
    ID=$(jq -r '.request_id' "$WORK/body")
    check "approve-desktop-$2" 200 "$(post bob "/access-requests/desktop/$ID/approve" '')"
}
command_request() {
    check "request-command-$1" 201 "$(post cora /commands/change_policy/requests "{\"agent\":\"$1\",\"version\":3,\"policy_name\":\"web-1\",\"ticket\":\"CHG-9\"}")"
    ID=$(jq -r '.request_id' "$WORK/body")
    check "approve-command-$1" 200 "$(post capp "/access-requests/command/$ID/approve" '')"
}
open() { printf '%s %s' "$(post "$1" /remote-desktop/sessions "{\"request_id\":\"$2\"}")" "$(answer_of)"; }
order() { printf '%s %s' "$(post cora /commands/change_policy "{\"agent\":\"$1\",\"version\":3,\"policy_name\":\"web-1\",\"request_id\":\"$2\"}")" "$(answer_of)"; }
row() { sql "SELECT max_seconds || ' ' || state FROM remote_desktop_sessions WHERE session_id = '$1'"; }
rows() { sql "SELECT count(*) FROM remote_desktop_sessions"; }
# records <file> [outcome]: the reload records of this policy file.
records() { jq -c --arg file "$1" --arg outcome "${2:-}" 'select(.action == "config.reload" and .target == $file and ($outcome == "" or .outcome == $outcome))' "$WORK/audit.log"; }
count() { records "$@" | wc -l; }
write_policy() {
    printf 'dual_approval_from: critical\n%s\n' "$2" >"$WORK/new-policy"
    mv -T "$WORK/new-policy" "$1"
}
# until_more <file> <outcome> <count before>: the watch of the platform has judged the file.
until_more() {
    for _ in $(seq 1 100); do [[ "$(count "$1" "$2")" -gt "$3" ]] && break; sleep 0.1; done
}
# change <file> <line> <key> <old> <new>: the line alone in the file, and the one record it leaves.
change() {
    local before
    before=$(count "$1" success)
    write_policy "$1" "$2"
    until_more "$1" success "$before"
    check "record $2" "$((before + 1)) [\"$3\"] -$4 +$5" "$(count "$1" success) $(records "$1" success | tail -1 | jq -r '"\(.parameters.changed_settings) \(.parameters.diff | split("\n") | map(select(test("^[-+][0-9]"))) | join(" "))"')"
}
unchanged_process() { check same-process "$FIRST_PID rd_serve" "$(platform_pid) $(cat "/proc/$FIRST_PID/comm")"; }
MFA=policy.mfa_max_age_seconds
MAXIMUM=policy.max_duration_seconds
APPROVAL=policy.approval_max_age_seconds

if [[ "$PHASE" == before ]]; then
    echo "--- step 1, the fault: mfa_max_age_seconds 1 is thrown away"
    desktop_request alice host-1
    write_policy "$DESKTOP" 'mfa_max_age_seconds: 1'
    sleep 8
    prove alice "$ID"
    check fault-open "201 requested" "$(open alice "$ID")"
    check fault-no-record 0 "$(count "$DESKTOP")"
    unchanged_process
    echo "failures: $failures"
    exit "$failures"
fi

echo "--- requests left to grow old, for attack 5"
desktop_request erin host-6
DEAD=$ID
command_request agent6
DEAD_COMMAND=$ID
DEAD_AT=$(date +%s)
desktop_request erin host-5
OLD_PROOF=$ID
command_request agent5
OLD_COMMAND=$ID
sleep 6
prove erin "$OLD_PROOF"
prove cora "$OLD_COMMAND"
PROOF_AT=$(($(date +%s) - 5))

echo "--- step 2: a shorter proof age refuses the next open, a longer one lets the same request open"
desktop_request alice host-1
A=$ID
sleep 6
change "$DESKTOP" 'mfa_max_age_seconds: 1' $MFA 120 1
prove alice "$A"
check shorter-proof-age "403 mfa_expired" "$(open alice "$A")"
check nothing-left "0 0" "$(rows) $(stream_count)"
change "$DESKTOP" 'mfa_max_age_seconds: 120' $MFA 1 120
check same-request-opens "201 requested" "$(open alice "$A")"
check row-a "14400 requested" "$(row "$A")"
unchanged_process

echo "--- step 3: a shorter maximum is in the next row, not in the one before"
change "$DESKTOP" 'max_duration_seconds: 60' $MAXIMUM 14400 60
desktop_request alice host-2
B=$ID
sleep 6
prove alice "$B"
check second-open "201 requested" "$(open alice "$B")"
check row-b "60 requested" "$(row "$B")"
check row-a-kept "14400 requested" "$(row "$A")"
check two-orders 2 "$(stream_count)"
unchanged_process

echo "--- step 4: a shorter approval age refuses a command approved before, and a desktop"
command_request agent1
C=$ID
sleep 6
prove cora "$C"
change "$COMMANDS" 'approval_max_age_seconds: 1' $APPROVAL 900 1
check command-refused "403 approval_required" "$(order agent1 "$C")"
check command-reason approval_invalid "$(jq -r 'select(.action == "command.issue") | .parameters.reason' "$WORK/audit.log" | tail -1)"
change "$COMMANDS" 'approval_max_age_seconds: 900' $APPROVAL 1 900
check command-leaves "201 ok" "$(order agent1 "$C")"
command_request agent2
C2=$ID
sleep 6
prove cora "$C2"
change "$COMMANDS" 'mfa_max_age_seconds: 1' $MFA 120 1
check command-old-passkey "403 step_up_required" "$(order agent2 "$C2")"
change "$COMMANDS" '' $MFA 1 120
check command-passkey-back "201 ok" "$(order agent2 "$C2")"
desktop_request carol host-3
D=$ID
sleep 6
prove carol "$D"
change "$DESKTOP" '' $MAXIMUM 60 14400
change "$DESKTOP" 'approval_max_age_seconds: 1' $APPROVAL 900 1
check desktop-refused "403 approval_required" "$(open carol "$D")"
unchanged_process

echo "--- step 5: a value out of bounds is refused by name and the old value stays"
for bad in 'approval_max_age_seconds: 0' 'approval_max_age_seconds: 3601' 'mfa_max_age_seconds: 301' 'mfa_max_age_seconds: 0' 'max_duration_seconds: 43201' 'max_duration_seconds: 0' 'idle_timeout_seconds: 3601' 'idle_timeout_seconds: 0'; do
    before=$(count "$DESKTOP" denied)
    write_policy "$DESKTOP" "$bad"
    until_more "$DESKTOP" denied "$before"
    check "refused $bad" "$((before + 1)) invalid \`${bad%%:*}\`" "$(count "$DESKTOP" denied) $(records "$DESKTOP" denied | tail -1 | jq -r '.parameters.reason' | grep -o 'invalid `[a-z_]*`')"
    check "old value stays after $bad" "403 approval_required" "$(open carol "$D")"
done
unchanged_process

echo "--- attack 2: a FIFO, a directory, 64 KiB plus one byte, an unknown key"
bad_file() {
    local before
    before=$(count "$DESKTOP" denied)
    rm -rf "$DESKTOP"
    mv -T "$WORK/bad" "$DESKTOP"
    for _ in $(seq 1 100); do records "$DESKTOP" denied | tail -n +"$((before + 1))" | grep -q "$2" && break; sleep 0.1; done
    echo "INFO $1: $(records "$DESKTOP" denied | tail -1 | jq -r '.parameters.reason' | cut -c1-200)"
    check "$1-refused-by-name" yes "$(records "$DESKTOP" denied | tail -n +"$((before + 1))" | grep -q "$2" && echo yes || echo no)"
    check "$1-health" 200 "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$U/health")"
    check "$1-old-policy" "403 approval_required" "$(open carol "$D")"
}
mkfifo "$WORK/bad"
bad_file fifo 'not a regular file'
mkdir "$WORK/bad"
bad_file directory 'not a regular file'
{
    printf 'mfa_max_age_seconds: 300\n#'
    head -c 65537 /dev/zero | tr '\0' x
} | head -c 65537 >"$WORK/bad"
check big-file 65537 "$(stat -c %s "$WORK/bad")"
bad_file too-big '65536'
printf 'approval_max_age_seconds: 900\nproof_age: 1\n' >"$WORK/bad"
bad_file unknown-key 'unknown field'
rm -rf "$DESKTOP"
change "$DESKTOP" 'approval_max_age_seconds: 900' $APPROVAL 1 900
unchanged_process

echo "--- attack 1: the file shortened between the decision of an open and its order"
psql -X -q -tA -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" >"$WORK/lock.log" 2>&1 <<EOT &
BEGIN;
SELECT 'held ' || request_id FROM remote_shell_requests WHERE request_id = '$D' FOR UPDATE;
SELECT pg_sleep(4);
COMMIT;
EOT
LOCKER=$!
sleep 1.5
curl -s -m 30 -o "$WORK/raced" -w '%{http_code}' -X POST -H "Authorization: Bearer ${TOKEN[carol]}" -H 'content-type: application/json' -d "{\"request_id\":\"$D\"}" "$U/remote-desktop/sessions" >"$WORK/raced-code" &
RACED=$!
sleep 0.7
check raced-open-waits 0 "$(stat -c %s "$WORK/raced-code")"
change "$DESKTOP" 'max_duration_seconds: 60' $MAXIMUM 14400 60
check raced-still-waits "0 0" "$(stat -c %s "$WORK/raced-code") $(sql "SELECT count(*) FROM remote_desktop_sessions WHERE session_id = '$D'")"
wait "$RACED"
wait "$LOCKER"
cat "$WORK/lock.log"
check raced-answer 201 "$(cat "$WORK/raced-code")"
check raced-row "14400 requested" "$(row "$D")"

echo "--- attack 3: twenty quick edits"
before=$(count "$DESKTOP" success)
for i in $(seq 1 20); do
    write_policy "$DESKTOP" "max_duration_seconds: $((100 + i % 2 * 50 + i))"
    sleep "$((i % 7 / 5)).$((i % 4 + 1))"
done
sleep 5
echo "INFO records of twenty edits: $(($(count "$DESKTOP" success) - before))"
records "$DESKTOP" success | tail -n +"$((before + 1))" | jq -r '.parameters.diff | split("\n") | map(select(test("^[-+][0-9]"))) | join(" ")' >"$WORK/chain"
tr '\n' ';' <"$WORK/chain"
echo
check quick-several yes "$([[ "$(wc -l <"$WORK/chain")" -gt 2 ]] && echo yes || echo no)"
check quick-last "+120" "$(tail -1 "$WORK/chain" | awk '{print $2}')"
check quick-chain-unbroken 0 "$(awk 'BEGIN {held = "60"} {if ($1 != "-" held) bad++; held = substr($2, 2)} END {print bad + 0}' "$WORK/chain")"
desktop_request carol host-4
E=$ID
sleep 6
prove carol "$E"
check quick-open "201 requested" "$(open carol "$E")"
check quick-row "120 requested" "$(row "$E")"

echo "--- attack 4: no route reaches the values, and no other account the file"
check openapi-names 0 "$(curl -s "$U/openapi.json" | grep -c 'mfa_max_age\|approval_max_age\|max_duration\|idle_timeout')"
check body-field 400 "$(post carol /remote-desktop/sessions "{\"request_id\":\"$E\",\"max_duration_seconds\":43200}")"
check request-field 400 "$(post carol /access-requests/desktop '{"asset":"host-4","ticket":"INC-1","mfa_max_age_seconds":300}')"
for path in /config /settings /policy /remote-desktop/policy /commands/approval_policy; do
    for method in GET PUT POST PATCH; do
        printf '%s ' "$(curl -s -o /dev/null -w '%{http_code}' -X "$method" -H "Authorization: Bearer ${TOKEN[carol]}" "$U$path")"
    done
done >"$WORK/probes"
check no-such-route 20 "$(tr ' ' '\n' <"$WORK/probes" | grep -c '^40[34]$')"
sudo -u nobody dd "of=$DESKTOP" if=/dev/null status=none 2>"$WORK/nobody"
check other-account "1 denied" "$(wc -l <"$WORK/nobody" | tr -d ' ') $(grep -o 'denied' "$WORK/nobody")"
change "$DESKTOP" '' $MAXIMUM 120 14400

echo "--- attack 5: a raised age brings back a proof or an approval only inside its own bound"
wait_age() { local left=$(($1 + $2 - $(date +%s))); [[ "$left" -gt 0 ]] && sleep "$left"; }
wait_age "$PROOF_AT" 130
check proof-over-120 "403 mfa_expired" "$(open erin "$OLD_PROOF")"
check command-proof-over-120 "403 step_up_required" "$(order agent5 "$OLD_COMMAND")"
change "$DESKTOP" 'mfa_max_age_seconds: 300' $MFA 120 300
change "$COMMANDS" 'mfa_max_age_seconds: 300' $MFA 120 300
echo "INFO the proof is $(($(date +%s) - PROOF_AT)) s old"
check command-proof-back "201 ok" "$(order agent5 "$OLD_COMMAND")"
wait_age "$PROOF_AT" 303
check proof-over-300 "403 mfa_missing" "$(open erin "$OLD_PROOF")"
prove erin "$OLD_PROOF"
check proof-new "201 requested" "$(open erin "$OLD_PROOF")"
change "$DESKTOP" $'mfa_max_age_seconds: 300\napproval_max_age_seconds: 3600' $APPROVAL 900 3600
change "$COMMANDS" $'mfa_max_age_seconds: 300\napproval_max_age_seconds: 3600' $APPROVAL 900 3600
wait_age "$DEAD_AT" 906
prove erin "$DEAD"
prove cora "$DEAD_COMMAND"
echo "INFO the requests are $(($(date +%s) - DEAD_AT)) s old or more"
check desktop-request-over-900 "404 not_found" "$(open erin "$DEAD")"
check command-request-over-900 "403 approval_required" "$(order agent6 "$DEAD_COMMAND")"
check command-request-reason no_request "$(jq -r 'select(.action == "command.issue") | .parameters.reason' "$WORK/audit.log" | tail -1)"
unchanged_process
echo "--- the reload records, whole"
records "$DESKTOP" | jq -c '[.outcome, .parameters.changed_settings, .parameters.reason, .parameters.diff]' | cut -c1-260 | tail -40
echo "failures: $failures"
exit "$failures"
