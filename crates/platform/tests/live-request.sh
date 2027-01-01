#!/bin/bash
# Run as root on the e2e-linux client VM: POST /commands/<action>/requests over real PostgreSQL (AC2E3), approval by the store function, consume by rshell_command.
# Copy live-heartbeat.sh beside it.
# Usage: live-request.sh <bin-dir with ostyr-platform, ostyr-auth and rshell_command>
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'kill "${API_PID:-0}" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
. "$(dirname "${BASH_SOURCE[0]}")/live-heartbeat.sh"
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2] in [$3]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "${NATS_PASSWORD:-unused}" >"$WORK/nats.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
cat >"$WORK/nats.yaml" <<EOT
url: tls://$DATASTORE_DOMAIN:$NATS_PORT
tls_first: true
ca_file: $DATASTORE_CA
user: ${NATS_USER:-lab}
password_file: $WORK/nats.password
EOT
seed() { openssl rand -hex 32; }
pub() {
    printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64
}
for role in routine release policy; do
    seed >"$WORK/$role.seed"
    eval "${role}_pub=\$(pub \"\$(cat \"$WORK/$role.seed\")\")"
done
cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $routine_pub
    not_before: 0
    not_after: 4000000000
    actions: [ping, collect_status]
  - id: release-1
    class: sensitive
    public_key: $release_pub
    not_before: 0
    not_after: 4000000000
    actions: [update]
  - id: policy-1
    class: sensitive
    public_key: $policy_pub
    not_before: 0
    not_after: 4000000000
    actions: [change_policy]
EOT
mkdir "$WORK/policies"
printf 'settings:\n  poll_seconds: 90\n' >"$WORK/policies/web-1.yaml"
printf 'outside-tree-marker-7731\n' >"$WORK/outside.yaml"
ln -s "$WORK/outside.yaml" "$WORK/policies/link.yaml"
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
AUTH="$BIN/ostyr-auth $WORK/accounts.json $WORK/auth.log $WORK/store.key $WORK/compromised.txt"
PASSWORD='Lab-Admin-Pass-1'
USERPASS='Lab-User-Pass-123'
bootstrap=$($AUTH <<<"bootstrap admin $PASSWORD")
secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
coproc AP { $AUTH; }
CODE=$($AUTH <<<"totp $secret")
echo "login admin $PASSWORD 127.0.0.1 $CODE" >&"${AP[1]}"
read -r -t 30 -u "${AP[0]}" _ admin_token
for pair in "rita responder" "alice analyst"; do
    set -- $pair
    echo "create $admin_token $1 $USERPASS $2" >&"${AP[1]}"
    read -r -t 30 -u "${AP[0]}" created
    check "create-$1" ok "$created"
done
exec {AP[1]}>&-
heartbeat_reader
check heartbeat-reader 0 "$?"
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:7472"
settings:
  modules: "commands, events"
  events.settings_file: $WORK/events.yaml
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.release_seed_file: $WORK/release.seed
  commands.release_key_id: release-1
  commands.policy_seed_file: $WORK/policy.seed
  commands.policy_key_id: policy-1
  commands.policies_dir: $WORK/policies
EOT
"$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform.log" 2>&1 &
API_PID=$!
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:7472/health && break; sleep 0.5; done
U=http://127.0.0.1:7472
ADMIN=
for _ in 1 2 3; do
    CODE=$($AUTH <<<"totp $secret")
    ADMIN=$(curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"totp_code\":\"$CODE\"}" $U/auth/login | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    [[ -n "$ADMIN" ]] && break
    sleep 31
done
ALICE=$(curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"alice\",\"password\":\"$USERPASS\"}" $U/auth/login | sed 's/.*"token":"\([^"]*\)".*/\1/')
RITA=$(curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"rita\",\"password\":\"$USERPASS\"}" $U/auth/login | sed 's/.*"token":"\([^"]*\)".*/\1/')
post() {
    [[ "$2" == /commands/update* ]] && beat agent1
    curl -s -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "$3" "$U$2"
}
SHA=$(printf 'ab%.0s' $(seq 1 32))
SIG=$(printf 'cd%.0s' $(seq 1 64))
UPDATE="{\"agent\":\"agent1\",\"version\":\"1.2.3\",\"sha256\":\"$SHA\",\"size\":1000,\"release_signature\":\"$SIG\"}"
POLICY='{"agent":"agent1","version":3,"policy_name":"web-1"}'
psql_run() { PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA" psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c "$1"; }
SHA=$(printf 'ab%.0s' $(seq 1 32))
SIG=$(printf 'cd%.0s' $(seq 1 64))
body_update() { printf '{"agent":"agent1","version":"%s","sha256":"%s","size":1000,"release_signature":"%s","ticket":"CHG-7"}' "$1" "$SHA" "$SIG"; }
POLICY='{"agent":"agent1","version":3,"policy_name":"web-1","ticket":"CHG-8"}'
echo "--- create"
check update-request-201 201 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3)")"
ID1=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body")
cat "$WORK/body"; echo
check policy-request-201 201 "$(post "$ADMIN" /commands/change_policy/requests "$POLICY")"
ID2=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body")
check update-request-other-version 201 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.4)")"
ID3=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body")
check id-is-32-hex 32 "${#ID1}"
ROW1=$(psql_run "SELECT kind || '|' || requester || '|' || asset || '|' || ticket || '|' || state || '|' || command_action || '|' || command_summary FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$ID1'")
check row-update "command|admin|agent1|CHG-7|pending|update|update version=1.2.3 sha256=$SHA size=1000" "$ROW1"
ROW2=$(psql_run "SELECT kind || '|' || requester || '|' || asset || '|' || ticket || '|' || state || '|' || command_action || '|' || command_summary FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$ID2'")
check row-policy "command|admin|agent1|CHG-8|pending|change_policy|change_policy name=web-1 version=3 digest12=$(sha256sum "$WORK/policies/web-1.yaml" | cut -c1-12)" "$ROW2"
D1=$(psql_run "SELECT command_digest FROM remote_shell_requests WHERE request_id = '$ID1'")
D3=$(psql_run "SELECT command_digest FROM remote_shell_requests WHERE request_id = '$ID3'")
check digest-shape 64 "${#D1}"
if [[ "$D1" != "$D3" ]]; then echo "PASS digest-differs-by-version"; else echo "FAIL digest-differs-by-version"; failures=$((failures + 1)); fi
echo "--- nothing issued"
absent no-nats-session "orders" "$(cat "$WORK/platform.log")"
check no-sequence 0 "$(psql_run "SELECT count(*) FROM agent_command_sequences")"
echo "--- refusals"
check responder 403 "$(post "$RITA" /commands/update/requests "$(body_update 1.2.3)")"
check no-token 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "$(body_update 1.2.3)" $U/commands/update/requests)"
check client-digest 400 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3 | sed 's/}$/,"digest":"00"}/')")"
check client-requester 400 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3 | sed 's/}$/,"requester":"eve"}/')")"
check client-tenant 400 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3 | sed 's/}$/,"tenant":"b"}/')")"
check bad-ticket 400 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3 | sed 's/CHG-7/-x/')")"
check bad-agent 400 "$(post "$ADMIN" /commands/update/requests "$(body_update 1.2.3 | sed 's/agent1/-x/')")"
check traversal-name 400 "$(post "$ADMIN" /commands/change_policy/requests '{"agent":"agent1","version":3,"policy_name":"../outside","ticket":"CHG-8"}')"
check absent-name 404 "$(post "$ADMIN" /commands/change_policy/requests '{"agent":"agent1","version":3,"policy_name":"nope","ticket":"CHG-8"}')"
check symlink-name 422 "$(post "$ADMIN" /commands/change_policy/requests '{"agent":"agent1","version":3,"policy_name":"link","ticket":"CHG-8"}')"
check analyst-policy 403 "$(post "$ALICE" /commands/change_policy/requests "$POLICY")"
check rows-unchanged 3 "$(psql_run "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'lab'")"
echo "--- approve through the store function, then consume with the exact binding"
NOW=$(date +%s)
check approve "$ID1" "$(psql_run "SELECT out_request FROM remote_shell_approval_record('lab', '$ID1', 'command', 'bob', $NOW, 900, 5, 16)")"
check self-approve-refused "" "$(psql_run "SELECT out_request FROM remote_shell_approval_record('lab', '$ID2', 'command', 'admin', $NOW, 900, 5, 16)")"
check approval-row 1 "$(psql_run "SELECT count(*) FROM remote_shell_approvals WHERE tenant = 'lab' AND request_id = '$ID1' AND approver = 'bob'")"
cat >"$WORK/pg-store.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $POSTGRES_DATABASE
user: $POSTGRES_USER
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
EOT
consume() { "$BIN/rshell_command" "$WORK/pg-store.yaml" lab consume "$1" admin agent1 "$2" "$3" "$(date +%s)" 2>&1; }
contains consume-other-digest-refused "not available" "$(consume "$ID1" update "$D3")"
contains consume-other-action-refused "not available" "$(consume "$ID1" change_policy "$D1")"
contains consume-exact "consumed $ID1 action=update digest=$D1" "$(consume "$ID1" update "$D1")"
contains consume-twice-refused "not available" "$(consume "$ID1" update "$D1")"
check state-used used "$(psql_run "SELECT state FROM remote_shell_requests WHERE request_id = '$ID1'")"
echo "--- policy edited after the request"
printf 'settings:\n  poll_seconds: 91\n' >"$WORK/policies/web-1.yaml"
check policy-request-again 201 "$(post "$ADMIN" /commands/change_policy/requests "$POLICY")"
ID4=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body")
D2=$(psql_run "SELECT command_digest FROM remote_shell_requests WHERE request_id = '$ID2'")
D4=$(psql_run "SELECT command_digest FROM remote_shell_requests WHERE request_id = '$ID4'")
if [[ "$D2" != "$D4" ]]; then echo "PASS edited-policy-new-digest"; else echo "FAIL edited-policy-new-digest"; failures=$((failures + 1)); fi
echo "--- audit"
AUDIT=$(cat "$WORK/audit.log")
contains audit-request '"command.request"' "$AUDIT"
contains audit-approval-request "$ID1" "$AUDIT"
contains audit-denied '"denied"' "$AUDIT"
absent audit-no-digest "$D1" "$AUDIT"
absent audit-no-policy-text poll_seconds "$AUDIT"
absent audit-no-signature "$SIG" "$AUDIT"
absent audit-no-seed "$(cat "$WORK/release.seed")" "$AUDIT"
absent log-no-seed "$(cat "$WORK/policy.seed")" "$(cat "$WORK/platform.log")"
echo "failures: $failures"
exit "$failures"
