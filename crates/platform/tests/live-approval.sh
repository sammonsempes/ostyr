#!/bin/bash
# Run as root on the e2e-linux client VM: the confirmation and approval gate of POST /commands/update and /commands/change_policy over real PostgreSQL and JetStream (AC2E4, AC2G5).
# The passkey proofs are seeded through the example rd_serve, which serves the platform in its own process: no browser and no Zitadel here.
# Copy live-heartbeat.sh beside it.
# Usage: live-approval.sh <bin-dir with rd_serve and ostyr-auth> <nats cli> <file holding the datastore NATS admin password>
set -uo pipefail
BIN=$1
NATS=$2
NATS_PASSWORD=$(cat "$3")
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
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
printf '%s' "$NATS_PASSWORD" >"$WORK/nats.password"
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
user: $NATS_USER
password_file: $WORK/nats.password
EOT
N() { "$NATS" --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$DATASTORE_CA" --user "$NATS_USER" --password "$NATS_PASSWORD" "$@"; }
psql_run() { PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA" psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c "$1"; }
stream_count() { N stream info orders --json | sed -n 's/.*"messages": \([0-9]*\).*/\1/p' | head -1; }
N stream rm orders -f >/dev/null 2>&1
N stream add orders --subjects 'orders.>' --storage file --retention limits --max-msgs-per-subject 64 --discard old --defaults >/dev/null 2>&1
check stream-empty 0 "$(stream_count)"
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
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
POLICY_TEXT='settings:\n  poll_seconds: 90\n'
printf "$POLICY_TEXT" >"$WORK/policies/web-1.yaml"
printf 'dual_approval_from: critical\n' >"$WORK/approval-policy.yaml"
# agents_map <class of web-low>: the operator agent map; web-crit is critical and web-none has no class.
agents_map() {
    printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: web-crit\n    criticality: critical\n  - agent_id: agent2\n    asset: web-low\n    criticality: %s\n  - agent_id: agent3\n    asset: web-none\n' "$1"
}
agents_map low >"$WORK/agents.yaml"
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"command-approver","permissions":["command.approve"]},
{"name":"dual","permissions":["command.update","command.change_policy","command.approve","remote_shell.open"]}
]
JSON
printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
PASS="lab-quartz-harbor-77-ok"
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
bootstrap=$(tool <<<"bootstrap admin $PASS")
admin_secret=$(awk '$1 == "secret" {print $2}' <<<"$bootstrap")
code=$(tool <<<"totp $admin_secret")
coproc AUTH { tool; }
printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code" >&"${AUTH[1]}"
read -r -u "${AUTH[0]}" login_line
admin_token="${login_line##* }"
for spec in "capp command-approver" "dual dual"; do
    set -- $spec
    printf 'create %s %s %s %s\n' "$admin_token" "$1" "$PASS" "$2" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" create_line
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
heartbeat_reader
check heartbeat-reader 0 "$?"
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "commands, remote_shell, events"
  events.settings_file: $WORK/events.yaml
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
  commands.release_seed_file: $WORK/release.seed
  commands.release_key_id: release-1
  commands.policy_seed_file: $WORK/policy.seed
  commands.policy_key_id: policy-1
  commands.policies_dir: $WORK/policies
  commands.approval_policy_file: $WORK/approval-policy.yaml
  commands.agent_map_file: $WORK/agents.yaml
EOT
mkfifo "$WORK/feed"
exec {FEED}<>"$WORK/feed"
serve() {
    setsid timeout 1500 "$BIN/rd_serve" "$WORK/module.yaml" >>"$WORK/platform.log" 2>&1 <"$WORK/feed" &
    API_PID=$!
    for _ in $(seq 1 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
}
serve
login_of() {
    local user=$1 secret=$2 token=
    for _ in 1 2 3; do
        token=$(curl -s -X POST "$U/auth/login" -H 'content-type: application/json' \
            -d "{\"username\":\"$user\",\"password\":\"$PASS\",\"totp_code\":\"$(tool <<<"totp $secret")\"}" | jq -r '.token // empty')
        [[ -n "$token" ]] && break
        sleep 31
    done
    printf '%s' "$token"
}
ADMIN=$(login_of admin "$admin_secret")
CAPP=$(login_of capp "$(cat "$WORK/secret-capp")")
DUAL=$(login_of dual "$(cat "$WORK/secret-dual")")
check logins 3 "$(for t in "$ADMIN" "$CAPP" "$DUAL"; do [[ -n "$t" ]] && echo x; done | wc -l)"
post() {
    [[ "$2" == /commands/update* ]] && beat agent1 agent2 agent3 agent9
    curl -s -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "$3" "$U$2"
}
code_of() { jq -r '.error.code // empty' "$WORK/body"; }
last_reason() { grep '"command.issue"' "$WORK/audit.log" | tail -1 | jq -r '.parameters.reason // empty'; }
SHA=$(printf 'ab%.0s' $(seq 1 32))
SHA2=$(printf 'ef%.0s' $(seq 1 32))
SIG=$(printf 'cd%.0s' $(seq 1 64))
upd() { printf '{"agent":"%s","version":"%s","sha256":"%s","size":1000,"release_signature":"%s"%s}' "$1" "$2" "${3:-$SHA}" "$SIG" "${4:+,\"request_id\":\"$4\"}"; }
reqbody() { printf '{"agent":"%s","version":"%s","sha256":"%s","size":1000,"release_signature":"%s","ticket":"CHG-9"}' "$1" "$2" "${3:-$SHA}" "$SIG"; }
polbody() { printf '{"agent":"agent1","version":3,"policy_name":"web-1"%s}' "${1:+,\"request_id\":\"$1\"}"; }
newreq() { post "$1" /commands/update/requests "$(reqbody "$2" "$3" "${4:-$SHA}")" >/dev/null; jq -r '.request_id' "$WORK/body"; }
approve() { post "$1" "/access-requests/command/$2/approve" ''; }
state_of() { psql_run "SELECT state FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$1'"; }
# rd_serve dates a proof 5 s back and a proof older than its request is refused, so the request is left to age first.
age() { sleep 6; }
prove() {
    printf 'proof lab %s %s\n' "$1" "$2" >&"$FEED"
    for _ in $(seq 1 100); do grep -q "^seeded lab $1 $2\$" "$WORK/platform.log" && break; sleep 0.1; done
    grep -q "^seeded lab $1 $2\$" "$WORK/platform.log" || { echo "FAIL proof $1 $2 not seeded"; failures=$((failures + 1)); }
}
SENT=0
# leaves <name> <token> <path> <body>: the order leaves, exactly one more in the stream.
leaves() { check "$1" 201 "$(post "$2" "$3" "$4")"; SENT=$((SENT + 1)); check "$1-stream" "$SENT" "$(stream_count)"; }
# refused <name> <code> <audit reason> <token> <path> <body>: a 403, its code and its reason, and nothing in the stream.
refused() {
    check "$1" 403 "$(post "$4" "$5" "$6")"
    check "$1-code" "$2" "$(code_of)"
    check "$1-reason" "$3" "$(last_reason)"
    check "$1-stream" "$SENT" "$(stream_count)"
}
NEED=approval_required
STEP=step_up_required
# class_low <class>: edits the class of web-low in the map and waits until the reload is audited; the same class again changes nothing.
class_low() {
    local before
    if [[ "$(agents_map "$1")" != "$(cat "$WORK/agents.yaml")" ]]; then
        before=$(grep '"config.reload"' "$WORK/audit.log" | grep -c 'criticality.web-low')
        agents_map "$1" >"$WORK/agents.new"
        mv "$WORK/agents.new" "$WORK/agents.yaml"
        for _ in $(seq 1 100); do
            [[ "$(grep '"config.reload"' "$WORK/audit.log" | grep -c 'criticality.web-low')" -gt "$before" ]] && break
            sleep 0.1
        done
        check "class-$1-reloaded" 1 "$(($(grep '"config.reload"' "$WORK/audit.log" | grep -c 'criticality.web-low') - before))"
    fi
}
class_of_last() { grep '"command.issue"' "$WORK/audit.log" | tail -1 | jq -r '"\(.parameters.criticality) \(.parameters.criticality_source)"'; }
echo "--- the CMDB says low for every asset: planted by SQL, never read"
psql_run "INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version) VALUES ('lab','web-crit','server','active',1),('lab','web-low','server','active',1),('lab','web-none','server','active',1)"
psql_run "INSERT INTO cmdb_attributes (tenant, asset, name, value, source) VALUES ('lab','web-crit','criticality','low','declared'),('lab','web-low','criticality','low','declared'),('lab','web-none','criticality','low','declared')"
echo "--- no request: refused on every class"
for class in low medium high critical; do
    class_low "$class"
    refused "no-request-$class" $NEED no_request "$ADMIN" /commands/update "$(upd agent2 1.0.1)"
done
refused no-request-policy $NEED no_request "$ADMIN" /commands/change_policy "$(polbody)"
check bad-request-id 400 "$(post "$ADMIN" /commands/update "$(upd agent1 1.0.2 "$SHA" "not-an-id")")"
check ping-refuses-request-id 400 "$(post "$ADMIN" /commands/ping '{"agent_id":"agent1","request_id":"0123456789abcdef0123456789abcdef"}')"
echo "--- low, medium and high: request and passkey, no approver"
for class in low medium high; do
    class_low "$class"
    RC=$(newreq "$ADMIN" agent2 1.1.0)
    check "reply-$class" "agent2 update CHG-9" "$(jq -r '"\(.agent) \(.action) \(.ticket)"' "$WORK/body")"
    check "reply-digest-$class" "$(psql_run "SELECT command_digest FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$RC'")" "$(jq -r .digest "$WORK/body")"
    refused "unconfirmed-$class" $STEP mfa_missing "$ADMIN" /commands/update "$(upd agent2 1.1.0 "$SHA" "$RC")"
    check "unconfirmed-$class-pending" pending "$(state_of "$RC")"
    age
    prove admin "$RC"
    leaves "confirmed-$class" "$ADMIN" /commands/update "$(upd agent2 1.1.0 "$SHA" "$RC")"
    check "confirmed-$class-used" used "$(state_of "$RC")"
    check "confirmed-$class-audit" "$class map $RC null" "$(grep '"command.issue"' "$WORK/audit.log" | tail -1 | jq -r '"\(.parameters.criticality) \(.parameters.criticality_source) \(.parameters.approval_request) \(.parameters.approved_by)"')"
    refused "again-$class" $NEED request_used "$ADMIN" /commands/update "$(upd agent2 1.1.0 "$SHA" "$RC")"
done
class_low low
echo "--- critical, no class (attack 1: a declared low in the CMDB) and unknown agent: the passkey alone is not enough"
R1=$(newreq "$ADMIN" agent1 1.2.3)
RA=$(newreq "$ADMIN" agent3 1.0.2)
RU=$(newreq "$ADMIN" agent9 1.0.2)
age
for id in "$R1" "$RA" "$RU"; do prove admin "$id"; done
refused critical-unapproved $NEED approval_invalid "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")"
check critical-class "critical map" "$(class_of_last)"
refused no-class-is-critical $NEED approval_invalid "$ADMIN" /commands/update "$(upd agent3 1.0.2 "$SHA" "$RA")"
check no-class-class "critical absent" "$(class_of_last)"
refused unknown-agent-is-critical $NEED approval_invalid "$ADMIN" /commands/update "$(upd agent9 1.0.2 "$SHA" "$RU")"
check unknown-agent-class "critical unmapped" "$(class_of_last)"
check approve-by-capp 200 "$(approve "$CAPP" "$R1")"
leaves approved-and-confirmed "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")"
check state-used used "$(state_of "$R1")"
refused same-approval-twice $NEED request_used "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")"
echo "--- the confirmation and the approval bind the exact version, sha256 and agent; the approval alone is not enough"
R2=$(newreq "$ADMIN" agent1 2.0.0)
check approve-r2 200 "$(approve "$CAPP" "$R2")"
refused approved-unconfirmed $STEP mfa_missing "$ADMIN" /commands/update "$(upd agent1 2.0.0 "$SHA" "$R2")"
age
prove admin "$R2"
refused other-version $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent1 2.0.1 "$SHA" "$R2")"
refused other-sha256 $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent1 2.0.0 "$SHA2" "$R2")"
refused other-agent $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent3 2.0.0 "$SHA" "$R2")"
refused other-low-agent $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent2 2.0.0 "$SHA" "$R2")"
check r2-still-pending pending "$(state_of "$R2")"
leaves r2-exact "$ADMIN" /commands/update "$(upd agent1 2.0.0 "$SHA" "$R2")"
echo "--- party B cannot issue party A's confirmed request; self-approval is refused; no right, no order"
R3=$(newreq "$DUAL" agent1 3.0.0)
R4=$(newreq "$DUAL" agent1 4.0.0)
check approve-r3 200 "$(approve "$CAPP" "$R3")"
check dual-self-approve 403 "$(approve "$DUAL" "$R4")"
age
prove dual "$R3"
prove dual "$R4"
refused admin-uses-duals-request $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent1 3.0.0 "$SHA" "$R3")"
refused dual-unapproved-issue $NEED approval_invalid "$DUAL" /commands/update "$(upd agent1 4.0.0 "$SHA" "$R4")"
check no-right 403 "$(post "$CAPP" /commands/update "$(upd agent1 3.0.0 "$SHA" "$R3")")"
check no-right-code forbidden "$(code_of)"
leaves owner-uses-own-approved "$DUAL" /commands/update "$(upd agent1 3.0.0 "$SHA" "$R3")"
echo "--- a passkey given for another request, a terminal one included, confirms nothing here"
RX=$(newreq "$DUAL" agent2 5.0.0)
RY=$(newreq "$DUAL" agent2 5.0.1)
check shell-request 201 "$(post "$DUAL" /access-requests/shell '{"asset":"web-low","ticket":"CHG-9"}')"
RS=$(jq -r '.request_id' "$WORK/body")
age
prove dual "$RS"
prove dual "$RY"
refused proof-of-other-requests $STEP mfa_missing "$DUAL" /commands/update "$(upd agent2 5.0.0 "$SHA" "$RX")"
refused shell-id-as-request $NEED no_request "$DUAL" /commands/update "$(upd agent2 5.0.0 "$SHA" "$RS")"
echo "--- a policy edited after the passkey"
post "$ADMIN" /commands/change_policy/requests '{"agent":"agent1","version":3,"policy_name":"web-1","ticket":"CHG-9"}' >/dev/null
R5=$(jq -r '.request_id' "$WORK/body")
check approve-r5 200 "$(approve "$CAPP" "$R5")"
age
prove admin "$R5"
refused policy-id-on-update $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent1 5.0.0 "$SHA" "$R5")"
printf 'settings:\n  poll_seconds: 91\n' >"$WORK/policies/web-1.yaml"
refused edited-policy $NEED request_mismatch "$ADMIN" /commands/change_policy "$(polbody "$R5")"
printf "$POLICY_TEXT" >"$WORK/policies/web-1.yaml"
leaves restored-policy "$ADMIN" /commands/change_policy "$(polbody "$R5")"
echo "--- four parallel issues on one approved and confirmed request, five rounds: one winner each"
for round in 1 2 3 4 5; do
    R6=$(newreq "$ADMIN" agent1 "6.0.$round")
    check "approve-round-$round" 200 "$(approve "$CAPP" "$R6")"
    age
    prove admin "$R6"
    PIDS=
    beat agent1
    for i in 1 2 3 4; do
        curl -s -o "$WORK/par-$i" -w '%{http_code}\n' -X POST -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' -d "$(upd agent1 "6.0.$round" "$SHA" "$R6")" "$U/commands/update" >"$WORK/par-code-$i" &
        PIDS="$PIDS $!"
    done
    wait $PIDS
    SENT=$((SENT + 1))
    check "parallel-$round-201" 1 "$(cat "$WORK"/par-code-* | grep -c '^201$')"
    check "parallel-$round-losers" 3 "$(cat "$WORK"/par-[1-4] | grep -o '"code":"approval_required"' | wc -l)"
    check "parallel-$round-reasons" 3 "$(grep '"command.issue"' "$WORK/audit.log" | tail -4 | jq -r '.parameters.reason // empty' | grep -c '^request_used$')"
    check "parallel-$round-stream" "$SENT" "$(stream_count)"
done
echo "--- the class is the one of the issue: raised, then lowered, after the request and its passkey"
RR=$(newreq "$ADMIN" agent2 7.1.0)
class_low critical
RL=$(newreq "$ADMIN" agent2 7.2.0)
age
prove admin "$RR"
refused raised-after-the-passkey $NEED approval_invalid "$ADMIN" /commands/update "$(upd agent2 7.1.0 "$SHA" "$RR")"
class_low low
refused lowered-still-asks-a-passkey $STEP mfa_missing "$ADMIN" /commands/update "$(upd agent2 7.2.0 "$SHA" "$RL")"
prove admin "$RL"
leaves lowered-confirmed "$ADMIN" /commands/update "$(upd agent2 7.2.0 "$SHA" "$RL")"
leaves back-to-low "$ADMIN" /commands/update "$(upd agent2 7.1.0 "$SHA" "$RR")"
echo "--- 17 approvals stored: refused with its own reason"
R7=$(newreq "$ADMIN" agent1 7.0.0)
psql_run "INSERT INTO remote_shell_approvals (tenant, request_id, approver, approved_at, request_created_at) SELECT 'lab', '$R7', 'user' || g, extract(epoch from now())::bigint, r.created_at FROM generate_series(1, 17) g, remote_shell_requests r WHERE r.tenant = 'lab' AND r.request_id = '$R7'"
age
prove admin "$R7"
refused seventeen-approvals $NEED too_many_approvals "$ADMIN" /commands/update "$(upd agent1 7.0.0 "$SHA" "$R7")"
check r7-not-consumed pending "$(state_of "$R7")"
echo "--- attack 2: the CMDB attributes away, a machine classed high still gets its order"
class_low high
RH=$(newreq "$ADMIN" agent2 7.9.0)
age
prove admin "$RH"
psql_run "ALTER TABLE cmdb_attributes RENAME TO cmdb_attributes_away"
leaves cmdb-away-high "$ADMIN" /commands/update "$(upd agent2 7.9.0 "$SHA" "$RH")"
psql_run "ALTER TABLE cmdb_attributes_away RENAME TO cmdb_attributes"
class_low low
echo "--- the request register is unavailable: 503 on a critical machine, and the confirmation is kept"
R8=$(newreq "$ADMIN" agent1 8.0.0)
check approve-r8 200 "$(approve "$CAPP" "$R8")"
age
prove admin "$R8"
psql_run "ALTER TABLE remote_shell_requests RENAME TO remote_shell_requests_away"
check store-down 503 "$(post "$ADMIN" /commands/update "$(upd agent1 8.0.0 "$SHA" "$R8")")"
check store-down-code command_unavailable "$(code_of)"
check store-down-class "critical map" "$(class_of_last)"
psql_run "ALTER TABLE remote_shell_requests_away RENAME TO remote_shell_requests"
leaves store-back "$ADMIN" /commands/update "$(upd agent1 8.0.0 "$SHA" "$R8")"
echo "--- attack 7: an approval of agent1 stays with agent1 after both agents were remapped"
R10=$(newreq "$ADMIN" agent1 8.1.0)
check approve-r10 200 "$(approve "$CAPP" "$R10")"
age
prove admin "$R10"
cp "$WORK/agents.yaml" "$WORK/agents.kept"
printf 'tenant: lab\nagents:\n  - agent_id: agent2\n    asset: web-crit\n    criticality: critical\n  - agent_id: agent1\n    asset: web-low\n    criticality: low\n' >"$WORK/agents.yaml"
sleep 4
refused remapped-other-agent $NEED request_mismatch "$ADMIN" /commands/update "$(upd agent2 8.1.0 "$SHA" "$R10")"
leaves remapped-own-agent "$ADMIN" /commands/update "$(upd agent1 8.1.0 "$SHA" "$R10")"
check remapped-class "low map" "$(class_of_last)"
cp "$WORK/agents.kept" "$WORK/agents.yaml"
sleep 4
echo "--- a shorter passkey age applies live to the next order"
R9=$(newreq "$ADMIN" agent2 9.0.0)
age
prove admin "$R9"
printf 'dual_approval_from: high\nmfa_max_age_seconds: 6\n' >"$WORK/approval-policy.yaml"
sleep 8
refused passkey-too-old $STEP mfa_expired "$ADMIN" /commands/update "$(upd agent2 9.0.0 "$SHA" "$R9")"
printf 'dual_approval_from: high\nmfa_max_age_seconds: 120\n' >"$WORK/approval-policy.yaml"
sleep 4
echo "INFO an edit of mfa_max_age_seconds alone, 6 to 120: status $(post "$ADMIN" /commands/update "$(upd agent2 9.0.0 "$SHA" "$R9")") $(code_of)"
printf 'dual_approval_from: critical\nmfa_max_age_seconds: 120\n' >"$WORK/approval-policy.yaml"
sleep 4
leaves passkey-young-again "$ADMIN" /commands/update "$(upd agent2 9.0.0 "$SHA" "$R9")"
echo "--- the right removed, then the session closed, after the passkey"
RD=$(newreq "$DUAL" agent2 9.1.0)
age
prove dual "$RD"
cp "$WORK/roles.json" "$WORK/roles.kept"
sed -i 's/"command.update",//' "$WORK/roles.json"
sleep 4
check right-removed-ends-the-session 401 "$(post "$DUAL" /commands/update "$(upd agent2 9.1.0 "$SHA" "$RD")")"
DUAL=$(login_of dual "$(cat "$WORK/secret-dual")")
check right-removed 403 "$(post "$DUAL" /commands/update "$(upd agent2 9.1.0 "$SHA" "$RD")")"
check right-removed-code forbidden "$(code_of)"
check right-removed-pending pending "$(state_of "$RD")"
cp "$WORK/roles.kept" "$WORK/roles.json"
sleep 4
RO=$(newreq "$ADMIN" agent2 9.2.0)
age
prove admin "$RO"
curl -s -o /dev/null -X POST -H "Authorization: Bearer $ADMIN" "$U/auth/logout"
check session-closed 401 "$(post "$ADMIN" /commands/update "$(upd agent2 9.2.0 "$SHA" "$RO")")"
check session-closed-pending pending "$(state_of "$RO")"
check still-sent "$SENT" "$(stream_count)"
echo "--- the platform restarted between the passkey and the order"
kill "$API_PID"
wait "$API_PID" 2>/dev/null
serve
ADMIN=$(login_of admin "$admin_secret")
refused restarted $STEP mfa_missing "$ADMIN" /commands/update "$(upd agent2 9.2.0 "$SHA" "$RO")"
check restarted-pending pending "$(state_of "$RO")"
prove admin "$RO"
leaves confirmed-again "$ADMIN" /commands/update "$(upd agent2 9.2.0 "$SHA" "$RO")"
echo "--- stream and sequences"
check stream-total "$SENT" "$(stream_count)"
echo "--- audit"
AUDIT=$(cat "$WORK/audit.log")
grep '"command.issue"' "$WORK/audit.log" | jq -c '{outcome, target, action: .action, p: .parameters}' 2>/dev/null | head -40
contains audit-approval-request "$R1" "$AUDIT"
contains audit-approved-by '"approved_by":"capp"' "$(tr -d ' ' <<<"$AUDIT")"
contains audit-criticality-critical '"criticality":"critical"' "$(tr -d ' ' <<<"$AUDIT")"
contains audit-criticality-low '"criticality":"low"' "$(tr -d ' ' <<<"$AUDIT")"
for source in map absent unmapped; do
    contains "audit-source-$source" "\"criticality_source\":\"$source\"" "$(tr -d ' ' <<<"$AUDIT")"
done
for reason in no_request request_mismatch request_used approval_invalid too_many_approvals command_unavailable mfa_missing mfa_expired; do
    contains "audit-reason-$reason" "\"reason\":\"$reason\"" "$(tr -d ' ' <<<"$AUDIT")"
done
absent audit-no-seed "$(cat "$WORK/release.seed")" "$AUDIT"
absent log-no-seed "$(cat "$WORK/policy.seed")" "$(cat "$WORK/platform.log")"
absent audit-no-policy-text poll_seconds "$AUDIT"
echo "failures: $failures"
exit "$failures"
