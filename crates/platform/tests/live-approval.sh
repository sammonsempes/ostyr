#!/bin/bash
# Run as root on the e2e-linux client VM: the approval gate of POST /commands/update and /commands/change_policy over real PostgreSQL and JetStream (AC2E4).
# Usage: live-approval.sh <bin-dir with ostyr-platform and ostyr-auth> <nats cli> <file holding the datastore NATS admin password>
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
cat >"$WORK/agents.yaml" <<EOT
tenant: lab
agents:
  - agent_id: agent1
    asset: web-crit
  - agent_id: agent2
    asset: web-low
  - agent_id: agent3
    asset: web-api
EOT
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"command-approver","permissions":["command.approve"]},
{"name":"dual","permissions":["command.update","command.change_policy","command.approve"]}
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
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "commands, remote_shell"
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
setsid timeout 1500 "$BIN/ostyr-platform" "$WORK/module.yaml" >"$WORK/platform.log" 2>&1 </dev/null &
API_PID=$!
for _ in $(seq 1 60); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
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
post() { curl -s -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "$3" "$U$2"; }
code_of() { jq -r '.error.code // empty' "$WORK/body"; }
SHA=$(printf 'ab%.0s' $(seq 1 32))
SHA2=$(printf 'ef%.0s' $(seq 1 32))
SIG=$(printf 'cd%.0s' $(seq 1 64))
upd() { printf '{"agent":"%s","version":"%s","sha256":"%s","size":1000,"release_signature":"%s"%s}' "$1" "$2" "${3:-$SHA}" "$SIG" "${4:+,\"request_id\":\"$4\"}"; }
reqbody() { printf '{"agent":"%s","version":"%s","sha256":"%s","size":1000,"release_signature":"%s","ticket":"CHG-9"}' "$1" "$2" "${3:-$SHA}" "$SIG"; }
polbody() { printf '{"agent":"agent1","version":3,"policy_name":"web-1"%s}' "${1:+,\"request_id\":\"$1\"}"; }
newreq() { post "$1" /commands/update/requests "$(reqbody "$2" "$3" "${4:-$SHA}")" >/dev/null; jq -r '.request_id' "$WORK/body"; }
approve() { post "$1" "/access-requests/command/$2/approve" ''; }
echo "--- cmdb and agent map: web-crit critical, web-low low, web-api low but from the api source"
psql_run "INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version) VALUES ('lab','web-crit','server','active',1),('lab','web-low','server','active',1),('lab','web-api','server','active',1)"
psql_run "INSERT INTO cmdb_attributes (tenant, asset, name, value, source) VALUES ('lab','web-crit','criticality','critical','declared'),('lab','web-low','criticality','low','declared'),('lab','web-api','criticality','low','api')"
echo "--- low asset needs no request"
check low-update-201 201 "$(post "$ADMIN" /commands/update "$(upd agent2 1.0.1)")"
check stream-1 1 "$(stream_count)"
echo "--- refusals before any request: nothing is published"
check critical-no-request 403 "$(post "$ADMIN" /commands/update "$(upd agent1 1.0.2)")"
check critical-no-request-code approval_required "$(code_of)"
check api-source-is-critical 403 "$(post "$ADMIN" /commands/update "$(upd agent3 1.0.2)")"
check unknown-agent-is-critical 403 "$(post "$ADMIN" /commands/update "$(upd agent9 1.0.2)")"
check bad-request-id 400 "$(post "$ADMIN" /commands/update "$(upd agent1 1.0.2 "$SHA" "not-an-id")")"
check ping-refuses-request-id 400 "$(post "$ADMIN" /commands/ping '{"agent_id":"agent1","request_id":"0123456789abcdef0123456789abcdef"}')"
check stream-still-1 1 "$(stream_count)"
echo "--- approve over HTTP by a second account, issue, then reuse"
R1=$(newreq "$ADMIN" agent1 1.2.3)
check requester-cannot-use-unapproved 403 "$(post "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")")"
check approve-by-capp 200 "$(approve "$CAPP" "$R1")"
check approved-update-201 201 "$(post "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")")"
check stream-2 2 "$(stream_count)"
check state-used used "$(psql_run "SELECT state FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$R1'")"
check same-approval-twice 403 "$(post "$ADMIN" /commands/update "$(upd agent1 1.2.3 "$SHA" "$R1")")"
check stream-still-2 2 "$(stream_count)"
echo "--- an approval binds the exact version and sha256"
R2=$(newreq "$ADMIN" agent1 2.0.0)
check approve-r2 200 "$(approve "$CAPP" "$R2")"
check other-version 403 "$(post "$ADMIN" /commands/update "$(upd agent1 2.0.1 "$SHA" "$R2")")"
check other-sha256 403 "$(post "$ADMIN" /commands/update "$(upd agent1 2.0.0 "$SHA2" "$R2")")"
check other-agent 403 "$(post "$ADMIN" /commands/update "$(upd agent3 2.0.0 "$SHA" "$R2")")"
check r2-still-pending pending "$(psql_run "SELECT state FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$R2'")"
check r2-exact-201 201 "$(post "$ADMIN" /commands/update "$(upd agent1 2.0.0 "$SHA" "$R2")")"
echo "--- party B cannot issue party A's approved request; self-approval is refused"
R3=$(newreq "$DUAL" agent1 3.0.0)
check approve-r3 200 "$(approve "$CAPP" "$R3")"
check admin-uses-duals-request 403 "$(post "$ADMIN" /commands/update "$(upd agent1 3.0.0 "$SHA" "$R3")")"
R4=$(newreq "$DUAL" agent1 4.0.0)
check dual-self-approve 403 "$(approve "$DUAL" "$R4")"
check dual-unapproved-issue 403 "$(post "$DUAL" /commands/update "$(upd agent1 4.0.0 "$SHA" "$R4")")"
check owner-uses-own-approved 201 "$(post "$DUAL" /commands/update "$(upd agent1 3.0.0 "$SHA" "$R3")")"
echo "--- a policy edited after the approval"
post "$ADMIN" /commands/change_policy/requests '{"agent":"agent1","version":3,"policy_name":"web-1","ticket":"CHG-9"}' >/dev/null
R5=$(jq -r '.request_id' "$WORK/body")
check approve-r5 200 "$(approve "$CAPP" "$R5")"
printf 'settings:\n  poll_seconds: 91\n' >"$WORK/policies/web-1.yaml"
check edited-policy 403 "$(post "$ADMIN" /commands/change_policy "$(polbody "$R5")")"
printf "$POLICY_TEXT" >"$WORK/policies/web-1.yaml"
check restored-policy 201 "$(post "$ADMIN" /commands/change_policy "$(polbody "$R5")")"
echo "--- two parallel issues on one approved request: one winner"
R6=$(newreq "$ADMIN" agent1 6.0.0)
check approve-r6 200 "$(approve "$CAPP" "$R6")"
BEFORE=$(stream_count)
PIDS=
for i in 1 2 3 4; do
    curl -s -o "$WORK/par-$i" -w '%{http_code}\n' -X POST -H "Authorization: Bearer $ADMIN" -H 'content-type: application/json' -d "$(upd agent1 6.0.0 "$SHA" "$R6")" "$U/commands/update" >"$WORK/par-code-$i" &
    PIDS="$PIDS $!"
done
wait $PIDS
check parallel-201-count 1 "$(cat "$WORK"/par-code-* | grep -c '^201$')"
check parallel-403-count 3 "$(cat "$WORK"/par-code-* | grep -c '^403$')"
check stream-one-more $((BEFORE + 1)) "$(stream_count)"
echo "--- the criticality is read at the issue"
check low-agent-issued 201 "$(post "$ADMIN" /commands/update "$(upd agent2 1.0.3)")"
psql_run "UPDATE cmdb_attributes SET value = 'critical' WHERE tenant = 'lab' AND asset = 'web-low' AND name = 'criticality'"
check raised-asset-needs-approval 403 "$(post "$ADMIN" /commands/update "$(upd agent2 1.0.4)")"
psql_run "UPDATE cmdb_attributes SET value = 'low' WHERE tenant = 'lab' AND asset = 'web-low' AND name = 'criticality'"
echo "--- 17 approvals stored: refused with its own reason"
R7=$(newreq "$ADMIN" agent1 7.0.0)
psql_run "INSERT INTO remote_shell_approvals (tenant, request_id, approver, approved_at, request_created_at) SELECT 'lab', '$R7', 'user' || g, extract(epoch from now())::bigint, r.created_at FROM generate_series(1, 17) g, remote_shell_requests r WHERE r.tenant = 'lab' AND r.request_id = '$R7'"
check seventeen-approvals 403 "$(post "$ADMIN" /commands/update "$(upd agent1 7.0.0 "$SHA" "$R7")")"
check r7-not-consumed pending "$(psql_run "SELECT state FROM remote_shell_requests WHERE tenant = 'lab' AND request_id = '$R7'")"
echo "--- the criticality store is unavailable: 503, never low"
psql_run "ALTER TABLE cmdb_attributes RENAME TO cmdb_attributes_away"
check store-down 503 "$(post "$ADMIN" /commands/update "$(upd agent2 1.0.5)")"
check store-down-code command_unavailable "$(code_of)"
psql_run "ALTER TABLE cmdb_attributes_away RENAME TO cmdb_attributes"
check store-back 201 "$(post "$ADMIN" /commands/update "$(upd agent2 1.0.6)")"
echo "--- stream and sequences"
FINAL=$(stream_count)
check stream-total 8 "$FINAL"
echo "--- audit"
AUDIT=$(cat "$WORK/audit.log")
grep '"command.issue"' "$WORK/audit.log" | jq -c '{outcome, target, action: .action, p: .parameters}' 2>/dev/null | head -40
contains audit-approval-request "$R1" "$AUDIT"
contains audit-approved-by '"approved_by":"capp"' "$(tr -d ' ' <<<"$AUDIT")"
contains audit-criticality-critical '"criticality":"critical"' "$(tr -d ' ' <<<"$AUDIT")"
contains audit-criticality-low '"criticality":"low"' "$(tr -d ' ' <<<"$AUDIT")"
for reason in no_request request_mismatch request_used approval_invalid too_many_approvals command_unavailable; do
    contains "audit-reason-$reason" "\"reason\":\"$reason\"" "$(tr -d ' ' <<<"$AUDIT")"
done
absent audit-no-seed "$(cat "$WORK/release.seed")" "$AUDIT"
absent log-no-seed "$(cat "$WORK/policy.seed")" "$(cat "$WORK/platform.log")"
absent audit-no-policy-text poll_seconds "$AUDIT"
echo "failures: $failures"
exit "$failures"
