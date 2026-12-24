#!/bin/bash
# Run as root on the datastore-pair client VM: POST /commands/update and /commands/change_policy over real PostgreSQL and NATS JetStream (LA3F).
# Each order has a request and a passkey proof (AC2G5); the proofs are seeded through the example rd_serve, which serves the platform in its own process.
# Usage: live-update.sh <bin-dir with rd_serve and ostyr-auth> [file holding the datastore NATS admin password, when the client has none]
set -uo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
NATS=/usr/local/bin/nats
WORK=$(mktemp -d)
trap 'kill "${API_PID:-0}" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. "$ENV_FILE"
set +a
umask 077
[[ -n "${2:-}" ]] && NATS_PASSWORD=$(cat "$2")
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
N stream rm orders -f >/dev/null 2>&1
N stream add orders --subjects 'orders.>' --storage file --retention limits --max-msgs-per-subject 64 --discard old --defaults >/dev/null 2>&1
check stream-created orders "$(N stream info orders --json | sed -n 's/.*"name": "\(orders\)".*/\1/p' | head -1)"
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
printf 'dual_approval_from: critical\n' >"$WORK/approval-policy.yaml"
printf 'tenant: lab\nagents:\n  - agent_id: agent1\n    asset: web-1\n' >"$WORK/agents.yaml"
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
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:7472"
settings:
  modules: "commands"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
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
timeout 1h "$BIN/rd_serve" "$WORK/module.yaml" >"$WORK/platform.log" 2>&1 <"$WORK/feed" &
API_PID=$!
for _ in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:7472/health && break; sleep 0.5; done
U=http://127.0.0.1:7472
psql_run() { PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA" psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c "$1"; }
psql_run "INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version) VALUES ('lab', 'web-1', 'server', 'active', 1) ON CONFLICT DO NOTHING"
psql_run "INSERT INTO cmdb_attributes (tenant, asset, name, value, source) VALUES ('lab', 'web-1', 'criticality', 'low', 'declared') ON CONFLICT DO NOTHING"
ADMIN=
for _ in 1 2 3; do
    CODE=$($AUTH <<<"totp $secret")
    ADMIN=$(curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"totp_code\":\"$CODE\"}" $U/auth/login | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    [[ -n "$ADMIN" ]] && break
    sleep 31
done
RITA=$(curl -s -X POST -H "Content-Type: application/json" -d "{\"username\":\"rita\",\"password\":\"$USERPASS\"}" $U/auth/login | sed 's/.*"token":"\([^"]*\)".*/\1/')
post() { curl -s -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" -H "Content-Type: application/json" -d "$3" "$U$2"; }
SHA=$(printf 'ab%.0s' $(seq 1 32))
SIG=$(printf 'cd%.0s' $(seq 1 64))
UPDATE="{\"agent\":\"agent1\",\"version\":\"1.2.3\",\"sha256\":\"$SHA\",\"size\":1000,\"release_signature\":\"$SIG\"}"
POLICY='{"agent":"agent1","version":3,"policy_name":"web-1"}'
code_of() { sed -n 's/.*"code":"\([a-z_]*\)".*/\1/p' "$WORK/body"; }
id_of() { sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body"; }
with() { printf '%s' "${1%\}},\"$2\":\"$3\"}"; }
prove() {
    printf 'proof lab admin %s\n' "$1" >&"$FEED"
    for _ in $(seq 1 100); do grep -q "^seeded lab admin $1\$" "$WORK/platform.log" && break; sleep 0.1; done
    check "proof-seeded" 1 "$(grep -c "^seeded lab admin $1\$" "$WORK/platform.log")"
}
echo "--- request, passkey, issue"
check update-without-request 403 "$(post "$ADMIN" /commands/update "$UPDATE")"
check update-without-request-code approval_required "$(code_of)"
check policy-without-request 403 "$(post "$ADMIN" /commands/change_policy "$POLICY")"
check policy-without-request-code approval_required "$(code_of)"
check update-request 201 "$(post "$ADMIN" /commands/update/requests "$(with "$UPDATE" ticket CHG-9)")"
UPDATE_ID=$(id_of)
check policy-request 201 "$(post "$ADMIN" /commands/change_policy/requests "$(with "$POLICY" ticket CHG-9)")"
POLICY_ID=$(id_of)
check update-unconfirmed 403 "$(post "$ADMIN" /commands/update "$(with "$UPDATE" request_id "$UPDATE_ID")")"
check update-unconfirmed-code step_up_required "$(code_of)"
check policy-unconfirmed 403 "$(post "$ADMIN" /commands/change_policy "$(with "$POLICY" request_id "$POLICY_ID")")"
check policy-unconfirmed-code step_up_required "$(code_of)"
check stream-still-empty 0 "$(N stream info orders --json | sed -n 's/.*"messages": \([0-9]*\).*/\1/p' | head -1)"
sleep 6
prove "$UPDATE_ID"
prove "$POLICY_ID"
check update-201 201 "$(post "$ADMIN" /commands/update "$(with "$UPDATE" request_id "$UPDATE_ID")")"; cat "$WORK/body"; echo
check policy-201 201 "$(post "$ADMIN" /commands/change_policy "$(with "$POLICY" request_id "$POLICY_ID")")"; cat "$WORK/body"; echo
echo "--- stream"
for seq in 1 2; do N stream get orders "$seq" 2>&1 | grep -aE 'Item|Nats-Msg-Id|Subject|Received' ; done
check stream-messages 2 "$(N stream info orders --json | sed -n 's/.*"messages": \([0-9]*\).*/\1/p' | head -1)"
SUBJECTS=$(N stream subjects orders 2>&1)
echo "$SUBJECTS"
contains subject orders.lab.agent1 "$SUBJECTS"
contains msg-id-update "Nats-Msg-Id: lab:agent1:sensitive:" "$(N stream get orders 1 2>&1 | tr -d "\\000")"
contains msg-id-policy "Nats-Msg-Id: lab:agent1:sensitive:" "$(N stream get orders 2 2>&1 | tr -d "\\000")"
echo "--- refusals"
check responder-update 403 "$(post "$RITA" /commands/update "$UPDATE")"
check responder-policy 403 "$(post "$RITA" /commands/change_policy "$POLICY")"
check no-token-update 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d "$UPDATE" $U/commands/update)"
check traversal-name 400 "$(post "$ADMIN" /commands/change_policy '{"agent":"agent1","version":3,"policy_name":"../outside"}')"
check slash-name 400 "$(post "$ADMIN" /commands/change_policy '{"agent":"agent1","version":3,"policy_name":"a/b"}')"
check absent-name 404 "$(post "$ADMIN" /commands/change_policy '{"agent":"agent1","version":3,"policy_name":"nope"}')"
check symlink-name 422 "$(post "$ADMIN" /commands/change_policy '{"agent":"agent1","version":3,"policy_name":"link"}')"
absent symlink-body outside-tree-marker-7731 "$(cat "$WORK/body")"
check tenant-field 400 "$(post "$ADMIN" /commands/update "{\"agent\":\"agent1\",\"tenant\":\"b\",\"version\":\"1.2.3\",\"sha256\":\"$SHA\",\"size\":1000,\"release_signature\":\"$SIG\"}")"
check bad-agent 400 "$(post "$ADMIN" /commands/update "{\"agent\":\"x.orders\",\"version\":\"1.2.3\",\"sha256\":\"$SHA\",\"size\":1000,\"release_signature\":\"$SIG\"}")"
check big-body 413 "$(post "$ADMIN" /commands/update "$(head -c 3000 /dev/zero | tr '\0' x)")"
check stream-still-2 2 "$(N stream info orders --json | sed -n 's/.*"messages": \([0-9]*\).*/\1/p' | head -1)"
echo "--- audit"
AUDIT=$(cat "$WORK/audit.log")
contains audit-update '"command.issue"' "$AUDIT"
contains audit-name 'web-1' "$AUDIT"
DIGEST=$(sha256sum "$WORK/policies/web-1.yaml" | cut -c1-12)
contains audit-digest "$DIGEST" "$AUDIT"
absent audit-no-policy-text poll_seconds "$AUDIT"
absent audit-no-seed "$(cat "$WORK/release.seed")" "$AUDIT"
absent log-no-seed "$(cat "$WORK/policy.seed")" "$(cat "$WORK/platform.log")"
echo "failures: $failures"
exit "$failures"
