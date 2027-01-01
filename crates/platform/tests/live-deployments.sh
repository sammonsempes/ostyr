#!/bin/bash
# Run as root on the datastore-pair client VM: the platform `deployments` module over real PostgreSQL and NATS JetStream (R02D7).
# Usage: NATS_PASSWORD=<admin password> live-deployments.sh <bin-dir with ostyr-platform and the deploy_serve example> <fresh database>
set -uo pipefail
BIN=$1
DATABASE=$2
NATS=$(command -v nats || echo /usr/local/share/ostyr-lab/client/nats)
ORDERS_PASSWORD=$NATS_PASSWORD
WORK=$(mktemp -d)
API_PID=
trap '[[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null; rm -rf "$WORK"' EXIT
set -a
. /etc/ostyr-lab/datastore.env
set +a
NATS_PASSWORD=$ORDERS_PASSWORD
umask 077
failures=0
trap '' PIPE
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [${3:0:1500}]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2]"; failures=$((failures + 1)); fi; }
printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
printf '%s' "$NATS_PASSWORD" >"$WORK/nats.password"
cat >"$WORK/pg.yaml" <<EOT
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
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
# Nothing answers there: the outcomes of real agents are proved by live-deploy-outcome.sh.
cat >"$WORK/events.yaml" <<EOT
url: https://$DATASTORE_DOMAIN:1
user: outcome_reader
password_file: $WORK/pg.password
ca_file: $DATASTORE_CA
database: ostyr
timeout_ms: 11000
EOT
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA"
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" "$@"; }
N() { NATS_PASSWORD="$NATS_PASSWORD" "$NATS" --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$DATASTORE_CA" --user "$NATS_USER" "$@"; }
stream_new() {
    N stream rm orders -f >/dev/null 2>&1
    N stream add orders --subjects 'orders.>' --storage file --retention limits --max-msgs-per-subject 64 --discard old --defaults >/dev/null 2>&1
}
orders() { N stream info orders --json | jq .state.messages; }
stream_new
check stream-empty 0 "$(orders)"
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
for name in routine deploy; do seed >"$WORK/$name.seed"; done
cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $(pub "$(cat "$WORK/routine.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [ping, collect_status]
  - id: deploy-1
    class: sensitive
    public_key: $(pub "$(cat "$WORK/deploy.seed")")
    not_before: 0
    not_after: 4000000000
    actions: [deploy_package]
EOT
cat >"$WORK/roles.json" <<'JSON'
[
{"name":"deployer","permissions":["deployment.run","deployment.read","command.ping"]},
{"name":"viewer","permissions":["deployment.read"]}
]
JSON
head -c 32 /dev/urandom >"$WORK/store.key"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
printf 'client-secret' >"$WORK/oidc.secret"
printf 'login-client-token' >"$WORK/login.token"
cat >"$WORK/oidc.yaml" <<'EOT'
issuer: https://idp.lab.invalid
client_id: lab
client_secret: vault://kv/oidc
redirect_url: https://ostyr.lab.invalid/auth/oidc/callback
groups_claim: urn:zitadel:iam:org:project:roles
organisation_id: "123"
mfa_amr: [mfa]
role_map:
  soc-analysts: [analyst]
EOT
cat >"$WORK/zitadel.yaml" <<EOT
base_url: https://idp.lab.invalid
login_base_uri: https://login.lab.invalid/login
organisation_id: "123"
tenant: lab
decoy_user: decoy
login_client_token_file: $WORK/login.token
rp_id: lab.invalid
rp_origin: https://ostyr.lab.invalid
EOT
file_with() {
    cat >"$WORK/deployments.yaml.new" <<EOT
tenant: $1
deployments:
  - name: nginx-security
    manager: apt
    package: nginx
    version: $2
    service: nginx.service
    settle_seconds: 30
    stop_after_failures: 1
    waves:
      - devices:
          - pilot-1
          - pilot-2
        soak_seconds: 3600
      - devices:
          - srv-1
          - srv-2
  - name: other-tool
    manager: apt
    package: jq
    version: 1.7.1
    waves:
      - devices:
          - pilot-3
EOT
    mv "$WORK/deployments.yaml.new" "$WORK/deployments.yaml"
}
file_with lab 1.26.3
for spec in "oidc:9 deployer" "oidc:12 deployer" "oidc:10 viewer" "oidc:11 analyst"; do
    set -- $spec
    "$BIN/deploy_serve" account "$WORK/accounts.json" "$1" "$2" || failures=$((failures + 1))
done
PORT=$((20000 + $$ % 20000))
U=http://127.0.0.1:$PORT
module() {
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
  oidc: $WORK/oidc.yaml
  oidc_secret_file: $WORK/oidc.secret
  zitadel_login: $WORK/zitadel.yaml
  rate_max_requests: 100000
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.deploy_seed_file: $WORK/deploy.seed
  commands.deploy_key_id: deploy-1
  deployments.file: $WORK/deployments.yaml
  events.settings_file: $WORK/events.yaml
EOT
}
MODULES="commands, remote_shell, events, deployments"
D9=$(printf '%064x' 9)
D12=$(printf '%064x' 12)
V10=$(printf '%064x' 10)
A11=$(printf '%064x' 11)
mkfifo "$WORK/feed"
start() {
    setsid timeout 1500 "$BIN/deploy_serve" "$WORK/module.yaml" >"$WORK/platform-$1.log" 2>&1 <"$WORK/feed" &
    API_PID=$!
    exec 7>"$WORK/feed"
    for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
    curl -s -o /dev/null "$U/health" || { echo "FAIL start-$1: not serving"; tail -n 3 "$WORK/platform-$1.log"; exit 1; }
    LOG="$WORK/platform-$1.log"
    login
}
# A session is checked again with its provider once it is 5 seconds old, and the lab has none: every call plants fresh ones.
login() {
    held=$(grep -c '^session oidc:11' "$LOG")
    printf 'session oidc:9 %s\nsession oidc:12 %s\nsession oidc:10 %s\nsession oidc:11 %s\n' "$D9" "$D12" "$V10" "$A11" >&7
    for _ in $(seq 1 100); do [[ $(grep -c '^session oidc:11' "$LOG") -gt $held ]] && break; sleep 0.1; done
}
seeded() { for _ in $(seq 1 100); do grep -q "^$1" "$WORK/platform-$2.log" && break; sleep 0.1; done; }
stop() {
    kill -INT "-$API_PID" 2>/dev/null
    timeout 60 tail --pid="$API_PID" -f /dev/null
    exec 7>&-
    API_PID=
}
refuse() {
    module "$2"
    [[ -n "$3" ]] && sed -i "/$3/d" "$WORK/module.yaml"
    out=$(timeout 30 "$BIN/ostyr-platform" "$WORK/module.yaml" 2>&1 </dev/null)
    check "$1-exit" 1 "$?"
    contains "$1-names" "$4" "$out"
}
http() { login; curl -s -o "$WORK/body" -w '%{http_code}' -X "$1" ${3:+-H "authorization: Bearer $3"} -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
word() { jq -r '.error.code // empty' "$WORK/body"; }
RUN=1
# request <token> <user> <deployment> <digest> <age>: a real request through its route, then the passkey proof; sets ID
request() {
    http POST /access-requests/deployment "$1" "{\"deployment\":\"$3\",\"digest\":\"$4\"}" >/dev/null
    ID=$(jq -r '.request_id // empty' "$WORK/body")
    [[ -n "$5" ]] && printf 'proof %s %s %s\n' "$2" "$ID" "$5" >&7 && seeded "proof $2 $ID" "$RUN"
}
advance() { http POST "/deployments/$1/advance" "$2" "{\"digest\":\"$3\",\"request_id\":\"$4\"}"; }
digest_of() { http GET "/deployments/$1" "$D9" >/dev/null; jq -r .digest "$WORK/body"; }
rows() { sql -c "SELECT string_agg(device || '=' || state || coalesce(':' || reason, ''), ' ' ORDER BY device) FROM deployment_runs WHERE tenant = 'lab' AND deployment = '$1' AND digest = '$2'"; }
used() { sql -c "SELECT state FROM remote_shell_requests WHERE request_id = '$1'"; }
wait_digest() { for _ in $(seq 1 100); do NEW=$(digest_of "$1"); [[ "$NEW" != "$2" ]] && break; sleep 0.2; done; }

echo "--- max_connections"
echo "max_connections: $(sql -c 'SHOW max_connections')"
echo "--- start refusals"
refuse needs-shell "commands, deployments" "" "needs the remote_shell module"
refuse needs-commands "remote_shell, deployments" "" "needs the commands module"
refuse needs-events "commands, remote_shell, deployments" "" "needs the events module"
refuse missing-events-settings "$MODULES" "events.settings_file" "events.settings_file"
refuse missing-file "$MODULES" "deployments.file" "deployments.file"
refuse missing-seed "$MODULES" "commands.deploy_seed_file" "commands.deploy_seed_file"
refuse missing-key-id "$MODULES" "commands.deploy_key_id" "commands.deploy_key_id"
module "$MODULES"
rows_digest() { sql -c "SELECT count(*) || ' ' || md5(string_agg(r::text, '|' ORDER BY deployment, digest, device)) FROM deployment_runs r"; }
if [[ -n "${OLD_BIN:-}" ]]; then
    echo "--- the version before: its database, filled, then taken over by this one"
    NEW_BIN=$BIN
    BIN=$OLD_BIN
    start old
    BIN=$NEW_BIN
    check old-start-function "7" "$(sql -c "SELECT pronargs FROM pg_proc WHERE proname = 'deployment_run_start'")"
    sql -c "SELECT out_status, count(*) FROM generate_series(1, 200) g, deployment_run_start('lab', 'filled', repeat('a', 64), 'd' || g, 1, 100000, 32) GROUP BY 1"
    sql -c "UPDATE deployment_runs SET state = 'failed', reason = 'no_key' WHERE device LIKE 'd1%'"
    OLD_ROWS=$(rows_digest)
    echo "rows: $OLD_ROWS"
    stop
fi
echo "--- first start"
start 1
if [[ -n "${OLD_BIN:-}" ]]; then
    check deployments-first-migration-kept 0 "$(grep '"migration applied"' "$LOG" | grep -c deployments_0001)"
    check rows-of-the-old-version-kept "$OLD_ROWS" "$(rows_digest)"
    sql -c "DELETE FROM deployment_runs"
else
    check deployments-migration-applied 1 "$(grep '"migration applied"' "$LOG" | grep -c deployments_0001)"
fi
check deployments-second-migration-applied 1 "$(grep '"migration applied"' "$LOG" | grep -c deployments_0002)"
check one-start-function "9" "$(sql -c "SELECT string_agg(pronargs::text, ',') FROM pg_proc WHERE proname = 'deployment_run_start'")"
echo "--- the stop of the store function and the one of the wave decision, on the same rows"
halts=$("$BIN/deploy_serve" cases "$WORK/module.yaml" 2>&1)
echo "$halts" | tail -5
contains one-stop-rule " different 0" "$halts"
contains first-file-audited '"config.reload"' "$(grep deployments.yaml "$WORK/audit.log" | head -1)"
echo "--- live proof: read, confirm, advance"
check list-200 200 "$(http GET /deployments "$D9")"; cat "$WORK/body"; echo
DIGEST=$(digest_of nginx-security)
check detail-200 200 "$(http GET /deployments/nginx-security "$V10")"; cat "$WORK/body"; echo
check digest-is-64-hex 64 "$(tr -dc '0-9a-f' <<<"$DIGEST" | wc -c)"
request "$D9" oidc:9 nginx-security "$DIGEST" 0
FIRST=$ID
check advance-200 200 "$(advance nginx-security "$D9" "$DIGEST" "$ID")"; cat "$WORK/body"; echo
check wave-one-issued "pilot-1 pilot-2" "$(jq -r '.issued | join(" ")' "$WORK/body")"
check rows-read-back "pilot-1=issued pilot-2=issued" "$(rows nginx-security "$DIGEST")"
sql -c "SELECT * FROM deployment_runs ORDER BY device"
check orders-in-stream 2 "$(orders)"
N stream subjects orders 2>&1
contains subject-pilot-1 orders.lab.pilot-1 "$(N stream subjects orders 2>&1)"
contains order-is-sensitive "lab:pilot-1:sensitive:" "$(N stream get orders 1 2>&1 | tr -d '\000')"
contains order-holds-the-package nginx "$(N stream get orders 1 2>&1 | tr -d '\000')"
check request-used used "$(used "$FIRST")"
record=$(grep '"deployment.advance"' "$WORK/audit.log" | tail -1)
echo "$record"
for expected in "$FIRST" "${DIGEST:0:12}" nginx.service 1.26.3 "pilot-1,pilot-2"; do contains advance-record "$expected" "$record"; done
check issue-records 2 "$(grep '"command.issue"' "$WORK/audit.log" | grep -c deploy_package)"
grep '"command.issue"' "$WORK/audit.log" | tail -1
echo "--- a second advance issues nothing"
request "$D9" oidc:9 nginx-security "$DIGEST" 0
check second-200 200 "$(advance nginx-security "$D9" "$DIGEST" "$ID")"; cat "$WORK/body"; echo
check second-nothing "0 waiting" "$(jq -r '"\(.issued | length) \(.stopped)"' "$WORK/body")"
check second-orders 2 "$(orders)"
echo "--- attack: replayed HTTP request, replayed request id"
check replay-404 "404 request_not_available" "$(advance nginx-security "$D9" "$DIGEST" "$FIRST") $(word)"
check replay-orders 2 "$(orders)"
echo "--- attack: roles"
request "$D9" oidc:9 other-tool "$(digest_of other-tool)" 0
OTHER=$(digest_of other-tool)
check viewer-advance-403 403 "$(advance other-tool "$V10" "$OTHER" "$ID")"
check analyst-read-403 403 "$(http GET /deployments "$A11")"
check no-token-401 401 "$(advance other-tool "" "$OTHER" "$ID")"
check other-user-404 "404 request_not_available" "$(advance other-tool "$D12" "$OTHER" "$ID") $(word)"
check role-refusals-burn-nothing pending "$(used "$ID")"
echo "--- attack: a request of A on B, and at another digest"
check a-on-b "403 request_mismatch" "$(advance nginx-security "$D9" "$DIGEST" "$ID") $(word)"
check other-digest "409 digest_changed" "$(advance other-tool "$D9" "$DIGEST" "$ID") $(word)"
request "$D9" oidc:9 other-tool "$DIGEST" 0
check made-at-other-digest "403 request_mismatch" "$(advance other-tool "$D9" "$OTHER" "$ID") $(word)"
request "$D9" oidc:9 A "$OTHER" 0
check capital-name-404 "404 deployment_not_found" "$(advance A "$D9" "$OTHER" "$ID") $(word)"
check capital-name-not-burnt pending "$(used "$ID")"
echo "--- attack: a caller of another tenant"
FOREIGN=$(openssl rand -hex 16)
sql -c "SELECT out_status FROM remote_shell_deployment_request_create('other', '$FOREIGN', 'oidc:9', 'other-tool', 'deployment', '$OTHER', $(date +%s), 900, 8, 256, 2048, 86400)"
printf 'proof oidc:9 %s 0\n' "$FOREIGN" >&7
seeded "proof oidc:9 $FOREIGN" "$RUN"
check foreign-request-404 "404 request_not_available" "$(advance other-tool "$D9" "$OTHER" "$FOREIGN") $(word)"
check foreign-request-not-burnt pending "$(used "$FOREIGN")"
echo "--- attack: no proof, an old proof"
request "$D9" oidc:9 other-tool "$OTHER" ""
check no-proof "403 mfa_missing" "$(advance other-tool "$D9" "$OTHER" "$ID") $(word)"
sql -c "UPDATE remote_shell_requests SET state = state WHERE request_id = '$ID'" >/dev/null 2>&1
check still-pending pending "$(used "$ID")"
request "$D12" oidc:12 other-tool "$OTHER" 0
sql -c "ALTER TABLE remote_shell_requests DISABLE TRIGGER USER" -c "UPDATE remote_shell_requests SET created_at = created_at - 400 WHERE request_id = '$ID'" -c "ALTER TABLE remote_shell_requests ENABLE TRIGGER USER"
printf 'proof oidc:12 %s 121\n' "$ID" >&7
sleep 1
check proof-too-old "403 mfa_expired" "$(advance other-tool "$D12" "$OTHER" "$ID") $(word)"
check proof-too-old-not-burnt pending "$(used "$ID")"
echo "--- attack: the generic command route"
for path in /commands/deploy_package /commands/deploy; do
    check "generic$path" 403 "$(http POST $path "$D9" '{"agent_id":"pilot-3","manager":"apt","package":"nginx","version":"1"}')"
done
check generic-orders 2 "$(orders)"
echo "--- attack: path names"
check dots-name 400 "$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -H "authorization: Bearer $D9" "$U/deployments/%2e%2e")"
check slash-name 400 "$(http GET /deployments/a%2Fb "$D9")"
check unknown-name 404 "$(http GET /deployments/nope "$D9")"
check query-400 400 "$(http GET '/deployments?tenant=other' "$D9")"
check big-body 413 "$(http POST /deployments/other-tool/advance "$D9" "$(head -c 3000 /dev/zero | tr '\0' x)")"
echo "--- attack: ten advances in parallel on one deployment, one confirmation, then four confirmations"
request "$D9" oidc:9 other-tool "$OTHER" 0
login
for i in $(seq 1 10); do
    curl -s -o "$WORK/par-$i" -w '%{http_code}\n' -X POST -H "authorization: Bearer $D9" -d "{\"digest\":\"$OTHER\",\"request_id\":\"$ID\"}" "$U/deployments/other-tool/advance" >"$WORK/code-$i" &
    pids[i]=$!
done
wait "${pids[@]}"
sort "$WORK"/code-* | uniq -c
check one-winner 1 "$(cat "$WORK"/code-* | grep -c 200)"
check parallel-orders 3 "$(orders)"
check parallel-rows "pilot-3=issued" "$(rows other-tool "$OTHER")"
sql -c "DELETE FROM deployment_runs WHERE deployment = 'other-tool'"
for i in 1 2 3 4; do request "$D12" oidc:12 other-tool "$OTHER" 0; ids[i]=$ID; done
login
for i in 1 2 3 4; do
    curl -s -o "$WORK/par-$i" -X POST -H "authorization: Bearer $D12" -d "{\"digest\":\"$OTHER\",\"request_id\":\"${ids[i]}\"}" "$U/deployments/other-tool/advance" &
    pids[i]=$!
done
wait "${pids[@]:0:4}"
cat "$WORK"/par-[1-4]; echo
check four-confirmations-one-order 4 "$(orders)"
echo "--- attack: the client leaves in the middle"
sql -c "DELETE FROM deployment_runs"
request "$D9" oidc:9 nginx-security "$DIGEST" 0
login
timeout 0.02 curl -s -o /dev/null -X POST -H "authorization: Bearer $D9" -d "{\"digest\":\"$DIGEST\",\"request_id\":\"$ID\"}" "$U/deployments/nginx-security/advance"
for _ in $(seq 1 50); do [[ "$(rows nginx-security "$DIGEST")" == "pilot-1=issued pilot-2=issued" ]] && break; sleep 0.1; done
echo "request state: $(used "$ID"), rows: [$(rows nginx-security "$DIGEST")]"
absent no-row-left-issuing "=issuing" "$(rows nginx-security "$DIGEST")"
echo "--- attack: a crash left a row issuing"
sql -c "DELETE FROM deployment_runs"
STARTED=$(($(date +%s) - 60))
sql -c "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state) VALUES ('lab', 'other-tool', '$OTHER', 'pilot-3', $STARTED, 'issuing')"
request "$D9" oidc:9 other-tool "$OTHER" 0
before=$(orders)
check young-issuing-waits "200 waiting" "$(advance other-tool "$D9" "$OTHER" "$ID") $(jq -r .stopped "$WORK/body")"
sql -c "UPDATE deployment_runs SET started_at = started_at - 7300"
request "$D9" oidc:9 other-tool "$OTHER" 0
check old-issuing-stops "409 deployment_stopped" "$(advance other-tool "$D9" "$OTHER" "$ID") $(word)"
check old-issuing-row "pilot-3=failed:interrupted_issue" "$(rows other-tool "$OTHER")"
check old-issuing-not-burnt pending "$(used "$ID")"
check old-issuing-orders "$before" "$(orders)"
echo "--- attack: the row cap filled by the tenant, and by another tenant"
sql -c "DELETE FROM deployment_runs"
for owner in other lab; do
    sql -c "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason) SELECT '$owner', 'old', repeat('a', 64), 'd' || g, 1, 'failed', 'no_key' FROM generate_series(1, 100000) g"
    request "$D12" oidc:12 other-tool "$OTHER" 0
    if [[ $owner == other ]]; then
        check other-tenant-cap-does-not-count 200 "$(advance other-tool "$D12" "$OTHER" "$ID")"
        sql -c "DELETE FROM deployment_runs WHERE tenant = 'lab'"
    else
        check own-cap "503 run_rows_full" "$(advance other-tool "$D12" "$OTHER" "$ID") $(word)"
    fi
done
echo "--- the plans, autovacuum off and statistics from before the 99 000 rows"
sql <<SQL
ALTER TABLE deployment_runs SET (autovacuum_enabled = false);
TRUNCATE deployment_runs;
ANALYZE deployment_runs;
INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason) SELECT 'lab', 'd' || (g % 100), repeat('a', 64), 'd' || g, 1, 'failed', 'no_key' FROM generate_series(1, 99000) g;
INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state) SELECT 'lab', 'busy' || g, repeat('b', 64), 'pilot-3', 1, 'issuing' FROM generate_series(1, 31) g;
INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, sequence, issued_at, expires_at) SELECT 'lab', 'crowd' || r, repeat('c', 64), 'w' || g, 1, 'issued', 1, 1, 61 FROM generate_series(1, 30) r, generate_series(1, 1000) g;
INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason, sequence, issued_at, expires_at, finished_at) SELECT 'lab', 'silent', repeat('d', 64), 's' || g, 1, 'failed', 'no_outcome', 1, 1, 61, 9000 FROM generate_series(1, 1000) g;
SELECT string_agg('w' || g, ',') AS many FROM generate_series(1, 1000) g \\gset
SET plan_cache_mode = force_generic_plan;
PREPARE run_read(text, text, text) AS SELECT device, state, reason, sequence, started_at, issued_at, finished_at FROM deployment_runs WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 ORDER BY device LIMIT 1025;
PREPARE counts(text, text, text) AS SELECT state, reason, count(*) FROM deployment_runs WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 GROUP BY state, reason ORDER BY state, reason;
PREPARE cap(text, bigint) AS SELECT count(*) FROM (SELECT 1 FROM deployment_runs r WHERE r.tenant = \$1 LIMIT \$2) held;
PREPARE device_cap(text, text, bigint) AS SELECT count(*) FROM (SELECT 1 FROM deployment_runs r WHERE (r.tenant || '') = \$1 AND r.device = \$2 AND r.finished_at IS NULL AND (r.state <> 'failed' OR r.sequence IS NOT NULL OR r.reason = 'interrupted_issue') LIMIT \$3) held;
PREPARE halted(text, text, text, bigint, text) AS SELECT count(*) > \$4 OR coalesce(bool_or(r.reason = ANY (string_to_array(\$5, ','))), false) FROM deployment_runs r WHERE r.tenant = \$1 AND r.deployment = \$2 AND r.digest = \$3 AND r.state = 'failed';
PREPARE late(text, text, text) AS SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND state = 'failed' AND reason IN ('no_outcome', 'publish_unconfirmed') AND finished_at IS NOT NULL ORDER BY device LIMIT 1024;
PREPARE late_failed(text, text, text, text, bigint, bigint, text) AS UPDATE deployment_runs SET reason = \$7, finished_at = \$6 WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND device = \$4 AND sequence = \$5 AND state = 'failed' AND reason IN ('no_outcome', 'publish_unconfirmed') AND finished_at IS NOT NULL RETURNING device;
PREPARE mark(text, text, text, text, bigint, bigint, bigint) AS UPDATE deployment_runs SET state = 'issued', sequence = \$5, issued_at = \$6, expires_at = \$7 WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND device = \$4 AND state = 'issuing' RETURNING device;
PREPARE open_rows(text, text, text) AS SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND finished_at IS NULL AND (state = 'issued' OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) ORDER BY device LIMIT 1024;
PREPARE older(text, text, text, text, bigint, bigint) AS SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs WHERE (tenant || '') = \$1 AND finished_at IS NULL AND (device IN (SELECT unnest(string_to_array(\$4, ',')))) IS TRUE AND (deployment, digest) <> (\$2, \$3) AND (state IN ('issuing', 'issued') OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) AND coalesce(expires_at, started_at + \$5) < \$6 ORDER BY coalesce(expires_at, started_at + \$5), device, deployment, digest LIMIT 32;
PREPARE succeeded(text, text, text, text, bigint, bigint) AS UPDATE deployment_runs SET state = 'succeeded', reason = NULL, finished_at = \$6 WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND device = \$4 AND sequence = \$5 AND (state = 'issued' OR (state = 'failed' AND reason = 'publish_unconfirmed' AND finished_at IS NULL)) RETURNING device;
PREPARE closed(text, text, text, text, bigint) AS UPDATE deployment_runs SET state = 'failed', reason = coalesce(reason, 'interrupted_issue'), finished_at = \$5 WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND device = \$4 AND finished_at IS NULL AND (state = 'issuing' OR (state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))) RETURNING device;
PREPARE stale(text, text, text, bigint) AS UPDATE deployment_runs SET state = 'failed', reason = 'interrupted_issue' WHERE tenant = \$1 AND deployment = \$2 AND digest = \$3 AND state = 'issuing' AND started_at < \$4 RETURNING device;
\echo == generic plans
EXPLAIN (ANALYZE, BUFFERS) EXECUTE run_read('lab', 'd7', repeat('a', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE counts('lab', 'd7', repeat('a', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE cap('lab', 100000);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE device_cap('lab', 'pilot-3', 32);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE open_rows('lab', 'crowd1', repeat('c', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE halted('lab', 'silent', repeat('d', 64), 5, 'interrupted,rollback_failed');
EXPLAIN (ANALYZE, BUFFERS) EXECUTE late('lab', 'silent', repeat('d', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE older('lab', 'crowd1', repeat('c', 64), :'many', 7260, 9000);
BEGIN;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE mark('lab', 'busy1', repeat('b', 64), 'pilot-3', 1, 1, 1);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE stale('lab', 'busy2', repeat('b', 64), 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE succeeded('lab', 'crowd2', repeat('c', 64), 'w1', 1, 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE closed('lab', 'busy3', repeat('b', 64), 'pilot-3', 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE late_failed('lab', 'silent', repeat('d', 64), 's7', 1, 9001, 'interrupted');
ROLLBACK;
SET plan_cache_mode = force_custom_plan;
\echo == custom plans
EXPLAIN (ANALYZE, BUFFERS) EXECUTE run_read('lab', 'd7', repeat('a', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE counts('lab', 'd7', repeat('a', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE cap('lab', 100000);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE device_cap('lab', 'pilot-3', 32);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE open_rows('lab', 'crowd1', repeat('c', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE halted('lab', 'silent', repeat('d', 64), 5, 'interrupted,rollback_failed');
EXPLAIN (ANALYZE, BUFFERS) EXECUTE late('lab', 'silent', repeat('d', 64));
EXPLAIN (ANALYZE, BUFFERS) EXECUTE older('lab', 'crowd1', repeat('c', 64), :'many', 7260, 9000);
BEGIN;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE mark('lab', 'busy1', repeat('b', 64), 'pilot-3', 1, 1, 1);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE stale('lab', 'busy2', repeat('b', 64), 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE succeeded('lab', 'crowd2', repeat('c', 64), 'w1', 1, 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE closed('lab', 'busy3', repeat('b', 64), 'pilot-3', 5);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE late_failed('lab', 'silent', repeat('d', 64), 's7', 1, 9001, 'interrupted');
ROLLBACK;
SQL
echo "--- one agent's own cap: 31 unconfirmed, one more fits, the next is refused"
sql -c "DELETE FROM deployment_runs WHERE deployment LIKE 'crowd%' OR deployment = 'silent'"
STOP_WORDS=rollback_failed,interrupted,protected_package_lost,interrupted_issue,outcome_conflict
start_of() { sql -c "SELECT out_status FROM deployment_run_start('lab', '$1', repeat('c', 64), 'pilot-3', 1, 100000, 32, 0, '$STOP_WORDS')"; }
check thirty-second started "$(start_of n1)"
check thirty-third device_full "$(start_of n2)"
check same-row-twice taken "$(start_of n1)"
sql -c "UPDATE deployment_runs SET state = 'failed', reason = 'no_key' WHERE deployment = 'n1'"
check never-left-does-not-count started "$(start_of n2)"
sql -c "TRUNCATE deployment_runs"
sql -c "ALTER TABLE deployment_runs RESET (autovacuum_enabled)"
echo "--- the table refuses a row that says two things"
for values in "'issued', NULL" "'failed', NULL" "'done', NULL" "'issuing', 'no_key'" "'failed', 'Bad word'"; do
    out=$(sql -c "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason) VALUES ('lab', 'x', repeat('a', 64), 'd', 1, $values)" 2>&1)
    contains "check-$values" "violates check constraint" "$out"
done
echo "--- twenty sessions start one row"
for i in $(seq 1 20); do start_of race >"$WORK/race-$i" & pids[i]=$!; done
wait "${pids[@]}"
check race-one-start 1 "$(cat "$WORK"/race-* | grep -c started)"
sql -c "TRUNCATE deployment_runs"
echo "--- the orders stream is gone"
N stream rm orders -f >/dev/null 2>&1
request "$D9" oidc:9 nginx-security "$DIGEST" 0
[[ -z "$ID" ]] && cat "$WORK/body"
advance nginx-security "$D9" "$DIGEST" "$ID"; echo; cat "$WORK/body"; echo
echo "rows: $(rows nginx-security "$DIGEST")"
absent no-stream-issued-nothing "=issued" "$(rows nginx-security "$DIGEST")"
stream_new
sql -c "TRUNCATE deployment_runs"
sql -c "ALTER TABLE remote_shell_requests DISABLE TRIGGER USER" -c "DELETE FROM remote_shell_requests" -c "ALTER TABLE remote_shell_requests ENABLE TRIGGER USER"
echo "--- the file edited gives a new digest; the old confirmation is refused"
request "$D9" oidc:9 nginx-security "$DIGEST" 0
OLD_ID=$ID
file_with lab 1.26.4
wait_digest nginx-security "$DIGEST"
check new-digest 1 "$([[ "$NEW" != "$DIGEST" && ${#NEW} == 64 ]] && echo 1)"
check untouched-entry-digest "$OTHER" "$(digest_of other-tool)"
check old-digest "409 digest_changed" "$(advance nginx-security "$D9" "$DIGEST" "$OLD_ID") $(word)"
check old-request-new-digest "403 request_mismatch" "$(advance nginx-security "$D9" "$NEW" "$OLD_ID") $(word)"
check nothing-ordered 0 "$(orders)"
request "$D9" oidc:9 nginx-security "$NEW" 0
check new-run-200 200 "$(advance nginx-security "$D9" "$NEW" "$ID")"
check new-run-orders 2 "$(orders)"
echo "--- attack: a file of another tenant, a 100 000-device file, a broken file: the valid one is kept or the module says 503"
file_with other 1.26.4
for _ in $(seq 1 50); do code=$(http GET /deployments "$D9"); [[ $code != 200 ]] && break; sleep 0.2; done
echo "another tenant's file: $code $(word)"
grep '"config.reload"' "$WORK/audit.log" | tail -1 | cut -c1-600
file_with lab 1.26.4
for _ in $(seq 1 50); do [[ "$(http GET /deployments "$D9")" == 200 ]] && break; sleep 0.2; done
sed 's/pilot-3/other.pilot-3/' "$WORK/deployments.yaml" >"$WORK/dotted.yaml"
mv "$WORK/dotted.yaml" "$WORK/deployments.yaml"
sleep 2
grep '"config.reload"' "$WORK/audit.log" | tail -1 | cut -c1-500
http GET /deployments/other-tool "$D9" >/dev/null
check dotted-device-never-served pilot-3 "$(jq -r '.waves[0].devices[0].device' "$WORK/body")"
{ printf 'tenant: lab\ndeployments:\n  - name: huge\n    manager: apt\n    package: nginx\n    version: 1\n    waves:\n      - devices:\n'; seq -f '          - dev-%.0f' 1 100000; } >"$WORK/huge.yaml"
mv "$WORK/huge.yaml" "$WORK/deployments.yaml"
sleep 3
check huge-file-not-served 404 "$(http GET /deployments/huge "$D9" | sed 's/503/404/')"
grep '"config.reload"' "$WORK/audit.log" | tail -1 | cut -c1-400
file_with lab 1.26.4
for _ in $(seq 1 50); do [[ "$(http GET /deployments "$D9")" == 200 ]] && break; sleep 0.2; done
check valid-file-back "$NEW" "$(digest_of nginx-security)"
echo "--- the tenant setting is start-only"
sed -i 's/^tenant: lab/tenant: other/' "$WORK/module.yaml"
sleep 3
grep '"config.reload"' "$WORK/audit.log" | grep module.yaml | tail -1 | cut -c1-600
check tenant-kept 200 "$(http GET /deployments "$D9")"
sed -i 's/^tenant: other/tenant: lab/' "$WORK/module.yaml"
stop
echo "--- password mode"
sed -i 's/^mfa_amr: .*/mfa_amr: [pwd, otp]/' "$WORK/oidc.yaml"
sed -i '/rp_id\|rp_origin/d' "$WORK/zitadel.yaml"
RUN=2
start 2
check migrations-second-start 0 "$(grep -c '"migration applied"' "$LOG")"
check password-mode "503 step_up_unavailable" "$(advance nginx-security "$D9" "$NEW" "$ID") $(word)"
tail -2 "$LOG" | cut -c1-300
stop
absent no-seed-in-audit "$(cat "$WORK/deploy.seed")" "$(cat "$WORK/audit.log")"
absent no-seed-in-log "$(cat "$WORK/deploy.seed")" "$(cat "$WORK"/platform-*.log)"
echo "failures: $failures"
exit "$failures"
