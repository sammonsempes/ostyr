#!/bin/bash
# Run as root on the e2e-linux client VM, once the gateway relays the `orders` stream: the numbers the real agent answers raise `confirmed` (R02CS3).
# Usage: NATS_PASSWORD=<admin password> live-confirm.sh <phase> [arguments]; the phases are the functions at the end, `setup` first, in the order of the
# case. /opt/confirm holds ostyr-platform, deploy_serve (and old/deploy_serve, a build from before the tick); the databases confirm_x and confirm_y are fresh.
# ClickHouse is stopped and started on the datastore VM by the caller, between `x-store-down` and `x-store-back`.
set -uo pipefail
BIN=/opt/confirm
WORK=/opt/confirm/work
NATS=$(command -v nats || echo /usr/local/share/ostyr-lab/client/nats)
ORDERS_PASSWORD=$NATS_PASSWORD
SPOOL=/var/lib/ostyr-agent/spool
TICK=900
set -a
. /etc/ostyr-lab/datastore.env
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [${3:0:1500}]"; failures=$((failures + 1)); fi; }
stamp() { echo "--- $(date -u +%H:%M:%S) $*"; }
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA"
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "confirm_$SITE" -c "$1"; }
ch() { curl -sS --fail-with-body --max-time 30 --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$CH_URL/" --data-binary "$1"; }
N() { NATS_PASSWORD="$ORDERS_PASSWORD" "$NATS" --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$DATASTORE_CA" --user "$NATS_USER" "$@"; }

# events_settings <url> <timeout_ms>: the live settings of the events reader of this site
events_settings() {
    printf 'url: %s\nuser: outcome_reader\npassword_file: %s/reader.password\n' "$1" "$WORK" >"$HOME_DIR/events.new"
    [[ "$1" == https* ]] && echo "ca_file: $DATASTORE_CA" >>"$HOME_DIR/events.new"
    printf 'database: ostyr\ntimeout_ms: %s\n' "$2" >>"$HOME_DIR/events.new"
    mv "$HOME_DIR/events.new" "$HOME_DIR/events.yaml"
}
use() {
    SITE=$1
    HOME_DIR=$WORK/$SITE
    LOG=$HOME_DIR/platform.log
    PORT=$([[ $SITE == x ]] && echo 21081 || echo 21082)
    U=http://127.0.0.1:$PORT
}
D9=$(printf '%064x' 9)

setup() {
    mkdir -p "$WORK"
    printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
    printf '%s' "$ORDERS_PASSWORD" >"$WORK/nats.password"
    printf '%s' reader-password-lab >"$WORK/reader.password"
    ch "CREATE USER IF NOT EXISTS outcome_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
    ch "GRANT SELECT ON ostyr.events TO outcome_reader" >/dev/null
    pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
    for name in routine deploy; do openssl rand -hex 32 >"$WORK/$name.seed"; done
    local from until
    from=$(($(date +%s) - 3600))
    until=$(($(date +%s) + 600000))
    {
        echo "keys:"
        printf '  - id: routine-1\n    class: routine\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: [ping, collect_status]\n' "$(pub "$(cat "$WORK/routine.seed")")" "$from" "$until"
        printf '  - id: deploy-1\n    class: sensitive\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: [deploy_package]\n' "$(pub "$(cat "$WORK/deploy.seed")")" "$from" "$until"
    } >"$WORK/keys.yaml"
    install -m 644 "$WORK/keys.yaml" /etc/ostyr/command-keys.yaml
    echo '[{"name":"deployer","permissions":["deployment.run","deployment.read","command.ping","events.read"]}]' >"$WORK/roles.json"
    head -c 32 /dev/urandom >"$WORK/store.key"
    printf 'passwordpassword\n' >"$WORK/compromised.txt"
    printf 'client-secret' >"$WORK/oidc.secret"
    printf 'login-client-token' >"$WORK/login.token"
    printf 'issuer: https://idp.lab.invalid\nclient_id: lab\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.lab.invalid/auth/oidc/callback\ngroups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: "123"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n' >"$WORK/oidc.yaml"
    printf 'base_url: https://idp.lab.invalid\nlogin_base_uri: https://login.lab.invalid/login\norganisation_id: "123"\ntenant: lab\ndecoy_user: decoy\nlogin_client_token_file: %s/login.token\nrp_id: lab.invalid\nrp_origin: https://ostyr.lab.invalid\n' "$WORK" >"$WORK/zitadel.yaml"
    printf 'url: tls://%s:%s\ntls_first: true\nca_file: %s\nuser: %s\npassword_file: %s/nats.password\n' "$DATASTORE_DOMAIN" "$NATS_PORT" "$DATASTORE_CA" "$NATS_USER" "$WORK" >"$WORK/nats.yaml"
    printf 'tenant: lab\ndeployments:\n  - name: tick\n    manager: apt\n    package: oslab-absent\n    version: "1.0"\n    stop_after_failures: 0\n    waves:\n      - devices:\n          - agent1\n' >"$WORK/deployments.yaml"
    local site
    for site in x y; do
        use "$site"
        mkdir -p "$HOME_DIR"
        printf 'host: %s\nport: %s\ndatabase: confirm_%s\nuser: %s\npassword_file: %s/pg.password\nca_file: %s\n' "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$site" "$POSTGRES_USER" "$WORK" "$DATASTORE_CA" >"$HOME_DIR/pg.yaml"
        events_settings "$CH_URL" 11000
        "$BIN/deploy_serve" account "$HOME_DIR/accounts.json" oidc:9 deployer
        cat >"$HOME_DIR/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "commands, remote_shell, events, deployments"
  pg_settings: $HOME_DIR/pg.yaml
  accounts_store: $HOME_DIR/accounts.json
  audit_log: $HOME_DIR/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  oidc: $WORK/oidc.yaml
  oidc_secret_file: $WORK/oidc.secret
  zitadel_login: $WORK/zitadel.yaml
  rate_max_requests: 100000
  events.settings_file: $HOME_DIR/events.yaml
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.deploy_seed_file: $WORK/deploy.seed
  commands.deploy_key_id: deploy-1
  deployments.file: $WORK/deployments.yaml
EOT
    done
    systemctl stop ostyr-linux-agent
    rm -f /var/lib/ostyr-agent/command-state /var/lib/ostyr-agent/deploy-state
    systemctl start ostyr-linux-agent
    sleep 65
    check agent-active active "$(systemctl is-active ostyr-linux-agent)"
}

# start [directory of the binary]: a new process and a new log; the time it began to serve is kept for `tick`
start() {
    [[ -e "$HOME_DIR/feed" ]] || mkfifo "$HOME_DIR/feed"
    setsid timeout 2h "${1:-$BIN}/deploy_serve" "$HOME_DIR/module.yaml" >"$LOG" 2>&1 <>"$HOME_DIR/feed" &
    echo $! >"$HOME_DIR/pid"
    for _ in $(seq 1 240); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
    curl -s -o /dev/null "$U/health" || { echo "FAIL start: not serving"; tail -n 3 "$LOG"; exit 1; }
    date +%s >"$HOME_DIR/started"
    stamp "$SITE started ($(cat "$HOME_DIR/pid"))"
}
stop() {
    kill -INT "$(pgrep -P "$(cat "$HOME_DIR/pid")")"
    timeout 60 tail --pid="$(cat "$HOME_DIR/pid")" -f /dev/null
    stamp "$SITE stopped"
}
# tick <n> <margin>: waits until <margin> seconds past the n-th period of the running process
tick() {
    local left=$(($(cat "$HOME_DIR/started") + $1 * TICK + $2 - $(date +%s)))
    ((left > 0)) && sleep "$left"
    stamp "$SITE $(($(date +%s) - $(cat "$HOME_DIR/started"))) s after its start"
}
said() { grep -o '"level":"\(WARN\|INFO\)".*' "$LOG" | grep "order limit\|never issued\|confirmed order\|issued:" | cut -c1-420; }
# A session is checked again with its provider once it is 5 seconds old, and the lab has none: every call plants a fresh one.
login() {
    local held
    held=$(grep -c '^session oidc:9' "$LOG")
    printf 'session oidc:9 %s\n' "$D9" >"$HOME_DIR/feed"
    for _ in $(seq 1 100); do [[ $(grep -c '^session oidc:9' "$LOG") -gt $held ]] && break; sleep 0.1; done
}
http() { login; curl -s -o "$HOME_DIR/body" -w '%{http_code}' -X "$1" -H "authorization: Bearer $D9" -H 'content-type: application/json' ${3:+--data-binary "$3"} "$U$2"; }
ping() { http POST /commands/ping "{\"agent_id\":\"$1\"}"; echo " $(jq -c '.sequence // .error' "$HOME_DIR/body")"; }
rows() { echo "rows: $(sql "SELECT agent_id || ' ' || class || ' last=' || last || ' confirmed=' || confirmed FROM agent_command_sequences WHERE agent_id IN ('agent1', 'b-1', 'y-1') ORDER BY 1" | tr '\n' ';')"; }
row() { sql "SELECT last || '/' || confirmed FROM agent_command_sequences WHERE tenant = 'lab' AND agent_id = '$1' AND class = '$2'"; }
plant() { sql "INSERT INTO agent_command_sequences VALUES ('lab', '$1', '$2', $3, $4) ON CONFLICT (tenant, agent_id, class) DO UPDATE SET last = $3, confirmed = $4"; }
highest() { ch "SELECT max(\`agent.command.sequence\`) FROM ostyr.events WHERE tenant = 'lab' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.id\` = '$1' AND \`agent.command.key_class\` = '$2'"; }
# answered <agent> <class> <number>: waits for the line of the agent, through the gateway, NATS and the ingestion
answered() { for _ in $(seq 1 120); do [[ "$(highest "$1" "$2")" == "$3" ]] && break; sleep 0.5; done; check "answered-$1-$2" "$3" "$(highest "$1" "$2")"; }
# spool <claimed agent> <class> <number>: one outcome line sent by the machine agent1 with its own certificate, whatever it claims
spool() {
    printf '{"@timestamp":"%s","ecs":{"version":"8.17.0"},"tenant":"lab","event":{"kind":"event","category":["host"],"type":["info"],"dataset":"ostyr.agent.command","outcome":"success"},"host":{"name":"%s","id":"%s"},"agent":{"id":"%s","name":"%s","command":{"kind":"ping","key_class":"%s","sequence":%s,"issued_at":1,"reason":"ok"}}}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$1" "$1" "$1" "$2" "$3" >>"$SPOOL"
}
stored() { ch "SELECT count() FROM ostyr.events WHERE tenant = 'lab' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.id\` = 'agent1' AND \`agent.command.key_class\` = '$1' AND \`agent.command.sequence\` = $2"; }
arrived() { for _ in $(seq 1 120); do [[ "$(stored "$1" "$2")" != 0 ]] && break; sleep 0.5; done; echo "lines $1 $2 stored for agent1: $(stored "$1" "$2")"; }
round() { stop; start; sleep 8; rows; said; }

x_before() {
    use x
    start "$BIN/old"
    plant agent1 routine 890 0
    rows
    for _ in $(seq 1 11); do ping agent1; done
    contains before-refused sequence_gap "$(cat "$HOME_DIR/body")"
    answered agent1 routine 900
    rows
    check before-nothing-raises 900/0 "$(row agent1 routine)"
    stop
}
# The numbers of `x_before` stay in the window, so the same state is made above them.
x_after() {
    use x
    plant agent1 routine 1890 1000
    plant b-1 routine 900 0
    start
    sleep 8
    rows
    said
    contains stuck-is-named 'machines at the order limit' "$(said)"
    contains stuck-by-name 'b-1' "$(said | grep 'order limit')"
    for _ in $(seq 1 11); do ping agent1; done
    contains after-refused sequence_gap "$(cat "$HOME_DIR/body")"
    contains after-text 'answers are read every 15 minutes' "$(cat "$HOME_DIR/body")"
    answered agent1 routine 1900
    check not-raised-before-the-round 1900/1000 "$(row agent1 routine)"
    echo "attack 1: agent1 speaks for b-1"
    for number in 850 899 900; do spool b-1 routine "$number"; done
    check no-line-for-b-1 0 "$(sleep 10; ch "SELECT count() FROM ostyr.events WHERE \`agent.id\` = 'b-1'")"
    echo "stored under the certificate of agent1: $(ch "SELECT \`agent.id\`, \`agent.command.sequence\`, count() FROM ostyr.events WHERE tenant = 'lab' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.command.sequence\` IN (850, 899, 900) GROUP BY 1, 2 ORDER BY 2 FORMAT TSV" | tr '\t\n' ' ;')"
}
x_tick() {
    use x
    tick 1 15
    rows
    said
    check raised-by-the-round 1900/1900 "$(row agent1 routine)"
    check b-1-does-not-move 900/0 "$(row b-1 routine)"
    ping agent1
    check ping-after-the-round 1901 "$(jq .sequence "$HOME_DIR/body")"
    answered agent1 routine 1901
    echo "the repair by root: the number b-1 took last is read on the machine (900 here), then written"
    ping b-1
    contains b-1-refused sequence_gap "$(cat "$HOME_DIR/body")"
    sql "UPDATE agent_command_sequences SET confirmed = 900 WHERE tenant = 'lab' AND agent_id = 'b-1' AND class = 'routine' AND last >= 900"
    ping b-1
    check b-1-repaired 901 "$(jq .sequence "$HOME_DIR/body")"
}
x_sensitive() {
    use x
    http GET /deployments/tick >/dev/null
    local digest id before
    digest=$(jq -r .digest "$HOME_DIR/body")
    http POST /access-requests/deployment "{\"deployment\":\"tick\",\"digest\":\"$digest\"}" >/dev/null
    id=$(jq -r .request_id "$HOME_DIR/body")
    printf 'proof oidc:9 %s 0\n' "$id" >"$HOME_DIR/feed"
    for _ in $(seq 1 100); do grep -q "^proof oidc:9 $id" "$LOG" && break; sleep 0.1; done
    before=$(row agent1 routine)
    echo "advance: $(http POST /deployments/tick/advance "{\"digest\":\"$digest\",\"request_id\":\"$id\"}") $(cut -c1-200 "$HOME_DIR/body")"
    answered agent1 sensitive 1
    check sensitive-not-yet 1/0 "$(row agent1 sensitive)"
    sql "UPDATE agent_command_sequences SET confirmed = 1500 WHERE agent_id = 'agent1' AND class = 'routine'"
    sql "UPDATE agent_command_sequences SET last = 1950 WHERE agent_id = 'agent1' AND class = 'routine'"
    round
    check sensitive-raised 1/1 "$(row agent1 sensitive)"
    check routine-by-its-own-number 1950/1901 "$(row agent1 routine)"
    echo "before the deployment the routine row was $before"
}
x_silent() {
    use x
    systemctl stop ostyr-linux-agent
    for _ in 1 2 3; do ping agent1; done
    round
    check silence-raises-nothing 1953/1901 "$(row agent1 routine)"
    systemctl start ostyr-linux-agent
    sleep 4
    answered agent1 routine 1953
    ping agent1
    stop
    answered agent1 routine 1954
    date +%s >"$HOME_DIR/stopped"
    rows
}
x_missed() {
    use x
    local left=$(($(cat "$HOME_DIR/stopped") + TICK + 5 - $(date +%s)))
    ((left > 0)) && sleep "$left"
    echo "stopped for $(($(date +%s) - $(cat "$HOME_DIR/stopped"))) s"
    start
    sleep 8
    rows
    said
    check raised-at-the-first-round 1954/1954 "$(row agent1 routine)"
    echo "attack 3: an old line again, then two out of order"
    for number in 1895 1954 1903; do spool agent1 routine "$number"; done
    arrived routine 1903
    round
    check never-down 1954/1954 "$(row agent1 routine)"
}
x_store_down() {
    use x
    round
    contains store-named '"word":"store"' "$(said)"
    ping agent1
    check ping-without-the-store 1955 "$(jq .sequence "$HOME_DIR/body")"
    check nothing-raised-by-a-guess 1955/1954 "$(row agent1 routine)"
}
x_store_back() {
    use x
    answered agent1 routine 1955
    tick 1 15
    rows
    said
    check raised-once-it-is-back 1955/1955 "$(row agent1 routine)"
    contains good-again 'read again' "$(said)"
}
x_lies() {
    use x
    echo "attack 4: the routine number sent as sensitive"
    plant agent1 sensitive 50 1
    spool agent1 sensitive 40
    arrived sensitive 40
    round
    check only-its-own-sensitive-row "50/40 1955/1955" "$(row agent1 sensitive) $(row agent1 routine)"
    spool agent1 sensitive 1955
    arrived sensitive 1955
    round
    check never-above-last "50/40 1955/1955" "$(row agent1 sensitive) $(row agent1 routine)"
    contains named-for-sensitive agent1 "$(said | grep 'never issued')"
    echo "attack 2 and 7: a number above last, repeated; the true answers raise nothing any more"
    for _ in 1 2 3; do spool agent1 routine 999999; done
    arrived routine 999999
    ping agent1
    arrived routine 1956
    round
    check a-lie-stops-its-own-raise 1956/1955 "$(row agent1 routine)"
    contains the-liar-is-named '"agents":"agent1"' "$(said | grep 'never issued')"
    stop
}

# line <agent> <number>: an answered number written straight into the store
line() { ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.dataset\`, \`event.outcome\`, \`agent.id\`, \`agent.command.kind\`, \`agent.command.key_class\`, \`agent.command.sequence\`, \`agent.command.issued_at\`, \`agent.command.reason\`) VALUES ('lab', now64(3), 'ostyr.agent.command', 'success', '$1', 'ping', 'routine', $2, 1, 'ok')"; }
y_start() {
    use y
    start
    plant y-1 routine 900 0
    line y-1 700
    sleep 3
    rows
}
y_busy() {
    use y
    tick 1 -60
    python3 -I -c 'import socket, time
door = socket.create_server(("127.0.0.1", 21090))
held = [door.accept() for _ in range(4)]
time.sleep(120)' &
    local slow=$!
    sleep 1
    events_settings http://127.0.0.1:21090 300000
    sleep 5
    login
    for _ in 1 2 3 4; do curl -s -m 150 -o /dev/null -H "authorization: Bearer $D9" "$U/events/search" & done
    sleep 3
    login
    echo "a fifth read while four are held: $(curl -s -m 20 -o /dev/null -w '%{http_code}' -H "authorization: Bearer $D9" "$U/events/search")"
    tick 1 10
    rows
    said
    check a-busy-round-raises-nothing 900/0 "$(row y-1 routine)"
    contains busy-is-named '"word":"busy","detail":"events"' "$(said)"
    events_settings "$CH_URL" 11000
    wait "$slow"
}
y_free() {
    use y
    tick 2 10
    rows
    said
    check the-next-round-works 900/700 "$(row y-1 routine)"
}
# 2 000 rows to raise make the round last while three callers send 200 orders to ten of those machines.
y_orders() {
    use y
    stop
    sql "INSERT INTO agent_command_sequences SELECT 'lab', 'r-' || number, 'routine', 10, 0 FROM generate_series(1, 2000) AS number ON CONFLICT DO NOTHING"
    ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.dataset\`, \`event.outcome\`, \`agent.id\`, \`agent.command.kind\`, \`agent.command.key_class\`, \`agent.command.sequence\`, \`agent.command.issued_at\`, \`agent.command.reason\`) SELECT 'lab', now64(3), 'ostyr.agent.command', 'success', 'r-' || toString(number + 1), 'ping', 'routine', 10, 1, 'ok' FROM numbers(2000)"
    start
    login
    local caller
    rm -f "$HOME_DIR"/order-*
    for caller in 0 1 2; do
        for index in $(seq "$caller" 3 199); do
            curl -s -w ' %{http_code}\n' -X POST -H "authorization: Bearer $D9" -H 'content-type: application/json' --data-binary "{\"agent_id\":\"r-$((index % 10 + 1))\"}" "$U/commands/ping" | sed "s/^/r-$((index % 10 + 1)) /"
        done >"$HOME_DIR/order-$caller" &
        callers[caller]=$!
    done
    echo "raised when the orders began: $(sql "SELECT count(*) FROM agent_command_sequences WHERE agent_id LIKE 'r-%' AND confirmed = 10")"
    for index in $(seq 1 25); do [[ $index -gt 1 ]] && sleep 0.2; login; done
    wait "${callers[@]}"
    echo "raised when the orders ended: $(sql "SELECT count(*) FROM agent_command_sequences WHERE agent_id LIKE 'r-%' AND confirmed = 10")"
    check all-201 "200 201" "$(cat "$HOME_DIR"/order-* | awk '{print $NF}' | sort | uniq -c | xargs)"
    check no-number-twice 200 "$(cat "$HOME_DIR"/order-* | sed 's/^\(r-[0-9]*\) .*"sequence":\([0-9]*\).*/\1 \2/' | sort -u | wc -l)"
    sleep 20
    said
    check ten-machines-at-30 "10 30/10" "$(sql "SELECT count(*) || ' ' || last || '/' || confirmed FROM agent_command_sequences WHERE agent_id IN ('r-1','r-2','r-3','r-4','r-5','r-6','r-7','r-8','r-9','r-10') GROUP BY last, confirmed")"
    check all-raised 2000 "$(sql "SELECT count(*) FROM agent_command_sequences WHERE agent_id LIKE 'r-%' AND confirmed = 10")"
    stop
}

phase=${1:?usage: live-confirm.sh <phase>}
case "$phase" in
setup | x-before | y-start | x-after | y-busy | x-tick | x-sensitive | x-silent | y-free | x-missed | y-orders | x-store-down | x-store-back | x-lies) "${phase//-/_}" ;;
*) echo "unknown phase $phase" && exit 2 ;;
esac
echo "=== $phase: failures $failures"
exit "$((failures > 0))"
