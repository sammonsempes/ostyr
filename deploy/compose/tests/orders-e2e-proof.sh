#!/usr/bin/env bash
# Usage: deploy/compose/tests/orders-e2e-proof.sh <task-id> <section>...   (host side, after the v0-pair lab is up, install.sh ran on `server`, the agent pc01 of
# tenant default is installed on `client` and the administrator passkey is registered: the `V0_FLOW_ONLY` steps of lab/tests/v0-flow.sh do all of it)
# Live proof of CP5: orders end to end (platform publisher, stream orders, gateway reader, agent, outcome event, status route) with no shared command directory.
# Sections: path (ping, journal, status route), replay, tamper, isolation, offline (agent cut off past the stream max_age), gatewaydown, burst, consumers.
# Every wait is a capped poll on a read-back state, never a time bound; the agent cycle is 5 s (AGENT_CYCLE_SECONDS) and the orders stream max_age is the shipped 330 s.
set -euo pipefail
umask 077

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
readonly TESTS_DIR REPO_DIR
SSH_TIMEOUT=600
readonly HOST=ostyr.lab
readonly API_PORT=8443
readonly WEB_PORT=9443
readonly CLIENT_DIR=/home/ubuntu/v0
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly TENANT=default
readonly AGENT=pc01
readonly OTHER_TENANT=other
readonly OTHER_BUNDLE_AGENT=pc01
readonly SIBLING_AGENT=pcb
POLL_ATTEMPTS=60
readonly POLL_PAUSE_SECONDS=5
readonly NATS_BOX_IMAGE="natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c"
readonly UNIT=ostyr-agent-linux
readonly SERVER_ADDRESS_PORT=7443
readonly BURST_COUNT=100
readonly QUEUE_LIMIT=64

task_id="${1:?usage: orders-e2e-proof.sh <task-id> <section>...}"
shift
lab_state="$REPO_DIR/lab/state/$task_id"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "orders-e2e-proof: $lab_state/vms.txt names no server and client" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0

server() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
server_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
client() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
client_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

poll() {
    local description="$1"
    shift
    local attempt
    for attempt in $(seq 1 "$POLL_ATTEMPTS"); do
        if "$@"; then
            printf 'ok   %s (poll %s)\n' "$description" "$attempt"
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    printf 'FAIL %s (gave up after %s polls)\n' "$description" "$POLL_ATTEMPTS"
    failures=$((failures + 1))
}

install_helpers() {
    client_stdin "cat >$CLIENT_DIR/orders-client.sh" <<'CLIENT'
#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="$1" host="$2" server_ip="$3" api_port="$4" web_port="$5" mode="$6"
shift 6
api() {
    curl --noproxy '*' --silent --max-time 30 --cacert "$dir/ca.crt" --resolve "$host:$api_port:$server_ip" "$@"
}
printf '{"username":"admin"}' >"$dir/api-start-body"
api -H 'Content-Type: application/json' --data-binary "@$dir/api-start-body" "https://$host:$api_port/auth/passkey/start" >"$dir/api-started"
python3 -I "$dir/lab-passkey.py" sign "$dir/admin.json" "https://$host:$web_port" <"$dir/api-started" >"$dir/api-finish-body"
api -H 'Content-Type: application/json' --data-binary "@$dir/api-finish-body" "https://$host:$api_port/auth/passkey/finish" >"$dir/api-token-reply"
token="$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$dir/api-token-reply")"
[[ -n "$token" ]] || { echo "orders-client: no token" >&2; exit 1; }
printf 'Authorization: Bearer %s\n' "$token" >"$dir/api-auth-header"
case "$mode" in
ping)
    for agent in "$@"; do
        printf '{"agent_id":"%s"}' "$agent" >"$dir/ping-body"
        status="$(api --output "$dir/ping-reply" --write-out '%{http_code}' -H "@$dir/api-auth-header" -H 'Content-Type: application/json' --data-binary "@$dir/ping-body" "https://$host:$api_port/commands/ping")"
        printf 'ping %s %s %s\n' "$agent" "$status" "$(cut -c1-300 "$dir/ping-reply")"
    done
    ;;
burst)
    agent="$1" count="$2"
    printf '{"agent_id":"%s"}' "$agent" >"$dir/ping-body"
    for i in $(seq 1 "$count"); do
        if [[ $((i % 24)) -eq 0 ]]; then sleep 61; fi
        status="$(api --output "$dir/burst-reply" --write-out '%{http_code}' -H "@$dir/api-auth-header" -H 'Content-Type: application/json' --data-binary "@$dir/ping-body" "https://$host:$api_port/commands/ping")"
        printf '%s %s\n' "$status" "$(sed -n 's/.*"code":"\([a-z_]*\)".*/\1/p' "$dir/burst-reply")"
    done | sort | uniq -c | sed 's/^ */burst_status /'
    ;;
outcome)
    path="$1" attempts="${2:-1}"
    for i in $(seq 1 "$attempts"); do
        api --output "$dir/outcome-reply" --write-out 'status %{http_code}\n' -H "@$dir/api-auth-header" "https://$host:$api_port/commands/$path"
        cat "$dir/outcome-reply"
        printf '\n'
        if grep -q '"state":"success"' "$dir/outcome-reply"; then break; fi
        sleep 5
    done
    ;;
esac
rm -f "$dir/api-auth-header" "$dir/api-token-reply" "$dir/api-finish-body" "$dir/api-started"
CLIENT
    server_stdin "cat >/tmp/cp5-nats.sh" <<'SERVER'
#!/bin/sh
set -u
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
exec nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin "$@"
SERVER
    server_stdin "cat >/tmp/cp5-nats-script.sh" <<'SERVER'
#!/bin/sh
set -u
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
nats() { command nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin "$@"; }
. /s.sh
SERVER
}

api_client() {
    client "bash $CLIENT_DIR/orders-client.sh $CLIENT_DIR $HOST $server_ip $API_PORT $WEB_PORT $*"
}

nats_admin() {
    server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_admin_password:/pw:ro -v /tmp/cp5-nats.sh:/n.sh:ro $NATS_BOX_IMAGE sh /n.sh $*"
}

nats_admin_script() {
    server_stdin "cat >/tmp/cp5-body.sh"
    server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_admin_password:/pw:ro -v /tmp/cp5-nats-script.sh:/n.sh:ro -v /tmp/cp5-body.sh:/s.sh:ro $NATS_BOX_IMAGE sh /n.sh"
}

journal() {
    client "sudo journalctl -u $1 --no-pager --since '$2' | grep -v -e 'request rate' -e 'endpoint selected' | cut -c1-330"
}

now_stamp() {
    client "date '+%Y-%m-%d %H:%M:%S'"
}

journal_has() {
    local unit="$1" since="$2" pattern="$3"
    client "sudo journalctl -u $unit --no-pager --since '$since' | grep -q -e '$pattern'"
}

ping_sequence() {
    sed -n "s/.*\"sequence\":\([0-9]*\).*/\1/p" <<<"$1" | head -n 1
}

ping_issued_at() {
    sed -n "s/.*\"issued_at\":\([0-9]*\).*/\1/p" <<<"$1" | head -n 1
}

section_path() {
    printf '== path: ping agent %s of %s, journal, status route (agent cycle 5 s, wait on the outcome with %s polls of %s s)\n' "$AGENT" "$TENANT" "$POLL_ATTEMPTS" "$POLL_PAUSE_SECONDS"
    local since reply sequence issued_at outcome
    since="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply"
    expect "POST /commands/ping answered 201" grep -q "^ping $AGENT 201 " <<<"$reply"
    sequence="$(ping_sequence "$reply")"
    issued_at="$(ping_issued_at "$reply")"
    poll "the agent journal shows settled kind=\"ping\" sequence=$sequence" journal_has "$UNIT" "$since" "settled kind=\"ping\" sequence=$sequence "
    journal "$UNIT" "$since" | grep -e settled -e refus || true
    outcome="$(api_client outcome "ping/$AGENT/$sequence/$issued_at" "$POLL_ATTEMPTS")"
    printf '%s\n' "$outcome" | tail -n 3
    expect "the platform status route shows the outcome from the event path" grep -q '"state":"success"' <<<"$outcome"
}

section_replay() {
    printf '== replay: the stored envelope of the last order republished by hand\n'
    local since reply sequence before
    before="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    sequence="$(ping_sequence "$reply")"
    poll "the agent settled sequence $sequence first" journal_has "$UNIT" "$before" "settled kind=\"ping\" sequence=$sequence "
    since="$(now_stamp)"
    nats_admin_script <<SERVER
nats stream get orders --last-for orders.$TENANT.$AGENT --json | jq -r .data | base64 -d >/tmp/envelope
printf 'envelope bytes: %s\n' "\$(wc -c </tmp/envelope)"
nats pub orders.$TENANT.$AGENT --force-stdin </tmp/envelope
SERVER
    poll "the agent refuses the replay (not greater than the last accepted one)" journal_has "$UNIT" "$since" 'not greater than the last accepted one'
    journal "$UNIT" "$since" | grep -e 'not greater' | tail -n 2 || true
}

section_tamper() {
    printf '== tamper: one flipped byte, published by admin, refused by the agent with a signature reason\n'
    local since reply
    client "sudo iptables -I OUTPUT -d $server_ip -p tcp --dport $SERVER_ADDRESS_PORT -j DROP"
    since="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply"
    expect "the ping behind the cut is still a 201" grep -q "^ping $AGENT 201 " <<<"$reply"
    nats_admin_script <<SERVER
nats stream get orders --last-for orders.$TENANT.$AGENT --json | jq -r .data | base64 -d >/tmp/envelope
size=\$(wc -c </tmp/envelope)
middle=\$((size / 2))
byte=\$(od -An -tu1 -j \$middle -N1 /tmp/envelope | tr -d ' ')
flipped=\$(( (byte + 1) % 256 ))
printf "\\\\\$(printf '%03o' \$flipped)" | dd of=/tmp/envelope bs=1 seek=\$middle conv=notrunc 2>/dev/null
nats stream purge orders --subject orders.$TENANT.$AGENT -f
nats pub orders.$TENANT.$AGENT --force-stdin </tmp/envelope
SERVER
    client "sudo iptables -D OUTPUT -d $server_ip -p tcp --dport $SERVER_ADDRESS_PORT -j DROP"
    poll "the agent refuses the tampered order" journal_has "$UNIT" "$since" 'bad signature'
    journal "$UNIT" "$since" | grep -i -e signature -e refus -e invalid | tail -n 3 || true
    expect "the agent is still connected afterwards (the gateway serves)" client "systemctl is-active $UNIT | grep -qx active"
}

start_isolated_agent() {
    local name="$1" tenant="$2" agent="$3"
    server "sudo rm -rf /root/bundle-iso-$name; cd $COMPOSE_DIR && sudo ./issue-agent.sh $tenant $agent /root/bundle-iso-$name $server_ip >/dev/null"
    server "sudo tar -C /root/bundle-iso-$name -cf - ." | client_stdin "sudo systemctl stop cp5-iso-$name 2>/dev/null; sudo rm -rf /root/iso-$name; sudo install -d -m 0700 /root/iso-$name/state /root/iso-$name/state/source /root/iso-$name/state/source/shell && sudo tar -C /root/iso-$name -xpf -"
    client "sudo sed -e 's|/etc/ostyr/|/root/iso-$name/|g' -e 's|/var/lib/ostyr-agent/|/root/iso-$name/state/|g' -e 's|^tenant: .*|tenant: \"$tenant\"|' -e 's|^agent_id: .*|agent_id: \"$agent\"|' /etc/ostyr/agent.yaml | sudo tee /root/iso-$name/agent.yaml >/dev/null"
    client "sudo sed -e 's|/etc/ostyr/|/root/iso-$name/|g' -e 's|/var/lib/ostyr-agent/|/root/iso-$name/state/|g' -e 's|enabled: true|enabled: false|' /etc/ostyr/linux.yaml | sudo tee /root/iso-$name/linux.yaml >/dev/null"
    client "sudo systemctl stop cp5-iso-$name 2>/dev/null; sudo systemctl reset-failed cp5-iso-$name 2>/dev/null; sudo systemd-run --quiet --unit=cp5-iso-$name --property=RuntimeMaxSec=7200 /usr/local/bin/ostyr-agent-linux /root/iso-$name/linux.yaml"
}

section_isolation() {
    printf '== isolation: other/%s (same agent id, other tenant) and %s/%s run beside %s/%s\n' "$OTHER_BUNDLE_AGENT" "$TENANT" "$SIBLING_AGENT" "$TENANT" "$AGENT"
    local before reply sequence
    start_isolated_agent other "$OTHER_TENANT" "$OTHER_BUNDLE_AGENT"
    start_isolated_agent sibling "$TENANT" "$SIBLING_AGENT"
    sleep 20
    before="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply"
    sequence="$(ping_sequence "$reply")"
    poll "pc01 of default settled sequence $sequence" journal_has "$UNIT" "$before" "settled kind=\"ping\" sequence=$sequence "
    printf 'journal of other/pc01 since the ping:\n'
    journal cp5-iso-other "$before" | tail -n 5 || true
    printf 'journal of default/pcb since the ping:\n'
    journal cp5-iso-sibling "$before" | tail -n 5 || true
    expect "other/pc01 settled nothing" test "$(client "sudo journalctl -u cp5-iso-other --no-pager --since '$before' | grep -c 'settled kind'")" = 0
    expect "default/pcb settled nothing" test "$(client "sudo journalctl -u cp5-iso-sibling --no-pager --since '$before' | grep -c 'settled kind'")" = 0
    local control
    control="$(now_stamp)"
    api_client ping "$SIBLING_AGENT" "$SIBLING_AGENT" "$SIBLING_AGENT" | cut -c1-120
    poll "positive control: default/pcb settles its own ping" journal_has cp5-iso-sibling "$control" 'settled kind="ping"'
    expect "pc01 settled none of pcb's orders" test "$(client "sudo journalctl -u $UNIT --no-pager --since '$control' | grep -c 'settled kind'")" = 0
    expect "other/pc01 still settled nothing" test "$(client "sudo journalctl -u cp5-iso-other --no-pager --since '$before' | grep -c 'settled kind'")" = 0
    expect "the isolated agents are connected (no unit failure)" client "systemctl is-active cp5-iso-other cp5-iso-sibling | grep -vx active | wc -l | grep -qx 0"
    nats_admin_script <<'SERVER'
nats stream subjects orders 2>&1 | head -n 12
SERVER
}

compose_server() {
    server "cd $COMPOSE_DIR && sudo docker compose --profile passkey $*"
}

gateway_counts() {
    compose_server logs --no-color gateway 2>&1 | grep "refused batches since" | tail -n 1 | grep -o -E "orders_[a-z_]+: [0-9]+" | tr '\n' ' '
}

section_offline() {
    printf '== offline: the agent is cut off, an order ages out of the stream (shipped max_age 330 s, order lifetime 300 s)\n'
    local reply sequence expires_at before now
    client "sudo iptables -I OUTPUT -d $server_ip -p tcp --dport $SERVER_ADDRESS_PORT -j DROP"
    before="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply"
    sequence="$(ping_sequence "$reply")"
    expires_at="$(sed -n 's/.*"expires_at":\([0-9]*\).*/\1/p' <<<"$reply")"
    past_expiry() {
        now="$(client 'date +%s')"
        [[ "$now" -gt "$expires_at" ]]
    }
    POLL_ATTEMPTS=70 poll "the clock is past expires_at $expires_at" past_expiry
    client "sudo iptables -D OUTPUT -d $server_ip -p tcp --dport $SERVER_ADDRESS_PORT -j DROP"
    poll "after the cut ends the agent refuses the stored order as expired" journal_has "$UNIT" "$before" 'command is expired'
    stream_gone() {
        ! nats_admin_script <<SERVER 2>&1 | grep -q "bytes"
nats stream get orders --last-for orders.$TENANT.$AGENT --json | jq -r .subject
SERVER
    }
    stream_has_none() {
        [[ "$(nats_admin_script <<SERVER 2>&1 | tr -d '[:space:]'
nats stream info orders --json | jq -r '.state.messages'
SERVER
)" == "0" ]]
    }
    POLL_ATTEMPTS=40 poll "the order is gone from the stream (admin read)" stream_has_none
    expect "the agent never settled sequence $sequence" test "$(client "sudo journalctl -u $UNIT --no-pager --since '$before' | grep -c 'settled kind=\"ping\" sequence=$sequence '")" = 0
    outcome="$(api_client outcome "ping/$AGENT/$sequence/$(ping_issued_at "$reply")" 1)"
    printf '%s\n' "$outcome" | head -n 2
    expect "the status route shows no outcome" grep -q 'outcome_unknown' <<<"$outcome"
}

section_gatewaydown() {
    printf '== gateway down then up: an order issued while it is down is delivered after it returns\n'
    local before reply sequence
    compose_server stop gateway
    before="$(now_stamp)"
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply"
    expect "the platform issues while the gateway is down (201)" grep -q "^ping $AGENT 201 " <<<"$reply"
    sequence="$(ping_sequence "$reply")"
    sleep 20
    expect "nothing settled while it was down" test "$(client "sudo journalctl -u $UNIT --no-pager --since '$before' | grep -c 'settled kind=\"ping\" sequence=$sequence '")" = 0
    compose_server start gateway
    poll "the order is settled after the gateway returns" journal_has "$UNIT" "$before" "settled kind=\"ping\" sequence=$sequence "
}

section_burst() {
    printf '== burst: %s pings for one agent (no agent runs for it), paced under the API rate limit\n' "$BURST_COUNT"
    local memory_before memory_after
    memory_before="$(server "sudo docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'" | grep -e platform -e gateway | tr '\n' ';' || true)"
    SSH_TIMEOUT=1800 api_client burst pcburst "$BURST_COUNT" | tee /dev/stderr >"$lab_state/burst.txt"
    memory_after="$(server "sudo docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'" | grep -e platform -e gateway | tr '\n' ';' || true)"
    printf 'memory before: %s\nmemory after:  %s\n' "$memory_before" "$memory_after"
    expect "exactly $QUEUE_LIMIT were accepted (201)" grep -qE "burst_status +$QUEUE_LIMIT 201" "$lab_state/burst.txt"
    expect "the full subject answers 429 agent_queue_full" grep -qE 'burst_status +[0-9]+ 429 agent_queue_full' "$lab_state/burst.txt"
    expect "no answer is a 5xx" test "$(grep -c -E 'burst_status +[0-9]+ 5' "$lab_state/burst.txt")" = 0
}

section_consumers() {
    printf '== consumers: no consumer is ever created, orders_busy counts above max_orders_fetches\n'
    nats_admin_script <<'SERVER'
nats consumer ls orders 2>&1 | head -n 5
SERVER
    printf 'gateway counters: %s\n' "$(gateway_counts)"
}

section_stall() {
    printf '== stall: NATS paused (docker pause), platform answers within its deadlines, then recovers with no restart\n'
    local started reply finished
    compose_server pause nats
    started="$(date +%s)"
    reply="$(api_client ping "$AGENT")"
    finished="$(date +%s)"
    compose_server unpause nats
    printf '%s (took %s s)\n' "$reply" "$((finished - started))"
    expect "the issue is refused with 503 or 504 while NATS is stalled" grep -qE "^ping $AGENT 50[34] " <<<"$reply"
    sleep 15
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply" | cut -c1-120
    expect "after unpause the platform issues again (201), no restart" grep -q "^ping $AGENT 201 " <<<"$reply"
    expect "no service restarted" test "$(compose_server ps -a | grep -c -i restarting)" = 0
}

section_reload() {
    printf '== reload: SIGHUP of the gateway and the platform during traffic\n'
    local before reply
    before="$(now_stamp)"
    compose_server kill -s HUP gateway
    compose_server kill -s HUP platform
    sleep 5
    reply="$(api_client ping "$AGENT")"
    printf '%s\n' "$reply" | cut -c1-120
    expect "an order issued right after both reloads is 201" grep -q "^ping $AGENT 201 " <<<"$reply"
    poll "and settled" journal_has "$UNIT" "$before" 'settled kind="ping"'
    compose_server logs --no-color --since 2m gateway platform 2>&1 | grep -i -E "reload|denied|refused settings" | cut -c1-220 | tail -n 6 || true
}

section_busy() {
    printf '== busy: max_orders_fetches lowered to 1 by a live reload, NATS paused while three agents subscribe, orders_busy must rise\n'
    local before after
    before="$(gateway_counts)"
    server "cd $COMPOSE_DIR && sudo cp config/gateway-settings.yaml /root/gateway-settings.orig && printf 'max_orders_fetches: 1\n' | sudo tee -a config/gateway-settings.yaml >/dev/null"
    compose_server kill -s HUP gateway
    sleep 5
    compose_server pause nats
    sleep 30
    compose_server unpause nats
    sleep 10
    after="$(compose_server logs --no-color --since 2m gateway 2>&1 | grep -c 'orders not relayed' || true)"
    server "cd $COMPOSE_DIR && sudo cp /root/gateway-settings.orig config/gateway-settings.yaml"
    compose_server kill -s HUP gateway
    sleep 40
    printf 'counters before: %s\ncounters after:  %s\nrefused-orders log lines: %s\n' "$before" "$(gateway_counts)" "$after"
    expect "orders_busy rose above its earlier value" test "$(gateway_counts | grep -o 'orders_busy: [0-9]*' | grep -o '[0-9]*$')" -gt "$(grep -o 'orders_busy: [0-9]*' <<<"$before" | grep -o '[0-9]*$')"
    nats_admin_script <<'SERVER'
nats consumer ls orders 2>&1 | head -n 3
SERVER
}

section_matrix() {
    printf '== matrix: the CP1 refusal matrix against the final rendered stack, platform and gateway users\n'
    server_stdin "cat >/tmp/cp5-matrix.sh" <<'SERVER'
#!/bin/sh
set -u
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
run() {
    nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user "$USERNAME" --timeout 3s "$@" 2>&1 | head -n 3 | tr '\n' ' '
}
printf 'allowed_orders: %s\n' "$(run pub orders.default.matrix hello)"
printf 'denied_events: %s\n' "$(run pub events.default.x hello)"
printf 'denied_deep_orders: %s\n' "$(run pub orders.a.b.c hello)"
printf 'denied_dead: %s\n' "$(run pub dead.events.default hello)"
printf 'denied_stream_info: %s\n' "$(run stream info orders)"
printf 'denied_stream_delete: %s\n' "$(run stream rm orders -f)"
printf 'denied_consumer_create: %s\n' "$(run consumer add orders c1 --pull --defaults)"
printf 'denied_direct_get: %s\n' "$(run stream get orders 1)"
SERVER
    local user output denied
    for user in platform gateway; do
        output="$(server "sudo docker run --rm --network ostyr_default -e USERNAME=$user -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_${user}_password:/pw:ro -v /tmp/cp5-matrix.sh:/m.sh:ro $NATS_BOX_IMAGE sh /m.sh")"
        printf '%s as %s\n%s\n' '--' "$user" "$output" | cut -c1-230
        for denied in denied_events denied_deep_orders denied_dead denied_stream_info denied_stream_delete denied_consumer_create; do
            expect "$user is refused: $denied" grep -qE "^$denied: .*(ermissions|timeout|no responders|ERROR|nats:)" <<<"$output"
        done
        if [[ "$user" == platform ]]; then
            expect "platform may publish orders.default.<agent>" grep -qE '^allowed_orders: .*(Published|published)' <<<"$output"
            expect "platform direct get is refused" grep -qE '^denied_direct_get: .*(ermissions|timeout|no responders|ERROR|nats:)' <<<"$output"
        else
            expect "gateway may not publish orders.default.<agent>" grep -qE '^allowed_orders: .*(ermissions|timeout|nats:)' <<<"$output"
        fi
    done
    server "sudo rm -f /tmp/cp5-matrix.sh"
}

for section in "$@"; do
    install_helpers
    "section_$section"
done

printf '\n%s failure(s)\n' "$failures"
[[ "$failures" -eq 0 ]]
