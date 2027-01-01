#!/usr/bin/env bash
# Usage: deploy/compose/tests/commands-proof.sh <task-id>   (host side, after the v0-pair lab is up, install.sh ran on `server` and the administrator passkey
# was registered on `client`, as `V0_FLOW_ONLY` steps of lab/tests/v0-flow.sh do)
# Live proof of CP5P1: the platform serves `commands`, POST /commands/ping answers 201 for the administrator (software passkey, API session through the WAF),
# the signed order is read back from the stream `orders` as the NATS admin (password through a mounted file, never argv), and the routine seed text is in no
# docker inspect, container log, saved image or init.sh output (each scan is run with a control needle that must match). Every wait is capped.
# R0B1B: an update and a policy change on the shipped files, with the administrator's own passkey: the agent must run on `client` (flow step 3), or an update is 409.
set -euo pipefail
umask 077

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
readonly TESTS_DIR REPO_DIR
readonly SSH_TIMEOUT=600
readonly SAVE_TIMEOUT=1800
readonly HOST=ostyr.lab
readonly API_PORT=8443
readonly WEB_PORT=9443
readonly CLIENT_DIR=/home/ubuntu/v0
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly AGENT=pc01
readonly NATS_BOX_IMAGE="natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c"

task_id="${1:?usage: commands-proof.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "commands-proof: $lab_state/vms.txt names no server and client" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0

server() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

server_long() {
    local limit="$1"
    shift
    timeout "$limit" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

server_stdin() {
    timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
}

client_stdin() {
    timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"
}

client() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"
}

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

printf '== the platform serves commands\n'
expect "the platform logged serving with commands selected" server "cd $COMPOSE_DIR && sudo docker compose --profile passkey logs platform 2>&1 | grep -q 'serving'"
server "cd $COMPOSE_DIR && sudo docker compose --profile passkey logs platform 2>&1 | grep 'serving' | tail -n 2 | cut -c1-300"
expect "the platform is running and has not restarted" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{.State.Running}} {{.RestartCount}}' \$(sudo docker compose --profile passkey ps -q platform)")" = "true 0"
for seed in command_routine_seed command_update_seed command_policy_seed; do
    expect "$seed is 65532:65532 0400 on the host" test "$(server "sudo stat -c %u:%g:%a $COMPOSE_DIR/secrets/$seed")" = "65532:65532:400"
done

printf '== POST /commands/ping through the WAF as the administrator\n'
client_stdin "cat >$CLIENT_DIR/commands-client.sh" <<'CLIENT'
#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="$1" host="$2" server_ip="$3" agent="$4" api_port="$5" web_port="$6"
api() {
    curl --noproxy '*' --silent --max-time 30 --cacert "$dir/ca.crt" --resolve "$host:$api_port:$server_ip" "$@"
}
printf '{"username":"admin"}' >"$dir/api-start-body"
api -H 'Content-Type: application/json' --data-binary "@$dir/api-start-body" "https://$host:$api_port/auth/passkey/start" >"$dir/api-started"
python3 -I "$dir/lab-passkey.py" sign "$dir/admin.json" "https://$host:$web_port" <"$dir/api-started" >"$dir/api-finish-body"
api -H 'Content-Type: application/json' --data-binary "@$dir/api-finish-body" "https://$host:$api_port/auth/passkey/finish" >"$dir/api-token-reply"
token="$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$dir/api-token-reply")"
[[ -n "$token" ]] || { echo "commands-client: no token" >&2; exit 1; }
printf 'Authorization: Bearer %s\n' "$token" >"$dir/api-auth-header"
printf '{"agent_id":"%s"}' "$agent" >"$dir/ping-body"
status="$(api --output "$dir/ping-reply" --write-out '%{http_code}' -H "@$dir/api-auth-header" -H 'Content-Type: application/json' --data-binary "@$dir/ping-body" "https://$host:$api_port/commands/ping")"
printf 'ping_status %s\nping_reply %s\n' "$status" "$(cut -c1-300 "$dir/ping-reply")"
printf '{"agent_id":"%s"}' 'bad agent' >"$dir/bad-body"
bad="$(api --output /dev/null --write-out '%{http_code}' -H "@$dir/api-auth-header" -H 'Content-Type: application/json' --data-binary "@$dir/bad-body" "https://$host:$api_port/commands/ping")"
printf 'bad_agent_status %s\n' "$bad"
none="$(api --output /dev/null --write-out '%{http_code}' -H 'Content-Type: application/json' --data-binary "@$dir/ping-body" "https://$host:$api_port/commands/ping")"
printf 'no_session_status %s\n' "$none"
rm -f "$dir/api-auth-header" "$dir/api-token-reply" "$dir/api-finish-body" "$dir/api-started"
CLIENT
server "sudo cat $COMPOSE_DIR/secrets/ca.crt" | client_stdin "cat >$CLIENT_DIR/ca.crt"
ping_output="$(client "bash $CLIENT_DIR/commands-client.sh $CLIENT_DIR $HOST $server_ip $AGENT $API_PORT $WEB_PORT")"
printf '%s\n' "$ping_output"
expect "POST /commands/ping answered 201" grep -qx 'ping_status 201' <<<"$ping_output"
expect "a malformed agent id is a 400" grep -qx 'bad_agent_status 400' <<<"$ping_output"
expect "no session is refused" grep -qE '^no_session_status (401|403)$' <<<"$ping_output"

printf '== the signed order is in the stream orders (NATS admin, password through a file)\n'
server_stdin "cat >/tmp/cp5-stream-get.sh" <<'SERVER'
#!/bin/sh
set -eu
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin stream info orders >/tmp/info 2>&1 || { cat /tmp/info; exit 1; }
grep -E 'Messages:|Subjects:' /tmp/info
nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin stream get orders --last-for "orders.default.$1" | head -n 12 | cut -c1-200
SERVER
stream_output="$(server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_admin_password:/pw:ro -v /tmp/cp5-stream-get.sh:/get.sh:ro $NATS_BOX_IMAGE sh /get.sh $AGENT")"
printf '%s\n' "$stream_output"
expect "the stream orders holds a message" grep -qE 'Messages: +[1-9]' <<<"$stream_output"
expect "the message is on orders.default.$AGENT" grep -q "orders.default.$AGENT" <<<"$stream_output"

printf '== the platform NATS user stays inside orders.*.* (CP1 matrix)\n'
server_stdin "cat >/tmp/cp5-platform-matrix.sh" <<'SERVER'
#!/bin/sh
set -u
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
run() {
    nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user platform --timeout 3s "$@" 2>&1 | head -n 3
}
printf 'allowed_orders: %s\n' "$(run pub orders.default.matrix hello | tr '\n' ' ')"
printf 'denied_events: %s\n' "$(run pub events.default.x hello | tr '\n' ' ')"
printf 'denied_deep_orders: %s\n' "$(run pub orders.a.b.c hello | tr '\n' ' ')"
printf 'denied_dead: %s\n' "$(run pub dead.events.default hello | tr '\n' ' ')"
printf 'denied_stream_info: %s\n' "$(run stream info orders | tr '\n' ' ')"
printf 'denied_stream_delete: %s\n' "$(run stream rm orders -f | tr '\n' ' ')"
printf 'denied_consumer_create: %s\n' "$(run consumer add orders c1 --pull --defaults | tr '\n' ' ')"
printf 'denied_direct_get: %s\n' "$(run stream get orders 1 | tr '\n' ' ')"
SERVER
matrix_output="$(server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_platform_password:/pw:ro -v /tmp/cp5-platform-matrix.sh:/m.sh:ro $NATS_BOX_IMAGE sh /m.sh; sudo rm -f /tmp/cp5-platform-matrix.sh")"
printf '%s\n' "$matrix_output" | cut -c1-260
expect "the platform user may publish orders.default.<agent>" grep -qE '^allowed_orders: .*(Published|published)' <<<"$matrix_output"
for denied in denied_events denied_deep_orders denied_dead denied_stream_info denied_stream_delete denied_consumer_create denied_direct_get; do
    expect "the platform user is refused: $denied" grep -qE "^$denied: .*(ermissions|timeout|no responders|ERROR|nats:)" <<<"$matrix_output"
done

printf '== the text of the three mounted seeds is in no inspect, log, saved image or init output\n'
server "sudo install -d -m 0700 /root/cp5-scan && sudo cat $COMPOSE_DIR/secrets/command_routine_seed $COMPOSE_DIR/secrets/command_update_seed $COMPOSE_DIR/secrets/command_policy_seed | sudo tee /root/cp5-scan/needle >/dev/null && test \$(sudo grep -cxE '[0-9a-f]{64}' /root/cp5-scan/needle) = 3 && printf 'ostyr-platform\n' | sudo tee /root/cp5-scan/control-inspect >/dev/null && printf 'serving\n' | sudo tee /root/cp5-scan/control-logs >/dev/null && printf 'secrets ready\n' | sudo tee /root/cp5-scan/control-init >/dev/null"
inspect_corpus="sudo docker inspect \$(sudo docker ps -aq)"
log_corpus="cd $COMPOSE_DIR && sudo docker compose --profile passkey logs --no-color 2>&1"
init_corpus="cd $COMPOSE_DIR && sudo ./init.sh $HOST 2>&1"
count_of() {
    server_long "$SAVE_TIMEOUT" "$1 | sudo grep -c -F -f /root/cp5-scan/$2 || true"
}
expect "control: the inspect corpus holds its control needle" test "$(count_of "$inspect_corpus" control-inspect)" -gt 0
expect "no docker inspect holds the seed" test "$(count_of "$inspect_corpus" needle)" = 0
expect "control: the log corpus holds its control needle" test "$(count_of "$log_corpus" control-logs)" -gt 0
expect "no container log holds the seed" test "$(count_of "$log_corpus" needle)" = 0
expect "control: the init output holds its control needle" test "$(count_of "$init_corpus" control-init)" -gt 0
expect "no init.sh output holds the seed" test "$(count_of "$init_corpus" needle)" = 0
save_corpus="sudo docker save \$(sudo docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^ostyr-')"
expect "control: the saved images hold a planted control needle (the image names)" test "$(count_of "$save_corpus" control-inspect)" -gt 0
expect "no saved image holds the seed" test "$(count_of "$save_corpus" needle)" = 0
server "sudo rm -rf /root/cp5-scan /tmp/cp5-stream-get.sh"

printf '== the seed mounts reach platform only\n'
for service in web gateway nats playbooks siem metrics detection; do
    expect "$service has no seed or keys file mount" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' \$(sudo docker compose --profile passkey ps -q $service) | grep -c command_ || true")" = 0
done
expect "platform has the three seeds and the keys file, and no other seed" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' \$(sudo docker compose --profile passkey ps -q platform) | grep -oE 'command_[a-z_]+' | sort | tr '\n' ' '")" = "command_keys command_policy_seed command_routine_seed command_update_seed "

printf '== an update and a policy change on the shipped files, with the passkey of the administrator\n'
readonly ASSET=proof-pc
readonly MAP_FILE="$COMPOSE_DIR/config/command-agents.yaml"
readonly POLICY_FILE="$COMPOSE_DIR/config/policies/proof.yaml"
client_stdin "cat >$CLIENT_DIR/step-up.py" <<'CLIENT'
import json
import sys

sys.path.insert(0, sys.argv[1])
import softauth  # noqa: E402

with open(sys.argv[2], encoding="ascii") as handle:
    state = json.load(handle)
answer = softauth.assertion(json.load(sys.stdin)["options"], sys.argv[3], state)
with open(sys.argv[2], "w", encoding="ascii") as handle:
    json.dump(state, handle)
sys.stdout.write(json.dumps(answer, separators=(",", ":")))
CLIENT
client_stdin "cat >$CLIENT_DIR/orders-gate.sh" <<'CLIENT'
#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="$1" host="$2" server_ip="$3" mode="$4"
shift 4
base="https://$host:8443" origin="https://$host:9443"
api() { curl --noproxy '*' --silent --max-time 30 --cacert "$dir/ca.crt" --resolve "$host:8443:$server_ip" -H 'Content-Type: application/json' "$@"; }
case "$mode" in
login)
    printf '{"username":"admin"}' >"$dir/o-body"
    api --data-binary "@$dir/o-body" "$base/auth/passkey/start" >"$dir/o-started"
    python3 -I "$dir/lab-passkey.py" sign "$dir/admin.json" "$origin" <"$dir/o-started" >"$dir/o-finish"
    api --data-binary "@$dir/o-finish" "$base/auth/passkey/finish" | sed -n 's/.*"token":"\([^"]*\)".*/Authorization: Bearer \1/p' >"$dir/o-auth"
    grep -c '^Authorization: Bearer .' "$dir/o-auth"
    ;;
post)
    cat >"$dir/o-body"
    api -H "@$dir/o-auth" --output "$dir/o-reply" --write-out '%{http_code}' --data-binary "@$dir/o-body" "$base$1"
    printf ' %s %s\n' "$(sed -n 's/.*"code":"\([a-z_]*\)".*/\1/p' "$dir/o-reply")" "$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$dir/o-reply")"
    ;;
passkey)
    : >"$dir/o-body"
    begun="$(api -H "@$dir/o-auth" --output "$dir/o-begun" --write-out '%{http_code}' --data-binary "@$dir/o-body" "$base/access-requests/command/$1/$2/step-up/begin")"
    python3 -I "$dir/step-up.py" "$dir" "$dir/admin.json" "$origin" <"$dir/o-begun" >"$dir/o-assertion" || true
    printf '%s %s\n' "$begun" "$(api -H "@$dir/o-auth" --output "$dir/o-reply" --write-out '%{http_code}' --data-binary "@$dir/o-assertion" "$base/access-requests/command/$1/$2/step-up/complete")"
    ;;
esac
CLIENT
gate() { client_stdin "bash $CLIENT_DIR/orders-gate.sh $CLIENT_DIR $HOST $server_ip $*"; }
platform_id() { server "cd $COMPOSE_DIR && sudo docker compose --profile passkey ps -q platform"; }
class_reloads() { server "sudo docker cp -q $platform:/var/lib/ostyr/audit.log - | tar -xO | grep '\"config.reload\"' | grep -c 'criticality.$ASSET' || true"; }
orders_held() {
    server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_admin_password:/pw:ro -v /tmp/r0b1b-last.sh:/s.sh:ro $NATS_BOX_IMAGE sh /s.sh orders.default.$AGENT"
}
# answers <expected> <path> <body>: the status and the code; the id of a new request stays in $request.
answers() {
    local got
    got="$(gate post "$2" <<<"$3")"
    if [[ "$1" == "201 -" ]]; then request="$(cut -d' ' -f3 <<<"$got")"; fi
    got="$(awk '{print $1, ($2 ~ /^[a-z_]+$/ && $2 !~ /^[0-9a-f]{32}$/ ? $2 : "-")}' <<<"$got")"
    expect "POST $2 answers $1 (got $got)" test "$got" = "$1"
}
write_map() { printf 'tenant: default\nagents:\n  - agent_id: %s\n    asset: %s\n%s' "$AGENT" "$ASSET" "$1" | server_stdin "sudo tee $MAP_FILE >/dev/null"; }
body_of() {
    if [[ "$1" == update ]]; then
        printf '{"agent":"%s","version":"9.9.%s","sha256":"%064d","size":1000,"release_signature":"%0128d"%s}' "$AGENT" "$2" 0 0 "$3"
    else
        printf '{"agent":"%s","version":%s,"policy_name":"proof"%s}' "$AGENT" "$2" "$3"
    fi
}
server_stdin "cat >/tmp/r0b1b-last.sh" <<'SERVER'
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin stream get orders --last-for "$1" 2>/dev/null | sed -n 's/^Item: orders#\([0-9]*\) .*/\1/p'
SERVER
platform="$(platform_id)"
started="$(server "sudo docker inspect -f '{{.State.StartedAt}}' $platform")"
server "sudo cp $MAP_FILE /tmp/r0b1b-map"
printf 'settings:\n  poll_millis: 1500\n' | server_stdin "sudo tee $POLICY_FILE >/dev/null && sudo chmod 0644 $POLICY_FILE"
expect "the administrator signs in with the passkey" test "$(gate login </dev/null)" = 1
write_map ''
sleep 5
for action in update change_policy; do
    answers "201 -" "/commands/$action/requests" "$(body_of "$action" 1 ',"ticket":"CHG-1"')"
    expect "$action: the passkey is accepted" test "$(gate passkey "$action" "$request" </dev/null)" = "200 200"
    answers "403 approval_required" "/commands/$action" "$(body_of "$action" 1 ",\"request_id\":\"$request\"")"
done
before="$(class_reloads)"
write_map $'    criticality: high\n'
for attempt in $(seq 1 30); do
    [[ "$(class_reloads)" -gt "$before" ]] && break
    sleep 1
done
expect "the class written by hand is read without a restart (attempt $attempt)" test "$(class_reloads)" -gt "$before"
for action in update change_policy; do
    before="$(orders_held)"
    answers "403 approval_required" "/commands/$action" "$(body_of "$action" 2 '')"
    answers "201 -" "/commands/$action/requests" "$(body_of "$action" 2 ',"ticket":"CHG-2"')"
    answers "403 step_up_required" "/commands/$action" "$(body_of "$action" 2 ",\"request_id\":\"$request\"")"
    expect "$action: nothing left so far (last order ${before:-none})" test "$(orders_held)" = "$before"
    expect "$action: the passkey is accepted" test "$(gate passkey "$action" "$request" </dev/null)" = "200 200"
    confirmed="$request"
    answers "201 -" "/commands/$action" "$(body_of "$action" 2 ",\"request_id\":\"$confirmed\"")"
    after="$(orders_held)"
    expect "$action: the order is in the stream (${before:-none}, then $after)" test "$after" -gt "${before:-0}"
    answers "403 approval_required" "/commands/$action" "$(body_of "$action" 2 ",\"request_id\":\"$confirmed\"")"
    expect "$action: the second one left nothing" test "$(orders_held)" = "$after"
done
answers "400 invalid_policy_name" /commands/change_policy/requests "{\"agent\":\"$AGENT\",\"version\":3,\"policy_name\":\"../secrets/command_update_seed\",\"ticket\":\"CHG-3\"}"
expect "the platform was not restarted" test "$(server "sudo docker inspect -f '{{.State.StartedAt}}' $(platform_id)")" = "$started"
server "sudo cp /tmp/r0b1b-map $MAP_FILE && sudo rm -f $POLICY_FILE /tmp/r0b1b-map /tmp/r0b1b-last.sh"

printf '== the package store: the gateway alone, read-only\n'
expect "the gateway mounts the package store read-only" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/var/lib/ostyr-packages\"}}{{.Source}} {{.RW}}{{end}}{{end}}' \$(sudo docker compose --profile passkey ps -q gateway)")" = "$COMPOSE_DIR/packages false"
expect "no other service mounts it" test "$(server "sudo docker ps -q | xargs sudo docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' | grep -c $COMPOSE_DIR/packages")" = 1

printf '\n%s failure(s)\n' "$failures"
[[ "$failures" -eq 0 ]]
