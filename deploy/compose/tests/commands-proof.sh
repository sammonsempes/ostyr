#!/usr/bin/env bash
# Usage: deploy/compose/tests/commands-proof.sh <task-id>   (host side, after the v0-pair lab is up, install.sh ran on `server` and the administrator passkey
# was registered on `client`, as `V0_FLOW_ONLY` steps of lab/tests/v0-flow.sh do)
# Live proof of CP5P1: the platform serves `commands`, POST /commands/ping answers 201 for the administrator (software passkey, API session through the WAF),
# the signed order is read back from the stream `orders` as the NATS admin (password through a mounted file, never argv), and the routine seed text is in no
# docker inspect, container log, saved image or init.sh output (each scan is run with a control needle that must match). Every wait is capped.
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
expect "the seed file is 65532:65532 0400 on the host" test "$(server "sudo stat -c %u:%g:%a $COMPOSE_DIR/secrets/command_routine_seed")" = "65532:65532:400"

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

printf '== the seed text is in no inspect, log, saved image or init output\n'
server "sudo install -d -m 0700 /root/cp5-scan && sudo install -m 0400 $COMPOSE_DIR/secrets/command_routine_seed /root/cp5-scan/needle && printf 'ostyr-platform\n' | sudo tee /root/cp5-scan/control-inspect >/dev/null && printf 'serving\n' | sudo tee /root/cp5-scan/control-logs >/dev/null && printf 'secrets ready\n' | sudo tee /root/cp5-scan/control-init >/dev/null"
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
    expect "$service has no seed or keys file mount" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' \$(sudo docker compose --profile passkey ps -q $service) | grep -c -e command_routine_seed -e command_keys || true")" = 0
done
expect "platform has both mounts" test "$(server "cd $COMPOSE_DIR && sudo docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' \$(sudo docker compose --profile passkey ps -q platform) | grep -o -e command_routine_seed -e command_keys | sort | tr '\n' ' '")" = "command_keys command_routine_seed "

printf '\n%s failure(s)\n' "$failures"
[[ "$failures" -eq 0 ]]
