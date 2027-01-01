#!/usr/bin/env bash
# Sourced by `live-approval-passkey.sh <task-id> absent`: an update for a machine that is not there is refused by name (R02G7B), with the real agent of `client` stopped and started.
readonly ABSENT_SECONDS=135
readonly BACK_ATTEMPTS=60
# with the ping, the 8 connections the WAF takes from one source (waf-conncap.nft); the events module has 4 places
readonly LOOP_CALLS=7

agent_now() { client "sudo systemctl $1 ostyr-agent-linux; systemctl is-active ostyr-agent-linux || true"; }
# event_sql <statement>: as the user the platform reads the events with
event_sql() { server_stdin "sudo bash $GATE_DIR/beat.sh events" <<<"$1"; }
beats() { event_sql "SELECT count() FROM events WHERE tenant = 'default' AND \`agent.id\` = '$AGENT' AND \`event.dataset\` = 'ostyr.agent.beat' AND \`@timestamp\` > now64(3) - $1"; }
back() {
    local attempt
    check "the agent runs" active "$(agent_now start)"
    for attempt in $(seq 1 "$BACK_ATTEMPTS"); do
        [[ "$(beats 60)" -gt 0 ]] && break
        sleep 5
    done
    echo "     heartbeats of the last minute stored: $(beats 60) (look $attempt)"
}
gone() {
    check "the agent is stopped" inactive "$(agent_now stop)"
    sleep "$1"
    check "  heartbeats of $AGENT in the last two minutes" 0 "$(beats 120)"
}
sequences() { sql "SELECT coalesce(sum(last), 0) FROM agent_command_sequences WHERE tenant = 'default'"; }
rows() { sql "SELECT count(*) FROM remote_shell_requests WHERE tenant = 'default'"; }
last_of() { audit | grep "\"$1\"" | tail -n 1 | jq -r '"\(.outcome) \(.target) \(.parameters.reason)"'; }
note() { sent="$(stream_count)"; taken="$(sequences)"; held="$(rows)"; }
# nothing <what>: no order, no sequence and no row since the last note but those counted
nothing() { check "$1: orders, sequences, rows" "$sent $taken $held" "$(stream_count) $(sequences) $(rows)"; }
beside() { client_stdin "bash $CLIENT_DIR/gate-client.sh beside $1" <<<"$2"; }
many() { client_stdin "bash $CLIENT_DIR/gate-client.sh parallel $1 $2" <<<"$3"; }
counted() { sent=$((sent + 1)); taken=$((taken + 1)); }

# The unit refuses a stop by design (T947): a drop-in of /run, on this throwaway VM only, stands for a machine that is switched off.
client_stdin "sudo mkdir -p /run/systemd/system/ostyr-agent-linux.service.d && sudo tee /run/systemd/system/ostyr-agent-linux.service.d/lab.conf >/dev/null && sudo systemctl daemon-reload" <<<$'[Unit]\nRefuseManualStop=no'
classed high
echo "== 1. the agent stopped: the request is refused, nobody is asked for a passkey"
back
gone "$ABSENT_SECONDS"
note
check "a request" "409 machine_absent" "$(api /commands/update/requests "$(update_body 1.0.0 "$TICKET")")"
echo "     $(cat "$work/reply")"
check "  audit" "denied $AGENT machine_absent" "$(last_of command.request)"
check "  a wrong ticket is still a wrong ticket" "400 invalid_ticket" "$(api /commands/update/requests "$(update_body 1.0.0 ',"ticket":"-x"')")"

echo "== attack 3. heartbeats of another machine and of another tenant"
beat pc02
beat "$AGENT" other
check "a request" "409 machine_absent" "$(api /commands/update/requests "$(update_body 1.0.0 "$TICKET")")"

echo "== attack 1. $LOOP_CALLS requests at once for the absent machine, and a ping to another"
spend $((LOOP_CALLS + 1))
many /commands/update/requests "$LOOP_CALLS" "$(update_body 1.0.0 "$TICKET")" >"$work/loop" &
looping=$!
check "  the ping" 201 "$(beside /commands/ping '{"agent_id":"pc02"}')"
wait "$looping"
counted
echo "     answers: $(tr ';' '\n' <"$work/loop" | sort | uniq -c | tr -s ' \n' ' ')"
check "  all are refusals of the presence" "$LOOP_CALLS" "$(tr ';' '\n' <"$work/loop" | grep -cE '^(409 machine_absent|503 presence_unavailable)$')"
nothing "after 1 and the attacks"
check "a policy change for the absent machine is requested as before" "201 -" "$(api /commands/change_policy/requests "$(policy_body 1 "$TICKET")")"

echo "== 2. there at the request, stopped for three minutes, absent at the order"
back
request update "$(update_body 1.1.0 "$TICKET")"
kept="$request"
gone 180
check "a wrong request for the absent machine" "403 approval_required" "$(api /commands/update "$(update_body 1.1.1 "$(with_id "$kept")")")"
passkey update "$kept"
note
check "the order" "409 machine_absent" "$(api /commands/update "$(update_body 1.1.0 "$(with_id "$kept")")")"
check "  audit" "denied $AGENT machine_absent" "$(last_of command.issue)"
check "  row" pending "$(row_state "$kept")"
nothing "after the order"
back
passkey update "$kept"
request="$kept"
leaves update "$(update_body 1.1.0 "$(with_id "$kept")")" high map
taken=$((taken + 1))
nothing "the same request, the machine back: one message"

echo "== attack 2. stopped just before the order: it leaves and lives 60 s (residual)"
request update "$(update_body 1.2.0 "$TICKET")"
passkey update "$request"
check "the agent is stopped" inactive "$(agent_now stop)"
leaves update "$(update_body 1.2.0 "$(with_id "$request")")" high map
back

echo "== 3. the event store stands still, then is down: 503, nothing used, the other orders leave"
request update "$(update_body 1.3.0 "$TICKET")"
kept="$request"
passkey update "$kept"
note
server "cd $COMPOSE_DIR && $COMPOSE pause clickhouse 2>&1 | tail -n 1"
spend $((PARALLEL + 1))
order="$(update_body 1.3.0 "$(with_id "$kept")")"
from="$(date +%s%N)"
many /commands/update "$PARALLEL" "$order" >"$work/held" &
holder=$!
sleep 1
check "  a ping meanwhile" 201 "$(beside /commands/ping '{"agent_id":"pc02"}')"
echo "     the ping was answered $((($(date +%s%N) - from) / 1000000)) ms after the orders were sent"
wait "$holder"
echo "     the last order was answered after $((($(date +%s%N) - from) / 1000000)) ms"
check "$PARALLEL orders at once" "$(for _ in $(seq 1 "$PARALLEL"); do printf '503 presence_unavailable;'; done)" "$(cat "$work/held")"
counted
server "cd $COMPOSE_DIR && $COMPOSE unpause clickhouse 2>&1 | tail -n 1"
server "cd $COMPOSE_DIR && $COMPOSE stop clickhouse 2>&1 | tail -n 1"
check "a request, the store down" "503 presence_unavailable" "$(api /commands/update/requests "$(update_body 1.4.0 "$TICKET")")"
check "  audit" "denied $AGENT presence_unavailable" "$(last_of command.request)"
check "the order, the store down" "503 presence_unavailable" "$(api /commands/update "$order")"
check "  audit" "denied $AGENT presence_unavailable" "$(last_of command.issue)"
nothing "the store down"
check "  row" pending "$(row_state "$kept")"
server "cd $COMPOSE_DIR && $COMPOSE start clickhouse 2>&1 | tail -n 1"
sleep 20
back
passkey update "$kept"
request="$kept"
leaves update "$order" high map

echo "== 4. without the events module, or without its file, the service does not start"
image="$(server "sudo docker inspect -f '{{.Config.Image}}' \$(cd $COMPOSE_DIR && $COMPOSE ps -q platform)")"
for cut in '/^  modules:/s/, *events//;/^  modules:/s/events, *//' '/events.settings_file/d'; do
    server "sudo sed '$cut' $GATE_DIR/files/module.yaml | sudo tee $GATE_DIR/files/cut.yaml >/dev/null && sudo chmod 0644 $GATE_DIR/files/cut.yaml"
    said="$(server "sudo timeout 60 docker run --rm -v $GATE_DIR/files:/etc/ostyr-gate:ro --entrypoint /usr/local/bin/ostyr-platform $image /etc/ostyr-gate/cut.yaml 2>&1 | tail -n 1" || true)"
    echo "     $said"
    check "  refused by name" yes "$(if [[ "$said" == *events* ]]; then echo yes; else echo no; fi)"
done
