#!/usr/bin/env bash
# Usage: crates/platform/tests/live-approval-passkey.sh <task-id> [absent]   (host side, after `LAB_PROFILE=v0-pair lab/up.sh <task-id>` and
# `V0_FLOW_ONLY='^(prep_|1 |4 register)' lab/tests/v0-flow.sh <task-id>`: the shipped stack on `server`, one administrator with one passkey on `client`)
# Live proof of AC2G5: an update and a policy change are judged by the class written in the operator agent map, and each needs a fresh passkey of its requester.
# The passkey is the administrator's own (software authenticator), the answers come through the WAF, the orders are read back from the stream as the NATS admin.
# `absent` runs live-update-absent.sh instead (R02G7B), with the real agent of `client` (flow steps 2 and 3 too).
# The gate settings are written on the VM only, in /srv/ostyr-gate, through a compose override. Every wait is capped.
# The run leaves five requests pending (8 at most per requester, 900 s): run it again after 15 minutes. The stream drops an order after 330 s: start it with none left, or its counts fall short.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$SCRIPT_DIR")")")"
readonly SCRIPT_DIR REPO_DIR
readonly SSH_TIMEOUT=600
readonly HOST=ostyr.lab
readonly CLIENT_DIR=/home/ubuntu/v0
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly GATE_DIR=/srv/ostyr-gate
readonly COMPOSE="sudo docker compose -f compose.yaml -f $GATE_DIR/override.yaml --profile passkey"
readonly AGENT=pc01
readonly ASSET=family-pc
readonly RELOAD_ATTEMPTS=30
readonly PASSKEY_AGE_SECONDS=125
readonly PARALLEL=4
readonly WINDOW_SECONDS=65
readonly WINDOW_CALLS=27
readonly NATS_BOX_IMAGE="natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c"

task_id="${1:?usage: live-approval-passkey.sh <task-id> [absent]}"
scenario="${2:-gate}"
[[ "$scenario" == gate || "$scenario" == absent ]] || { echo "live-approval-passkey: unknown scenario" >&2; exit 1; }
lab_state="$REPO_DIR/lab/state/$task_id"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "live-approval-passkey: $lab_state/vms.txt names no server and client" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
work="$(mktemp -d "$lab_state/gate.XXXXXX")"
trap 'rm -rf "$work"' EXIT
failures=0
sent=0

server() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
server_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
client() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
client_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
check() { if [[ "$2" == "$3" ]]; then echo "ok   $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }

# beat <agent> [tenant]: a heartbeat dated now, stored as the user that stores the events (R02G7B): these agents need not run, and an update leaves only for a machine heard from.
beat() {
    printf "INSERT INTO events (tenant, \`@timestamp\`, \`event.dataset\`, \`package.name\`, \`package.version\`, \`agent.id\`) VALUES ('%s', now64(3), 'ostyr.agent.beat', 'ostyr-agent', '1.0.0', '%s')" "${2:-default}" "$1" |
        server_stdin "sudo bash $GATE_DIR/beat.sh ingest"
}
sql() { server_stdin "cd $COMPOSE_DIR && $COMPOSE exec -T postgres psql -U postgres -d ${2:-ostyr} -At -v ON_ERROR_STOP=1" <<<"$1"; }
row_state() { sql "SELECT state FROM remote_shell_requests WHERE request_id = '$1'"; }
audit() { server "cd $COMPOSE_DIR && sudo docker cp -q \$($COMPOSE ps -q platform):/var/lib/ostyr/audit.log - | tar -xO"; }
audit_count() { audit | grep -c -- "$1" || true; }
last_issue() { audit | grep '"command.issue"' | tail -n 1 | jq -r '"\(.outcome) \(.parameters.reason) \(.parameters.criticality) \(.parameters.criticality_source) \(.parameters.approval_request) \(.parameters.approved_by)"'; }
stream_count() {
    server "sudo docker run --rm --network ostyr_default -v $COMPOSE_DIR/secrets/ca.crt:/ca.crt:ro -v $COMPOSE_DIR/secrets/nats_admin_password:/pw:ro -v $GATE_DIR/stream.sh:/s.sh:ro $NATS_BOX_IMAGE sh /s.sh"
}

# room <calls>: waits until these calls fit in the 30 requests a minute the API allows one source, whatever minute it counts.
: >"$work/calls"
room() {
    local excess oldest
    awk -v from="$((SECONDS - WINDOW_SECONDS))" '$1 > from' "$work/calls" >"$work/recent"
    excess=$(($(wc -l <"$work/recent") + $1 - WINDOW_CALLS))
    if [[ "$excess" -gt 0 ]]; then
        oldest="$(sed -n "${excess}p" "$work/recent")"
        sleep $((oldest + WINDOW_SECONDS - SECONDS + 1))
    fi
}
# spend <calls>: notes calls about to be made, after the room for them.
spend() {
    room "$1"
    for _ in $(seq 1 "$1"); do echo "$SECONDS" >>"$work/calls"; done
}
# api <path> [body]: prints "<status> <error code or ->"; the reply body stays in $work/reply.
api() {
    spend 1
    [[ "$scenario" == absent || "$1" != /commands/update* ]] || beat "$(jq -r .agent <<<"$2")"
    printf '%s' "${2:-}" | client_stdin "bash $CLIENT_DIR/gate-client.sh post $1" >"$work/answer"
    head -n 1 "$work/answer" >"$work/status"
    tail -n +2 "$work/answer" >"$work/reply"
    printf '%s %s' "$(cat "$work/status")" "$(jq -r '.error.code? // "-"' "$work/reply" 2>/dev/null || echo unreadable)"
}
SHA="$(printf 'ab%.0s' $(seq 1 32))"
SIG="$(printf 'cd%.0s' $(seq 1 64))"
readonly SHA SIG
update_body() { printf '{"agent":"%s","version":"%s","sha256":"%s","size":1000,"release_signature":"%s"%s}' "${3:-$AGENT}" "$1" "$SHA" "$SIG" "${2:-}"; }
policy_body() { printf '{"agent":"%s","version":%s,"policy_name":"family"%s}' "$AGENT" "$1" "${2:-}"; }
with_id() { printf ',"request_id":"%s"' "$1"; }
readonly TICKET=',"ticket":"CHG-9"'
# request update|change_policy <body>: leaves the id in $request.
request() {
    check "request a $1" "201 -" "$(api "/commands/$1/requests" "$2")"
    request="$(jq -r .request_id "$work/reply")"
    echo "     $(jq -c '{request_id, agent, action, ticket, digest: .digest[0:12], summary}' "$work/reply")"
}
# passkey <action> <id>: begin, the real assertion of the administrator's key posted as it is, complete.
passkey() { spend 2; check "passkey for $1 $2" "begin 200 complete 200" "$(client "bash $CLIENT_DIR/gate-client.sh passkey $1 $2")"; }
# leaves <action> <body> <class> <source>: 201, one more order in the stream, the row used, the audit record complete.
leaves() {
    check "$1 with $request" "201 -" "$(api "/commands/$1" "$2")"
    sent=$((sent + 1))
    check "  orders in the stream" "$sent" "$(stream_count)"
    check "  row" used "$(row_state "$request")"
    check "  audit" "success null $3 $4 $request null" "$(last_issue)"
}
# refused <action> <body> <code> <reason> <class> <source>: 403, nothing more in the stream, the reason and the class in the audit.
refused() {
    check "$1 refused" "403 $3" "$(api "/commands/$1" "$2")"
    check "  orders in the stream" "$sent" "$(stream_count)"
    check "  audit" "denied $4 $5 $6 null null" "$(last_issue)"
}

map_of() { printf 'tenant: %s\nagents:\n  - agent_id: %s\n    asset: %s\n%s' "${2:-default}" "${3:-$AGENT}" "$ASSET" "${1:+    criticality: $1
}"; }
# put <file> <text>: replaces one gate file at once (a rename), so that no reload reads half a file.
put() { printf '%s\n' "$2" | server_stdin "sudo install -m 0644 /dev/stdin $GATE_DIR/next && sudo mv $GATE_DIR/next $GATE_DIR/files/$1"; }
# reloads <marker> <before>: waits until the audit holds one more `config.reload` record with this marker.
reloads() {
    local attempt now=0
    for attempt in $(seq 1 "$RELOAD_ATTEMPTS"); do
        now="$(audit | grep '"config.reload"' | grep -c -- "$1" || true)"
        [[ "$now" -gt "$2" ]] && break
        sleep 1
    done
    check "the edit is reloaded live ($1)" yes "$([[ "$now" -gt "$2" ]] && echo yes || echo no)"
}
reload_count() { audit | grep '"config.reload"' | grep -c -- "$1" || true; }
# classed <class or empty>: edits the class in the map and waits for its reload, with no restart.
classed() {
    local before
    before="$(reload_count "criticality.$ASSET")"
    put agents.yaml "$(map_of "$1")"
    reloads "criticality.$ASSET" "$before"
    audit | grep '"config.reload"' | grep -- "criticality.$ASSET" | tail -n 1 | cut -c1-420
}

echo "== preparation: the gate settings on the VM, the client's session"
server "sudo install -d -m 0755 $GATE_DIR $GATE_DIR/files $GATE_DIR/files/policies"
server_stdin "sudo tee $GATE_DIR/stream.sh >/dev/null && sudo chmod 0644 $GATE_DIR/stream.sh" <<'SERVER'
NATS_PASSWORD="$(cat /pw)"
export NATS_PASSWORD
nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin stream info orders --json | sed -n 's/^ *"messages": \([0-9]*\).*/\1/p' | head -n 1
SERVER
server_stdin "sudo tee $GATE_DIR/beat.sh >/dev/null" <<SERVER
set -euo pipefail
cd $COMPOSE_DIR
address="\$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "\$(docker compose ps -q clickhouse)" | cut -d' ' -f1)"
curl --fail-with-body -sS --noproxy '*' --max-time 60 --cacert secrets/ca.crt --resolve "clickhouse:8443:\$address" \\
    -K <(printf 'user = "%s:%s"\n' "\$1" "\$(cat "secrets/clickhouse_\$1_password")") --data-binary @- 'https://clickhouse:8443/?database=ostyr'
SERVER
server_stdin "sudo tee $GATE_DIR/shipped >/dev/null" <<'SERVER'
  commands.release_seed_file: /run/secrets/command_update_seed
  commands.release_key_id: update-1
  commands.policy_seed_file: /run/secrets/command_policy_seed
  commands.policy_key_id: policy-1
  commands.policies_dir: /etc/ostyr/policies
  commands.approval_policy_file: /etc/ostyr/command-approval.yaml
  commands.agent_map_file: /etc/ostyr/command-agents.yaml
SERVER
shipped="$(server "sudo grep -cxFf $GATE_DIR/shipped $COMPOSE_DIR/config/module.yaml || true")"
[[ "$shipped" == 7 ]] || { echo "live-approval-passkey: module.yaml holds $shipped of the seven shipped gate settings" >&2; exit 1; }
server "sudo grep -vxFf $GATE_DIR/shipped $COMPOSE_DIR/config/module.yaml | sudo tee $GATE_DIR/files/module.yaml >/dev/null"
server_stdin "sudo tee -a $GATE_DIR/files/module.yaml >/dev/null" <<'SERVER'
  commands.release_seed_file: /run/secrets/command_update_seed
  commands.release_key_id: update-1
  commands.policy_seed_file: /run/secrets/command_policy_seed
  commands.policy_key_id: policy-1
  commands.policies_dir: /etc/ostyr-gate/policies
  commands.approval_policy_file: /etc/ostyr-gate/approval-policy.yaml
  commands.agent_map_file: /etc/ostyr-gate/agents.yaml
SERVER
server_stdin "sudo tee $GATE_DIR/override.yaml >/dev/null" <<SERVER
services:
  platform:
    command: ["/usr/local/bin/ostyr-platform", "/etc/ostyr-gate/module.yaml"]
    volumes:
      - $GATE_DIR/files:/etc/ostyr-gate:ro
SERVER
put approval-policy.yaml 'dual_approval_from: critical'
put agents.yaml "$(map_of '')"
put policies/family.yaml "$(printf 'settings:\n  poll_seconds: 90')"
server "sudo chmod -R go+rX,go-w $GATE_DIR/files"
server "cd $COMPOSE_DIR && $COMPOSE up -d --no-deps platform 2>&1 | tail -n 2"
for _ in $(seq 1 60); do
    health="$(server "sudo docker inspect -f '{{.State.Health.Status}}' \$(cd $COMPOSE_DIR && $COMPOSE ps -q platform)")"
    [[ "$health" == healthy ]] && break
    sleep 5
done
check "the platform serves with the gate settings" healthy "$health"
started="$(server "sudo docker inspect -f '{{.State.StartedAt}}' \$(cd $COMPOSE_DIR && $COMPOSE ps -q platform)")"
server "sudo cat $COMPOSE_DIR/secrets/ca.crt" | client_stdin "cat >$CLIENT_DIR/ca.crt"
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
client_stdin "cat >$CLIENT_DIR/gate-client.sh" <<CLIENT
#!/usr/bin/env bash
set -euo pipefail
umask 077
dir=$CLIENT_DIR
base=https://$HOST:8443
origin=https://$HOST:9443
api() { curl --noproxy '*' --silent --max-time 30 --cacert "\$dir/ca.crt" --resolve "$HOST:8443:$server_ip" -H 'Content-Type: application/json' "\$@"; }
case "\$1" in
login)
    printf '{"username":"admin"}' >"\$dir/g-body"
    api --data-binary "@\$dir/g-body" "\$base/auth/passkey/start" >"\$dir/g-started"
    python3 -I "\$dir/lab-passkey.py" sign "\$dir/admin.json" "\$origin" <"\$dir/g-started" >"\$dir/g-finish"
    api --data-binary "@\$dir/g-finish" "\$base/auth/passkey/finish" | sed -n 's/.*"token":"\([^"]*\)".*/Authorization: Bearer \1/p' >"\$dir/g-auth"
    grep -c '^Authorization: Bearer .' "\$dir/g-auth"
    ;;
post)
    cat >"\$dir/g-body"
    api -H "@\$dir/g-auth" --output "\$dir/g-reply" --write-out '%{http_code}\n' --data-binary "@\$dir/g-body" "\$base\$2"
    cat "\$dir/g-reply"
    ;;
passkey)
    path="\$base/access-requests/command/\$2/\$3/step-up"
    : >"\$dir/g-body"
    begun="\$(api -H "@\$dir/g-auth" --output "\$dir/g-begun" --write-out '%{http_code}' --data-binary "@\$dir/g-body" "\$path/begin")"
    python3 -I "\$dir/step-up.py" "\$dir" "\$dir/admin.json" "\$origin" <"\$dir/g-begun" >"\$dir/g-assertion" || true
    completed="\$(api -H "@\$dir/g-auth" --output "\$dir/g-reply" --write-out '%{http_code}' --data-binary "@\$dir/g-assertion" "\$path/complete")"
    printf 'begin %s complete %s\n' "\$begun" "\$completed"
    ;;
parallel)
    cat >"\$dir/g-body"
    for i in \$(seq 1 "\${3:-$PARALLEL}"); do
        api -H "@\$dir/g-auth" --output "\$dir/g-reply-\$i" --write-out '%{http_code}\n' --data-binary "@\$dir/g-body" "\$base\$2" >"\$dir/g-status-\$i" &
    done
    wait
    for i in \$(seq 1 "\${3:-$PARALLEL}"); do printf '%s %s\n' "\$(cat "\$dir/g-status-\$i")" "\$(sed -n 's/.*"code":"\([a-z_]*\)".*/\1/p' "\$dir/g-reply-\$i")"; done | sort | tr '\n' ';'
    ;;
beside)
    api -H "@\$dir/g-auth" --output /dev/null --write-out '%{http_code}\n' --data-binary @- "\$base\$2"
    ;;
esac
CLIENT
check "the administrator signs in with the passkey" 1 "$(client "bash $CLIENT_DIR/gate-client.sh login")"
sent="$(stream_count)"
echo "     orders in the stream at the start: $sent"

if [[ "$scenario" == absent ]]; then
    # shellcheck source=crates/platform/tests/live-update-absent.sh
    . "$SCRIPT_DIR/live-update-absent.sh"
    echo "failures: $failures"
    exit "$((failures > 0))"
fi

echo "== 1. $ASSET has no class: request and passkey are not enough"
request update "$(update_body 1.0.0 "$TICKET")"
passkey update "$request"
refused update "$(update_body 1.0.0 "$(with_id "$request")")" approval_required approval_invalid critical absent
unclassed_update="$request"
request change_policy "$(policy_body 1 "$TICKET")"
passkey change_policy "$request"
refused change_policy "$(policy_body 1 "$(with_id "$request")")" approval_required approval_invalid critical absent
check "both rows still pending" "pending pending" "$(row_state "$unclassed_update") $(row_state "$request")"

echo "== 1, attack 1. a declared low planted by SQL in the CMDB changes nothing"
sql "INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version) VALUES ('default','$ASSET','workstation','active',1) ON CONFLICT DO NOTHING; INSERT INTO cmdb_attributes (tenant, asset, name, value, source) VALUES ('default','$ASSET','criticality','low','declared') ON CONFLICT (tenant, asset, name) DO UPDATE SET value = 'low', source = 'declared'"
refused update "$(update_body 1.0.0 "$(with_id "$unclassed_update")")" approval_required approval_invalid critical absent

echo "== 2. criticality high written in the map, no restart"
classed high
refused update "$(update_body 2.0.0)" approval_required no_request high map
request update "$(update_body 2.0.0 "$TICKET")"
refused update "$(update_body 2.0.0 "$(with_id "$request")")" step_up_required mfa_missing high map
check "row after the refusal" pending "$(row_state "$request")"
passkey update "$request"
leaves update "$(update_body 2.0.0 "$(with_id "$request")")" high map
update_id="$request"
echo "== 3. the same order sent again"
refused update "$(update_body 2.0.0 "$(with_id "$update_id")")" approval_required request_used high map
refused change_policy "$(policy_body 2)" approval_required no_request high map
request change_policy "$(policy_body 2 "$TICKET")"
refused change_policy "$(policy_body 2 "$(with_id "$request")")" step_up_required mfa_missing high map
passkey change_policy "$request"
leaves change_policy "$(policy_body 2 "$(with_id "$request")")" high map
policy_id="$request"
refused change_policy "$(policy_body 2 "$(with_id "$policy_id")")" approval_required request_used high map
check "restarts of the platform" "$started" "$(server "sudo docker inspect -f '{{.State.StartedAt}}' \$(cd $COMPOSE_DIR && $COMPOSE ps -q platform)")"
check "local accounts of the platform" 0 "$(server "cd $COMPOSE_DIR && sudo docker cp -q \$($COMPOSE ps -q platform):/var/lib/ostyr/accounts.json - | tar -xO" | jq '.accounts | length')"
check "every account that holds a role" "admin {administrator}" "$(sql "SELECT u.username || ' ' || g.roles::text FROM projections.user_grants5 g JOIN projections.users14 u ON u.id = g.user_id" zitadel)"

echo "== attack 2. the CMDB attributes away: a high machine still gets its order"
sql "ALTER TABLE cmdb_attributes RENAME TO cmdb_attributes_away" >/dev/null
request update "$(update_body 2.1.0 "$TICKET")"
passkey update "$request"
leaves update "$(update_body 2.1.0 "$(with_id "$request")")" high map
sql "ALTER TABLE cmdb_attributes_away RENAME TO cmdb_attributes" >/dev/null

echo "== attack 8. $PARALLEL parallel orders on one confirmed request"
request update "$(update_body 2.2.0 "$TICKET")"
passkey update "$request"
spend "$PARALLEL"
beat "$AGENT"
check "one winner" "201 ;403 approval_required;403 approval_required;403 approval_required;" "$(update_body 2.2.0 "$(with_id "$request")" | client_stdin "bash $CLIENT_DIR/gate-client.sh parallel /commands/update")"
sent=$((sent + 1))
check "  orders in the stream" "$sent" "$(stream_count)"

echo "== attack 3. the agent id in another case, with a dot, absent from the map"
for agent in PC01 pc09; do
    request update "$(update_body 3.0.0 "$TICKET" "$agent")"
    passkey update "$request"
    refused update "$(update_body 3.0.0 "$(with_id "$request")" "$agent")" approval_required approval_invalid critical unmapped
done
check "a dotted agent" "400 invalid_agent" "$(api /commands/update "$(update_body 3.0.0 '' pc01.lan)")"

echo "== attacks 4 and 5. a refused map keeps the old class"
for text in "$(map_of High)" "$(map_of '"high "')" "$(map_of '!!str critical')" "$(map_of '"critic\x61l"')" "$(map_of critical-7731)" "$(map_of critical other)"; do
    before="$(audit | grep '"config.reload"' | grep -c '"denied"' || true)"
    put agents.yaml "$text"
    reloads '"denied"' "$before"
    audit | grep '"config.reload"' | tail -n 1 | jq -c '{outcome, parameters}' | cut -c1-300
done
request update "$(update_body 4.0.0 "$TICKET")"
passkey update "$request"
leaves update "$(update_body 4.0.0 "$(with_id "$request")")" high map
check "refused values in the audit" 0 "$(audit_count critical-7731)"
check "refused values in the log" 0 "$(server "cd $COMPOSE_DIR && $COMPOSE logs platform 2>&1 | grep -c critical-7731 || true")"

echo "== 4. a confirmation left for $PASSKEY_AGE_SECONDS s"
request update "$(update_body 5.0.0 "$TICKET")"
passkey update "$request"
sleep "$PASSKEY_AGE_SECONDS"
refused update "$(update_body 5.0.0 "$(with_id "$request")")" step_up_required mfa_expired high map
passkey update "$request"
leaves update "$(update_body 5.0.0 "$(with_id "$request")")" high map

echo "== 5. critical: the administrator alone cannot"
room 12
request update "$(update_body 6.0.0 "$TICKET")"
raised="$request"
passkey update "$raised"
classed critical
refused update "$(update_body 6.0.0 "$(with_id "$raised")")" approval_required approval_invalid critical map
own="$(api "/access-requests/command/$raised/approve")"
check "the administrator approves the own request alone" 403 "${own%% *}"
echo "     answer: $own"
refused update "$(update_body 6.0.0 "$(with_id "$raised")")" approval_required approval_invalid critical map
sql "UPDATE cmdb_attributes SET value = 'low' WHERE tenant = 'default' AND asset = '$ASSET' AND name = 'criticality'" >/dev/null
check "the planted CMDB value is still there" "low declared" "$(sql "SELECT value || ' ' || source FROM cmdb_attributes WHERE asset = '$ASSET' AND name = 'criticality'")"
refused update "$(update_body 6.0.0 "$(with_id "$raised")")" approval_required approval_invalid critical map

echo "== attack 6. lowered again within the 900 s: the same request, confirmed again, leaves"
classed high
passkey update "$raised"
leaves update "$(update_body 6.0.0 "$(with_id "$raised")")" high map

echo "== attack 10. one edit raises the threshold (high to critical) and the class (high to critical)"
before="$(reload_count dual_approval_from)"
put approval-policy.yaml 'dual_approval_from: high'
reloads dual_approval_from "$before"
room 6
request update "$(update_body 7.0.0 "$TICKET")"
passkey update "$request"
refused update "$(update_body 7.0.0 "$(with_id "$request")")" approval_required approval_invalid high map
before="$(reload_count "criticality.$ASSET")"
map_of critical | server_stdin "sudo install -m 0644 /dev/stdin $GATE_DIR/agents.next"
printf 'dual_approval_from: critical\n' | server_stdin "sudo install -m 0644 /dev/stdin $GATE_DIR/policy.next"
server "sudo mv $GATE_DIR/policy.next $GATE_DIR/files/approval-policy.yaml && sudo mv $GATE_DIR/agents.next $GATE_DIR/files/agents.yaml"
reloads "criticality.$ASSET" "$before"
echo "     the two reload records, in their order:"
audit | grep '"config.reload"' | tail -n 2 | jq -c '[.timestamp // .time // .at, .parameters]' | cut -c1-300
refused update "$(update_body 7.0.0 "$(with_id "$request")")" approval_required approval_invalid critical map

echo "== 6. the audit"
for id in "$update_id" "$policy_id" "$raised"; do
    echo "  request $id"
    audit | grep -- "$id" | jq -c '{action, outcome, target, p: .parameters}' | cut -c1-420
    check "  passkey verified on the same id" yes "$(audit | grep '"auth.step_up"' | grep -- "$id" | grep -q '"verified"' && echo yes || echo no)"
done
check "redacted values in the command records" 0 "$(audit | grep '"command.issue"' | grep -c REDACTED || true)"
check "orders in the stream at the end" "$sent" "$(stream_count)"
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
