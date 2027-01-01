#!/usr/bin/env bash
# Usage: LAB_PROFILE=v0-pair lab/up.sh <task-id> && lab/tests/update-linux-proof.sh <task-id> <section>...
# Live proof of an ordered update of the Linux agent that goes wrong (LA4C3): the agent goes back to its former program by itself.
# Sections, in this order: setup, s1 (a good update, a kill -9 behind the marker, a normal user refused), s2 (the stored package changed), s3 (a package that
# crashes, with s8's look at the leftovers), s4 (that version ordered again), s5 (a package that hangs), s7 (a crashing package ordered while the spool drains),
# s6c (crash without the ExecStartPre line), s6d (hang with the timer stopped), scan (no seed in the transcripts).
# Section refusals (LA4C3B), after setup alone: every order that must install nothing. Its parts can be named one by one, in this order: refusals_keys,
# refusals_signature, refusals_hand, refusals_replay, refusals_store, refusals_tenant, refusals_user, refusals_controls (a good order in place of each refused one: the same
# checks must fail).
# Inputs built on the host before the lab is up, by the environment:
#   UPDATE_PROOF_STAGE  agent stage of the tree as it is (usr/local/bin, usr/lib, SHA256SUMS)
#   UPDATE_PROOF_NEXT   the agent program of the next version
#   UPDATE_PROOF_TOOL   command_tool (keygen, release-sign), a static build: refusals copies it to the server, to sign there with the server's own seeds
# Every wait is a capped poll on a read-back state. Every assertion is on a state or an order of states; times are printed only.
# "inverted" runs the same assertion on a wrong input and requires it to fail, so that a check that cannot fail is seen.
set -euo pipefail
umask 077

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$TESTS_DIR")")"
readonly TESTS_DIR REPO_DIR
readonly COMPOSE_TESTS_DIR="$REPO_DIR/deploy/compose/tests"
readonly HOST=ostyr.lab
readonly TENANT=default
readonly AGENT=pc01
readonly COMPOSE_DIR=/srv/ostyr/deploy/compose
readonly CLIENT_DIR=/home/ubuntu/v0
readonly STATE=/var/lib/ostyr-agent/source
readonly BINARY=/usr/local/bin/ostyr-agent-linux
readonly PREVIOUS_DIR=/usr/local/lib/ostyr
readonly UNIT=ostyr-agent-linux
readonly TIMER=ostyr-agent-linux-rollback.timer
readonly UNIT_FILE=/etc/systemd/system/ostyr-agent-linux.service
readonly BASE_VERSION=0.1.0
readonly NEXT_VERSION=0.1.1
readonly CHANGED_VERSION=0.1.2
readonly CRASH_VERSION=0.1.3
readonly HANG_VERSION=0.1.4
readonly DRAIN_VERSION=0.1.5
readonly BARE_CRASH_VERSION=0.1.6
readonly STOPPED_HANG_VERSION=0.1.7
readonly SSH_TIMEOUT=560
readonly INSTALL_TIMEOUT=5400
readonly POLL_ATTEMPTS=150
readonly POLL_PAUSE_SECONDS=5
readonly LONG_POLL_ATTEMPTS=180
readonly ORDER_ATTEMPTS=3
readonly ORDER_LIFE_POLLS=20
readonly QUIET_AGE_SECONDS=510
readonly COUNTER_PERIOD_SECONDS=75
readonly FILL_EXECUTIONS=40000
readonly SPOOL_LOW_BYTES=262144
readonly SPOOL_DIR=/var/lib/ostyr-agent
readonly RELEASE_KEYS=/etc/ostyr/release-keys.yaml
readonly RELEASE_KEYS_AWAY=/etc/ostyr/release-keys.yaml.away
readonly SEEDS_DIR=$COMPOSE_DIR/secrets
readonly COMMAND_SEEDS=(routine update policy)
readonly SERVER_TOOL=/srv/ostyr/target/command_tool
readonly GATEWAY=ostyr-gateway-1
readonly NATS_BOX_IMAGE="natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c"
readonly OTHER_TENANT=other
readonly OTHER_UNIT=la4c3b-other
readonly OTHER_DIR=/root/la4c3b-other
readonly OTHER_FLOOR_SECONDS=40
readonly STREAM_TURN_SECONDS=75
readonly EXPIRED_AFTER_SECONDS=5
readonly OVERSIZE_BYTES=$((128 * 1024 * 1024 + 1))
readonly REFUSED_REASONS=(name unset missing symlink not_regular size link owner mode directory unavailable)
readonly VISITOR=la4c3b-visitor

task_id="${1:?usage: update-linux-proof.sh <task-id> <section>...}"
shift
lab_state="$REPO_DIR/lab/state/$task_id"
work="$lab_state/update-proof"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "update-linux-proof: $lab_state/vms.txt names no server and client" >&2; exit 1; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ServerAliveInterval=30)
install -d -m 0700 "$work"
failures=0

server() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
server_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$server_ip" "$@"; }
client() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }
client_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$client_ip" "$@"; }

say() { printf '[%s] %s\n' "$(date -u +%T)" "$*"; }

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

# True only when the command looked and found nothing (exit 1): an ssh that fails (255), a timeout (124) or an unreadable file (2) is no absence.
absent() {
    local code=0
    "$@" || code=$?
    ((code == 1))
}

inverted() {
    local line
    line="$(expect "$@")"
    if [[ "$line" == FAIL* ]]; then
        printf 'ok   the check fails on a wrong input: %s\n' "$line"
    else
        printf 'FAIL the check cannot fail: %s\n' "$line"
        failures=$((failures + 1))
    fi
}

poll() {
    local description="$1" attempts="$2"
    shift 2
    local attempt
    for attempt in $(seq 1 "$attempts"); do
        if "$@"; then
            say "ok   $description (poll $attempt)"
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    say "FAIL $description (gave up after $attempts polls)"
    failures=$((failures + 1))
    return 1
}

client_now() { client 'date "+%F %T"'; }

journal() {
    client "sudo journalctl -u $UNIT -u ostyr-agent-linux-rollback.service -o short-iso --no-pager --since '$1'" | grep -v -e 'request rate' -e 'endpoint selected' | cut -c1-260
}

journal_has() {
    client "lines=\$(sudo journalctl -u $UNIT -u ostyr-agent-linux-rollback.service --no-pager --since '$1') || exit 2; grep -q -e '$2' <<<\"\$lines\""
}

journal_count() {
    client "sudo journalctl -u $UNIT -u ostyr-agent-linux-rollback.service --no-pager --since '$1' | grep -c -e '$2' || true"
}

audit_has() {
    client "sudo grep -rh -e '\"command.update\"' /var/lib/ostyr-agent | grep -q -e '$1'"
}

audit_tail() {
    client "sudo grep -rh -e '\"update.stage_started\"' -e '\"command.update\"' /var/lib/ostyr-agent | tail -n $1 | grep -o -e '\"action\":\"[a-z_.]*\"' -e '\"reason\":\"[a-z_]*\"' -e '\"result\":\"[a-z_]*\"' -e '\"version\":\"[0-9.]*\"' | tr '\n' ' '"
    echo
}

exe_digest() { client "sudo sha256sum $BINARY | cut -c1-64"; }

running_digest() { client "sudo sha256sum /proc/\$(systemctl show -p MainPID --value $UNIT)/exe | cut -c1-64"; }

runs() { [[ "$(exe_digest)" == "$1" && "$(running_digest)" == "$1" && "$(client "systemctl is-active $UNIT" || true)" == active ]]; }

digest_of() { sha256sum "$1" | cut -c1-64; }

rolled_back_list() { client "sudo cat $STATE/update/rolled_back 2>/dev/null | tr '\n' ' '; true"; }

listed() {
    local list
    list="$(rolled_back_list)" || return 2
    [[ " $list " == *" $1 "* ]]
}

marker_present() { client "sudo test -e $STATE/update/pending"; }

clickhouse_query() {
    server_stdin "cat >/tmp/update-proof.sql" <<<"$1"
    server "cd $COMPOSE_DIR && ip=\$(sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \$(sudo docker compose ps -q clickhouse) | cut -d' ' -f1) && sudo curl -sS --noproxy '*' --max-time 20 --cacert secrets/ca.crt --resolve clickhouse:8443:\$ip -u events:\$(sudo cat secrets/clickhouse_events_password) --data-binary @/tmp/update-proof.sql https://clickhouse:8443/"
}

platform_events() {
    clickhouse_query "SELECT \"agent.update.state\", \"agent.update.version\", \"agent.update.reason\", count() FROM ostyr.events WHERE \"agent.update.state\" != '' GROUP BY 1, 2, 3 ORDER BY 2, 1 FORMAT TSV"
}

platform_has_state() {
    [[ "$(clickhouse_query "SELECT count() FROM ostyr.events WHERE \"agent.update.state\" = '$1' AND \"agent.update.version\" = '$2'")" =~ ^[1-9][0-9]*$ ]]
}

agents_line() { client "bash $CLIENT_DIR/orders-client.sh $CLIENT_DIR $HOST $server_ip get /agents"; }

heard_since() {
    local seen
    seen="$(agents_line | grep -o '"agent":"pc01"[^}]*\|{[^{}]*"agent":"pc01"[^{}]*}' | grep -o '"last_seen":"[^"]*"' | cut -d'"' -f4)"
    [[ -n "$seen" && "$seen" > "$1" ]]
}

api_login() { client "bash $CLIENT_DIR/orders-client.sh $CLIENT_DIR $HOST $server_ip login" >/dev/null; }

gate() { client_stdin "bash $CLIENT_DIR/orders-client.sh $CLIENT_DIR $HOST $server_ip $*"; }

sign_as() { (cd "$work/release" && "$UPDATE_PROOF_TOOL" release-sign "$1" "$2" "$3" "$4" "$5" 2>/dev/null); }

sign() { sign_as release.seed linux "$1" "$2" "$3"; }

place() {
    local digest
    digest="$(digest_of "$1")"
    server_stdin 'sudo tee /root/agent.new >/dev/null' <"$1"
    server "cd $COMPOSE_DIR && sudo cp /root/agent.new packages/.new && sudo chown root:root packages/.new && sudo chmod 0644 packages/.new && sudo mv -n packages/.new packages/$digest; sudo rm -f packages/.new /root/agent.new; sudo sha256sum packages/$digest | cut -c1-64"
}

order() {
    local version="$1" digest="$2" size="$3" signature now body request request_id proof
    now="$(server 'date -u +%Y-%m-%dT%H:%M:%S')"
    api_login
    poll "the platform heard $AGENT after $now (route /agents)" "$POLL_ATTEMPTS" heard_since "$now"
    if (($# > 3)); then signature="$4"; else signature="$(sign "$version" "$digest" "$size")"; fi
    [[ "$signature" =~ ^[0-9a-f]{128}$ ]] || { say "FAIL no signature to send for $version"; failures=$((failures + 1)); return 1; }
    body="{\"agent\":\"$AGENT\",\"version\":\"$version\",\"sha256\":\"$digest\",\"size\":$size,\"release_signature\":\"$signature\""
    request="$(gate post /commands/update/requests <<<"$body,\"ticket\":\"CHG-LA4C3\"}")"
    request_id="$(cut -d' ' -f3 <<<"$request")"
    [[ -n "$request_id" ]] || { say "FAIL request of $version: $request"; failures=$((failures + 1)); return 1; }
    proof="$(gate passkey update "$request_id" </dev/null)"
    ORDER_ANSWER="$(gate post /commands/update <<<"$body,\"request_id\":\"$request_id\"}")"
    read -r ORDER_SEQUENCE ORDER_ISSUED <<<"$(cut -d' ' -f4,5 <<<"$ORDER_ANSWER")" || true
    say "order $version ${digest:0:12} $size: request ${request%% *}, passkey $proof, order ${ORDER_ANSWER}"
    expect "the order of $version answered 201" grep -q '^201 ' <<<"$ORDER_ANSWER"
}

place_script() {
    local file="$work/$1.sh"
    shift
    printf '#!/bin/sh\n%s\n' "$*" >"$file"
    place "$file" >/dev/null
    printf '%s\n' "$file"
}

evidence() {
    local name="$1" since="$2"
    say "-- journal of $name"
    journal "$since"
    say "-- events on the platform"
    platform_events
    say "-- agent audit"
    audit_tail 4
}

helpers() {
    client "install -d -m 0700 $CLIENT_DIR"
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
    client_stdin "cat >$CLIENT_DIR/orders-client.sh" <<'CLIENT'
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
get)
    api -H "@$dir/o-auth" "$base$1"
    echo
    ;;
post)
    cat >"$dir/o-body"
    api -H "@$dir/o-auth" --output "$dir/o-reply" --write-out '%{http_code}' --data-binary "@$dir/o-body" "$base$1"
    printf ' %s %s %s %s %s\n' "$(sed -n 's/.*"code":"\([a-z_]*\)".*/\1/p' "$dir/o-reply")" "$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$dir/o-reply")" \
        "$(sed -n 's/.*"sequence":\([0-9]*\).*/\1/p' "$dir/o-reply")" "$(sed -n 's/.*"issued_at":\([0-9]*\).*/\1/p' "$dir/o-reply")" \
        "$(sed -n 's/.*"expires_at":\([0-9]*\).*/\1/p' "$dir/o-reply")"
    ;;
passkey)
    : >"$dir/o-body"
    begun="$(api -H "@$dir/o-auth" --output "$dir/o-begun" --write-out '%{http_code}' --data-binary "@$dir/o-body" "$base/access-requests/command/$1/$2/step-up/begin")"
    python3 -I "$dir/step-up.py" "$dir" "$dir/admin.json" "$origin" <"$dir/o-begun" >"$dir/o-assertion" || true
    printf '%s %s\n' "$begun" "$(api -H "@$dir/o-auth" --output "$dir/o-reply" --write-out '%{http_code}' --data-binary "@$dir/o-assertion" "$base/access-requests/command/$1/$2/step-up/complete")"
    ;;
esac
CLIENT
}

section_setup() {
    local output link ca bundle digest keys_digest public key start
    server 'sudo timeout 600 cloud-init status --wait; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades'
    client 'sudo timeout 600 cloud-init status --wait; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades'
    V0_HOST_STAGE="$UPDATE_PROOF_STAGE" V0_FLOW_ONLY='^prep_' "$TESTS_DIR/v0-flow.sh" "$task_id"
    say "install.sh $HOST --from-source on server"
    output="$(timeout "$INSTALL_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "cd $COMPOSE_DIR && sudo ./install.sh $HOST --from-source" 2>&1)" || { say "FAIL install.sh"; printf '%s\n' "$output" | sed -E 's|(enrol#[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]{43}|\1<code>|' | tail -n 30; exit 1; }
    link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$output")"
    say "$(grep -x 'install: done' <<<"$output")"
    helpers
    ca="$(server "sudo cat $COMPOSE_DIR/secrets/ca.crt")"
    client_stdin "cat >$CLIENT_DIR/ca.crt" <<<"$ca"
    client_stdin "cat >$CLIENT_DIR/v0-web-client.sh" <"$TESTS_DIR/v0-web-client.sh"
    client_stdin "cat >$CLIENT_DIR/lab-passkey.py" <"$COMPOSE_TESTS_DIR/lab-passkey.py"
    client_stdin "cat >$CLIENT_DIR/softauth.py" <"$COMPOSE_TESTS_DIR/softauth.py"
    printf '%s\n' "$link" | client_stdin "bash $CLIENT_DIR/v0-web-client.sh $CLIENT_DIR enrol $server_ip" | grep -c enrolled
    expect "the passkey was registered" client "test -s $CLIENT_DIR/admin.json"
    install -d -m 0700 "$work/release"
    (cd "$work/release" && "$UPDATE_PROOF_TOOL" keygen >keygen.out)
    sed -n 's/^seed //p' "$work/release/keygen.out" >"$work/release/release.seed"
    public="$(sed -n 's/^public //p' "$work/release/keygen.out")"
    rm -f "$work/release/keygen.out"
    key="$(printf '%s' "$public" | xxd -r -p | base64 -w0)"
    start="$(date +%s)"
    printf 'keys:\n  - id: owner-lab\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    revoked: false\n' "$key" "$((start - 3600))" "$((start + 86400))" >"$work/release/release-keys.yaml"
    say "release public key $key"
    keys_digest="$(digest_of "$work/release/release-keys.yaml")"
    bundle="$(server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $TENANT $AGENT /root/bundle-$AGENT $server_ip")"
    digest="$(sed -n 's/^manifest_digest: //p' <<<"$bundle")"
    server "sudo tar -C /root/bundle-$AGENT -cf - . | ssh endpoint 'sudo install -d -m 0700 /root/ostyr-bundle && sudo tar -C /root/ostyr-bundle -xpf -' && sudo rm -rf /root/bundle-$AGENT"
    V0_HOST_STAGE="$UPDATE_PROOF_STAGE" V0_FLOW_ONLY='^3 copy' "$TESTS_DIR/v0-flow.sh" "$task_id" >/dev/null
    client_stdin 'sudo install -m 0644 -o root -g root /dev/stdin /root/release-keys.yaml' <"$work/release/release-keys.yaml"
    client "cd /srv/ostyr-agent && sudo /bin/bash -p install.sh --release-keys /root/release-keys.yaml --release-keys-digest $keys_digest /srv/ostyr-stage /root/ostyr-bundle $digest 2>&1; echo exit=\$?" | tail -n 8
    expect "the agent service is active" client "systemctl is-active --quiet $UNIT"
    printf 'tenant: %s\nagents:\n  - agent_id: %s\n    asset: %s\n    criticality: high\n' "$TENANT" "$AGENT" "$AGENT" | server_stdin "sudo tee $COMPOSE_DIR/config/command-agents.yaml >/dev/null"
    sleep 60
    server "sudo docker logs --since 2m ostyr-platform-1 2>&1 | grep -E 'configuration reloaded|reload refused' | tail -n 2 | cut -c1-300"
    api_login
    poll "the platform lists $AGENT on /agents" "$POLL_ATTEMPTS" heard_since 2000
    agents_line
    say "N is $(digest_of "$UPDATE_PROOF_STAGE/usr/local/bin/ostyr-agent-linux"), N+1 is $(digest_of "$UPDATE_PROOF_NEXT")"
    expect "N runs" runs "$(digest_of "$UPDATE_PROOF_STAGE/usr/local/bin/ostyr-agent-linux")"
    journal '1 hour ago' | grep -m1 'agent started'
}

spool_bytes() { client "sudo find $SPOOL_DIR -maxdepth 1 -name 'spool*' -type f -printf '%s\n' | awk '{ total += \$1 } END { print total + 0 }'"; }

spool_low() {
    local first second
    first="$(spool_bytes)"
    sleep "$POLL_PAUSE_SECONDS"
    second="$(spool_bytes)"
    say "spool and sending bytes: $first then $second"
    ((first <= SPOOL_LOW_BYTES && second <= SPOOL_LOW_BYTES))
}

section_s1() {
    local old new since size
    old="$(digest_of "$UPDATE_PROOF_STAGE/usr/local/bin/ostyr-agent-linux")"
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    size="$(stat -c %s "$UPDATE_PROOF_NEXT")"
    say "== 1: $BASE_VERSION runs, $NEXT_VERSION is ordered, the agent is killed (-9) as soon as the marker is there"
    place "$UPDATE_PROOF_NEXT"
    poll "the spool is drained before the first order" "$POLL_ATTEMPTS" spool_low
    since="$(client_now)"
    client_stdin "cat >/tmp/kill-behind-marker.sh" <<'CLIENT'
#!/bin/bash
for i in $(seq 1 6000); do
    if [ -e /var/lib/ostyr-agent/source/update/pending ]; then
        pid="$(systemctl show -p MainPID --value ostyr-agent-linux)"
        exe="$(readlink "/proc/$pid/exe")"
        sha="$(sha256sum "/proc/$pid/exe" | cut -c1-12)"
        kill -9 "$pid"
        echo "marker seen at poll $i, killed pid $pid ($exe $sha): exit=$?"
        ls -l /usr/local/bin/ostyr-agent-linux
        exit 0
    fi
    sleep 0.05
done
echo "no marker seen"
CLIENT
    client "sudo systemd-run --quiet --collect --unit=la4c3-kill -p StandardOutput=file:/tmp/kill.log /bin/bash /tmp/kill-behind-marker.sh"
    order "$NEXT_VERSION" "$new" "$size"
    poll "the journal says agent started version=\"$NEXT_VERSION\" or a rollback" "$POLL_ATTEMPTS" journal_has "$since" "agent started version=\"$NEXT_VERSION\"\|rollback-check: rolled back\|update state at start"
    say "-- the kill"
    client "sudo cat /tmp/kill.log"
    poll "the marker is gone" "$LONG_POLL_ATTEMPTS" absent marker_present
    expect "after the kill there is a program at $BINARY" client "sudo test -x $BINARY"
    expect "the kill was sent" client "sudo grep -q 'killed pid' /tmp/kill.log"
    poll "the platform has update_confirmed $NEXT_VERSION" "$POLL_ATTEMPTS" platform_has_state update_confirmed "$NEXT_VERSION"
    expect "N+1 is the program on disk and the one that runs" runs "$new"
    inverted "N+1 is the program on disk and the one that runs (given N's digest)" runs "$old"
    expect "the journal says agent started version=\"$NEXT_VERSION\"" journal_has "$since" "agent started version=\"$NEXT_VERSION\""
    say "/agents: $(agents_line)"
    client "systemctl list-timers --no-pager $TIMER | head -n 3"
    expect "the rollback timer is listed" client "systemctl list-timers --no-pager $TIMER | grep -q $TIMER"
    evidence "step 1" "$since"
    say "== attack 2: a normal user (nobody) in $PREVIOUS_DIR and $STATE/update"
    client "sudo stat -c '%n %F %U:%G %a' $PREVIOUS_DIR $PREVIOUS_DIR/ostyr-agent-linux.previous $STATE $STATE/update; sudo sha256sum $PREVIOUS_DIR/ostyr-agent-linux.previous | cut -c1-12
        for c in 'touch $PREVIOUS_DIR/x' 'cp /usr/bin/true $PREVIOUS_DIR/ostyr-agent-linux.previous' 'rm -f $PREVIOUS_DIR/ostyr-agent-linux.previous' 'mv $PREVIOUS_DIR/ostyr-agent-linux.previous /tmp/p' 'touch $STATE/update/pending' 'rm -f $STATE/update/highest' 'mkdir $STATE/update/x'; do
            sudo -u nobody \$c 2>&1; echo \"  exit=\$?\"; done
        sudo sha256sum $PREVIOUS_DIR/ostyr-agent-linux.previous | cut -c1-12"
    expect "nobody cannot write beside previous" client "! sudo -u nobody touch $PREVIOUS_DIR/x 2>/dev/null"
    expect "nobody cannot remove previous" client "! sudo -u nobody rm -f $PREVIOUS_DIR/ostyr-agent-linux.previous 2>/dev/null"
    expect "nobody cannot create in update/" client "! sudo -u nobody touch $STATE/update/x 2>/dev/null"
    expect "previous holds N" client "sudo sha256sum $PREVIOUS_DIR/ostyr-agent-linux.previous | grep -q '^$old '"
}

section_s2() {
    local new size since before stored
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    size="$(stat -c %s "$UPDATE_PROOF_NEXT")"
    say "== 2 (attack 1): the stored file of $new holds other bytes of the same size, ordered as $CHANGED_VERSION"
    cp "$UPDATE_PROOF_NEXT" "$work/changed"
    printf 'X' | dd of="$work/changed" bs=1 seek=4096 conv=notrunc status=none
    say "changed file: $(digest_of "$work/changed") $(stat -c %s "$work/changed") bytes"
    server_stdin "sudo tee $COMPOSE_DIR/packages/$new >/dev/null" <"$work/changed"
    stored="$(server "sudo sha256sum $COMPOSE_DIR/packages/$new | cut -c1-64")"
    expect "the store holds other bytes under the ordered digest" test "$stored" != "$new"
    since="$(client_now)"
    before="$(exe_digest)"
    order "$CHANGED_VERSION" "$new" "$size"
    poll "the agent refuses with digest_mismatch" "$POLL_ATTEMPTS" audit_has digest_mismatch
    expect "sha256sum of the executable is the same before and after ($before)" test "$(exe_digest)" = "$before"
    inverted "sha256sum of the executable is the same as that of the changed file" test "$(exe_digest)" = "$(digest_of "$work/changed")"
    expect "no restart" absent journal_has "$since" 'agent started'
    server_stdin "sudo tee $COMPOSE_DIR/packages/$new >/dev/null" <"$UPDATE_PROOF_NEXT"
    stored="$(server "sudo sha256sum $COMPOSE_DIR/packages/$new | cut -c1-64")"
    expect "the true file is back in the store ($stored)" test "$stored" = "$new"
    evidence "step 2" "$since"
}

crash_checks() {
    say "-- leftovers (step 8)"
    client "sudo ls -la /usr/local/bin $PREVIOUS_DIR $STATE/update $STATE/update/stage; systemctl cat $UNIT ostyr-agent-linux-rollback.service --no-pager | grep -e rollback-check"
    expect "no partial copy in /usr/local/bin nor $PREVIOUS_DIR" client "test -z \"\$(sudo find /usr/local/bin $PREVIOUS_DIR -maxdepth 1 -name '.ostyr-agent-linux*')\""
    expect "both rollback lines start through /usr/bin/env" test "$(client "systemctl cat $UNIT ostyr-agent-linux-rollback.service --no-pager | grep -c '/usr/bin/env $PREVIOUS_DIR/ostyr-agent-linux.previous rollback-check'")" = 2
}

section_s3() {
    local new file digest since
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    say "== 3: a crashing package A ($CRASH_VERSION: exit 1)"
    file="$(place_script crash 'exit 1')"
    digest="$(digest_of "$file")"
    since="$(client_now)"
    order "$CRASH_VERSION" "$digest" "$(stat -c %s "$file")"
    poll "the rollback check says rolled back (starts)" "$POLL_ATTEMPTS" journal_has "$since" 'rollback-check: rolled back (starts)'
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$new"
    inverted "the crashing package runs" runs "$digest"
    say "exits of the new program in the journal: $(journal_count "$since" 'Main process exited, code=exited, status=1')"
    say "rolled_back: $(rolled_back_list)"
    expect "$CRASH_VERSION is in rolled_back" listed "$CRASH_VERSION"
    inverted "$HANG_VERSION is in rolled_back" listed "$HANG_VERSION"
    expect "the marker is gone" absent marker_present
    poll "the agent speaks to the platform again" "$POLL_ATTEMPTS" journal_has "$since" 'agent started'
    sleep 20
    say "platform events of $CRASH_VERSION:"
    platform_events | grep -F "$CRASH_VERSION" || true
    say "/agents: $(agents_line)"
    crash_checks
    evidence "step 3" "$since"
}

packages_counted() {
    server "sudo docker logs ostyr-gateway-1 2>&1 | grep -o 'packages_served: [0-9]*, packages_bytes: [0-9]*' | tail -n 1"
}

section_s4() {
    local file digest since served
    file="$work/crash.sh"
    digest="$(digest_of "$file")"
    say "== 4: package A ordered again"
    sleep "$COUNTER_PERIOD_SECONDS"
    served="$(packages_counted)"
    say "gateway counters before: $served"
    since="$(client_now)"
    order "$CRASH_VERSION" "$digest" "$(stat -c %s "$file")"
    poll "the agent refuses with rolled_back_before" "$POLL_ATTEMPTS" audit_has rolled_back_before
    sleep "$COUNTER_PERIOD_SECONDS"
    say "gateway counters after: $(packages_counted)"
    expect "no fetch: the gateway served no further package" test "$(packages_counted)" = "$served"
    expect "no restart" absent journal_has "$since" 'agent started'
    expect "$NEXT_VERSION still runs" runs "$(digest_of "$UPDATE_PROOF_NEXT")"
    evidence "step 4" "$since"
}

hang_order() {
    local version="$1" file
    file="$(place_script hang 'exec sleep 3600')"
    HANG_DIGEST="$(digest_of "$file")"
    order "$version" "$HANG_DIGEST" "$(stat -c %s "$file")"
    poll "the hung program is installed and runs" "$POLL_ATTEMPTS" client "sudo sha256sum $BINARY | grep -q '^$HANG_DIGEST ' && systemctl is-active --quiet $UNIT && ps -o args= -p \$(systemctl show -p MainPID --value $UNIT) | grep -q '^sleep 3600'"
    say "marker: $(client "sudo cat $STATE/update/pending | tr '\n' ' '")"
}

section_s5() {
    local new since
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    say "== 5: a hung package B ($HANG_VERSION: exec sleep 3600)"
    since="$(client_now)"
    hang_order "$HANG_VERSION"
    poll "the timer rolls it back (age)" "$LONG_POLL_ATTEMPTS" journal_has "$since" 'rollback-check: rolled back (age)'
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$new"
    expect "the timer's unit said it" client "sudo journalctl -u ostyr-agent-linux-rollback.service --no-pager --since '$since' | grep -q 'rolled back (age)'"
    inverted "the reason is watchdog" journal_has "$since" 'rolled back (watchdog)'
    expect "$HANG_VERSION is not in rolled_back" absent listed "$HANG_VERSION"
    expect "the marker is gone" absent marker_present
    say "rolled_back: $(rolled_back_list)"
    crash_checks
    sleep 20
    evidence "step 5" "$since"
}

section_s6c() {
    local new since file digest
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    say "== 6 C: ExecStartPre of the rollback removed, crashing package C ($BARE_CRASH_VERSION)"
    client "sudo cp -p $UNIT_FILE /root/unit.saved && sudo sed -i '/rollback-check/d' $UNIT_FILE && sudo systemctl daemon-reload && systemctl cat $UNIT --no-pager | grep -c rollback-check || true"
    file="$(place_script crash 'exit 1')"
    digest="$(digest_of "$file")"
    since="$(client_now)"
    order "$BARE_CRASH_VERSION" "$digest" "$(stat -c %s "$file")"
    poll "the crashing program has been started at least 10 times" "$POLL_ATTEMPTS" client "test \$(sudo journalctl -u $UNIT --no-pager --since '$since' | grep -c 'status=1/FAILURE') -ge 10"
    expect "no rollback although the starts passed 3: the program is still C" test "$(exe_digest)" = "$digest"
    expect "no rollback line yet" absent journal_has "$since" 'rolled back'
    poll "the timer rolls it back (age)" "$LONG_POLL_ATTEMPTS" journal_has "$since" 'rollback-check: rolled back (age)'
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$new"
    client "sudo cp -p /root/unit.saved $UNIT_FILE && sudo systemctl daemon-reload"
    expect "the unit line is restored" test "$(client "systemctl cat $UNIT --no-pager | grep -c rollback-check")" = 1
    say "starts that failed: $(journal_count "$since" 'status=1/FAILURE'); rolled_back: $(rolled_back_list)"
    say "-- journal of step 6 C (rollback lines)"
    journal "$since" | grep -e rollback -e 'agent started' -e 'kill' | head -n 20
    platform_events
}

marker_older_than() {
    client "test \$((\$(date +%s) - \$(sudo sed -n 's/^created[ :=]*//p' $STATE/update/pending))) -ge $1"
}

section_s6d() {
    local new since started
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    say "== 6 D: the timer stopped, hung package D ($STOPPED_HANG_VERSION): no rollback, then one after the timer starts"
    client "sudo systemctl stop $TIMER"
    expect "the timer is stopped" test "$(client "systemctl is-active $TIMER" || true)" = inactive
    since="$(client_now)"
    hang_order "$STOPPED_HANG_VERSION"
    poll "the marker is older than $QUIET_AGE_SECONDS s (past the age that rolls back)" "$LONG_POLL_ATTEMPTS" marker_older_than "$QUIET_AGE_SECONDS"
    expect "no rollback while the timer is stopped" absent journal_has "$since" 'rolled back'
    expect "the hung program is still there" test "$(exe_digest)" = "$HANG_DIGEST"
    started="$(client_now)"
    client "sudo systemctl start $TIMER"
    poll "a rollback after the timer started" "$POLL_ATTEMPTS" journal_has "$started" 'rollback-check: rolled back (age)'
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$new"
    expect "the marker is gone" absent marker_present
    sleep 20
    evidence "step 6 D" "$since"
}

gateway() { server "cd $COMPOSE_DIR && sudo docker compose --profile passkey $1 gateway 2>&1 | tail -n 2"; }

section_s7() {
    local new file digest size since started attempt took
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    say "== 7: the spool filled while the gateway is stopped, crashing package E ($DRAIN_VERSION) ordered during the drain"
    file="$(place_script crash 'exit 1')"
    digest="$(digest_of "$file")"
    size="$(stat -c %s "$file")"
    since="$(client_now)"
    gateway stop
    client "seq 1 $FILL_EXECUTIONS | timeout 500 xargs -P 4 -n 1 /usr/bin/true"
    sleep "$POLL_PAUSE_SECONDS"
    say "spool bytes with the gateway stopped: $(spool_bytes)"
    gateway start
    started="$(date +%s)"
    api_login
    for attempt in $(seq 1 "$ORDER_ATTEMPTS"); do
        order "$DRAIN_VERSION" "$digest" "$size"
        say "spool bytes at the order: $(spool_bytes)"
        if poll "the agent took order $attempt (stage started)" "$ORDER_LIFE_POLLS" client "sudo grep -rh '\"update.stage_started\"' /var/lib/ostyr-agent | grep -q '\"$DRAIN_VERSION\"'"; then
            break
        fi
        say "order $attempt was not taken; journal:"
        journal "$since" | grep -e expired -e refused | tail -n 3
        failures=$((failures - 1))
    done
    poll "the rollback check says rolled back (starts)" "$LONG_POLL_ATTEMPTS" journal_has "$since" 'rollback-check: rolled back (starts)\|fetch_failed'
    say "spool bytes after: $(spool_bytes)"
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$new"
    poll "the drain ended" "$LONG_POLL_ATTEMPTS" spool_low
    took=$(($(date +%s) - started))
    say "drain time from the gateway start to a low spool (upper bound): $took s"
    say "journal lines of the fetch: tried again=$(journal_count "$since" 'package fetch was tried again') refused_by_gateway=$(journal_count "$since" 'package fetch ended by the gateway') not_opened=$(journal_count "$since" 'package connection could not be opened') rate=$(journal_count "$since" 'request rate') fetch_failed=$(journal_count "$since" 'fetch_failed')"
    client "sudo journalctl -u $UNIT --no-pager -o short-iso --since '$since' | grep -e 'package ' -e 'update fetch' -e 'update settled' -e 'rollback-check' | cut -c1-260 | head -n 20"
    expect "E was fetched and installed" client "sudo grep -rh '\"command.update\"' /var/lib/ostyr-agent | grep '\"$DRAIN_VERSION\"' | grep -q '\"installing\"'"
    expect "$DRAIN_VERSION is in rolled_back" listed "$DRAIN_VERSION"
    evidence "step 7" "$since" | tail -n 25
}

next_version() {
    local count=0
    [[ ! -s "$work/refusals-count" ]] || count="$(<"$work/refusals-count")"
    printf '%s\n' "$((count + 1))" >"$work/refusals-count"
    printf '0.2.%s\n' "$((count + 1))"
}

# The process of the agent, the digests of the program on disk and of the one that runs, and update/: names, modes, owners, sizes and digests.
client_state() {
    client "pid=\$(systemctl show -p MainPID --value $UNIT); echo pid=\$pid; sudo sha256sum $BINARY /proc/\$pid/exe | cut -c1-64; sudo find $STATE/update -printf '%y %m %U %s /%P\n' 2>&1 | sort; sudo find $STATE/update -type f -exec sha256sum {} + 2>/dev/null | sort; echo end"
}

state_readable() { grep -c -x -E 'pid=[1-9][0-9]*|[0-9a-f]{64}|end' <<<"$1" | grep -q -x 4; }

state_kept() { state_readable "$1" && state_readable "$2" && [[ "$1" == "$2" ]]; }

state_line() { printf 'pid %s, on disk %s, running %s, update/ %s lines\n' "$(sed -n '1s/pid=//p' <<<"$1")" "$(sed -n '2p' <<<"$1" | cut -c1-12)" "$(sed -n '3p' <<<"$1" | cut -c1-12)" "$(($(wc -l <<<"$1") - 4))"; }

counts_line() { server "sudo docker logs --timestamps $GATEWAY 2>&1 | grep 'refused batches since the start' | tail -n 1"; }

gateway_start() { server "sudo docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' $GATEWAY"; }

# The value of one counter of a summary line; nothing when the line does not hold it, so that every comparison on it fails.
counter() { grep -o -E "$1: [0-9]+" <<<"$2" | cut -d' ' -f2; }

counter_moved() {
    local before after
    before="$(counter "$1" "$2")"
    after="$(counter "$1" "$3")"
    [[ -n "$before" && -n "$after" ]] && ((after - before == $4))
}

refused_sum() {
    local reason value sum=0
    for reason in "${REFUSED_REASONS[@]}"; do
        value="$(counter "packages_refused_$reason" "$1")"
        [[ -n "$value" ]] || return 1
        sum=$((sum + value))
    done
    printf '%s\n' "$sum"
}

sum_moved() {
    local before after
    before="$(refused_sum "$1")" && after="$(refused_sum "$2")" && ((after - before == $3))
}

counts_newer() {
    COUNTS_AFTER="$(counts_line)"
    [[ -n "$COUNTS_AFTER" && "${COUNTS_AFTER%% *}" > "$1" ]]
}

# The first summary line written after now: it is one interval or more after the last line before the order.
read_counts_after() {
    local now
    now="$(server 'date -u +%Y-%m-%dT%H:%M:%S.%N')"
    poll "the gateway wrote its counters after $now" "$ORDER_LIFE_POLLS" counts_newer "$now"
}

counts_text() { printf '%s served=%s refused=%s\n' "$(cut -c12-19 <<<"$1")" "$(counter packages_served "$1")" "$(refused_sum "$1")"; }

audit_line() { client "sudo grep -rhs -F '\"request_id\":\"command-update-$1\"' $STATE /var/lib/ostyr-agent | grep -F '\"action\":\"command.update\"' | sort -u"; }

settled() {
    SETTLED_LINE="$(audit_line "$1")"
    [[ -n "$SETTLED_LINE" ]]
}

settled_word() {
    local reason
    reason="$(sed -n 's/.*"reason":"\([a-z_]*\)".*/\1/p' <<<"$1")"
    printf '%s\n' "${reason:-$(sed -n 's/.*"result":"\([a-z_]*\)".*/\1/p' <<<"$1")}"
}

# The agent's own word as the platform stored it: no route of the platform gives the outcome of an update.
outcome_known() {
    OUTCOME="$(clickhouse_query "SELECT DISTINCT \`event.outcome\`, \`agent.command.reason\` FROM ostyr.events WHERE \`tenant\` = '$TENANT' AND \`agent.id\` = '$AGENT' AND \`event.dataset\` = 'ostyr.agent.command' AND \`agent.command.kind\` = 'update' AND \`agent.command.sequence\` = $1 AND \`agent.command.issued_at\` = $2 FORMAT CSV")"
    [[ "$OUTCOME" == \"* ]]
}

ping_answers() {
    local since answer sequence
    since="$(client_now)"
    answer="$(gate post /commands/ping <<<"{\"agent_id\":\"$AGENT\"}")"
    sequence="$(cut -d' ' -f4 <<<"$answer")"
    [[ "$answer" == 201* && -n "$sequence" ]] || { printf 'FAIL the ping was answered %s\n' "$answer"; failures=$((failures + 1)); return 1; }
    PING_ANSWER="$answer"
    poll "the agent answers the ping, sequence $sequence" "$ORDER_LIFE_POLLS" journal_has "$since" "settled kind=\"ping\" sequence=$sequence result=\"ok\""
}

placed() {
    local digest stored
    digest="$(digest_of "$1")"
    stored="$(place "$1")"
    expect "the store holds ${digest:0:12}" test "$stored" = "$digest"
}

# refused <label> <word> <counter that rises by one, or none> <version> <digest> <size> <signature>
# The signature is always given: the signing tool gives none for a version it has signed for other bytes, and an order must not leave with another one then.
refused() {
    local label="$1" word="$2" reason="$3" version="$4" digest="$5" size="$6" signature="$7"
    local before after counts started since got
    say "-- $label: $version ${digest:0:12} $size bytes, expected $word"
    [[ "$signature" =~ ^[0-9a-f]{128}$ ]] || { printf 'FAIL the signature to send is not one\n'; failures=$((failures + 1)); return 1; }
    counts="$(counts_line)"
    started="$(gateway_start)"
    before="$(client_state)"
    since="$(client_now)"
    order "$version" "$digest" "$size" "$signature"
    poll "the agent settled the order, sequence $ORDER_SEQUENCE" "$ORDER_LIFE_POLLS" settled "$ORDER_SEQUENCE"
    got="$(settled_word "$SETTLED_LINE")"
    expect "$label: the agent's word is $word (got $got)" test "$got" = "$word"
    poll "the platform stored the outcome" "$ORDER_LIFE_POLLS" outcome_known "$ORDER_SEQUENCE" "$ORDER_ISSUED"
    expect "$label: the platform stored a failure with $word (got $OUTCOME)" test "$OUTCOME" = "\"failure\",\"$word\""
    read_counts_after
    after="$(client_state)"
    say "before: $(state_line "$before"); after: $(state_line "$after")"
    expect "$label: the program, its process and update/ are those of before" state_kept "$before" "$after"
    expect "$label: no start of the agent since" absent journal_has "$since" 'agent started'
    say "counters: $(counts_text "$counts") then $(counts_text "$COUNTS_AFTER")"
    expect "$label: nothing was served" counter_moved packages_served "$counts" "$COUNTS_AFTER" 0
    if [[ "$reason" == none ]]; then
        expect "$label: the gateway was asked for nothing" sum_moved "$counts" "$COUNTS_AFTER" 0
    else
        expect "$label: packages_refused_$reason rose by one" counter_moved "packages_refused_$reason" "$counts" "$COUNTS_AFTER" 1
        expect "$label: that is the only request" sum_moved "$counts" "$COUNTS_AFTER" 1
    fi
    expect "$label: the gateway is the same process" test "$(gateway_start)" = "${started:?no start time of the gateway}"
    journal "$since" | grep -e 'update settled' -e 'update fetch' -e 'release keys' -e 'package fetch' | tail -n 6 || true
}

# As refused, with the signature of the owner for exactly this version, digest and size.
refused_signed() { refused "$@" "$(sign "$4" "$5" "$6")"; }

refusal_signed() {
    refused_signed "$@"
    ping_answers
}

refusal() {
    refused "$@"
    ping_answers
}

script_package() {
    local file="$work/$1.sh"
    printf '#!/bin/sh\nexit 1 # %s\n' "$1" >"$file"
    printf '%s\n' "$file"
}

server_file() { server "cd $COMPOSE_DIR/packages && sudo $*"; }

section_refusals_keys() {
    local new size version since file
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    size="$(stat -c %s "$UPDATE_PROOF_NEXT")"
    say "== 4: $RELEASE_KEYS moved away, a good order; the file back, then $NEXT_VERSION"
    placed "$UPDATE_PROOF_NEXT"
    poll "the spool is drained before the first order" "$POLL_ATTEMPTS" spool_low
    file="$(script_package keys)"
    placed "$file"
    version="$(next_version)"
    client "sudo stat -c '%n %U:%G %a %s' $RELEASE_KEYS && sudo mv $RELEASE_KEYS $RELEASE_KEYS_AWAY"
    expect "the keys file is away" absent client "sudo test -e $RELEASE_KEYS"
    refusal_signed "step 4, no keys file" release_keys_invalid none "$version" "$(digest_of "$file")" "$(stat -c %s "$file")" || say "step 4 ended early, the file goes back all the same"
    client "sudo mv $RELEASE_KEYS_AWAY $RELEASE_KEYS && sudo stat -c '%n %U:%G %a %s' $RELEASE_KEYS"
    since="$(client_now)"
    order "$NEXT_VERSION" "$new" "$size"
    poll "the platform has update_confirmed $NEXT_VERSION: the agent read the file again" "$POLL_ATTEMPTS" platform_has_state update_confirmed "$NEXT_VERSION"
    expect "$NEXT_VERSION is the program on disk and the one that runs" runs "$new"
    expect "the journal says agent started version=\"$NEXT_VERSION\"" journal_has "$since" "agent started version=\"$NEXT_VERSION\""
    ping_answers
    read_counts_after
    say "its fetch is in the counters of the next step: $(counts_text "$COUNTS_AFTER")"
}

section_refusals_signature() {
    local new size file digest bytes version signature
    new="$(digest_of "$UPDATE_PROOF_NEXT")"
    size="$(stat -c %s "$UPDATE_PROOF_NEXT")"
    say "== 1: the version that runs"
    refusal_signed "step 1, the version that runs" not_newer none "$NEXT_VERSION" "$new" "$size"
    say "== 2: a signature by another key, then one made for another size"
    (cd "$work/release" && "$UPDATE_PROOF_TOOL" keygen | sed -n 's/^seed //p' >other.seed)
    expect "the other key is another one" absent cmp -s "$work/release/release.seed" "$work/release/other.seed"
    file="$(script_package signature)"
    digest="$(digest_of "$file")"
    bytes="$(stat -c %s "$file")"
    placed "$file"
    version="$(next_version)"
    signature="$(sign_as other.seed linux "$version" "$digest" "$bytes")"
    refusal "step 2, another key" bad_signature none "$version" "$digest" "$bytes" "$signature"
    version="$(next_version)"
    signature="$(sign "$version" "$digest" "$((bytes + 1))")"
    refusal "step 2, another size" bad_signature none "$version" "$digest" "$bytes" "$signature"
    say "== 3: the signed package of $NEXT_VERSION under a higher version"
    version="$(next_version)"
    signature="$(sign "$NEXT_VERSION" "$new" "$size")"
    refusal "step 3, another version" bad_signature none "$version" "$new" "$size" "$signature"
    say "== attack 3: a signature valid for windows"
    version="$(next_version)"
    signature="$(sign_as release.seed windows "$version" "$digest" "$bytes")"
    refusal "attack 3, windows" bad_signature none "$version" "$digest" "$bytes" "$signature"
}

nats_script() {
    server_stdin 'cat >/tmp/la4c3b-body.sh'
    server "sudo docker run --rm --network ostyr_default -v $SEEDS_DIR/ca.crt:/ca.crt:ro -v $SEEDS_DIR/nats_admin_password:/pw:ro -v /tmp/la4c3b-body.sh:/body.sh:ro -v /tmp/la4c3b-envelope:/envelope:ro $NATS_BOX_IMAGE sh /body.sh"
}

nats_run() {
    nats_script <<SERVER
NATS_PASSWORD="\$(cat /pw)"
export NATS_PASSWORD
nats() { command nats --server tls://nats:4222 --tlsfirst --tlsca /ca.crt --user admin "\$@"; }
$1
SERVER
}

purge_orders() { nats_run "nats stream purge orders --subject orders.$1.$AGENT -f >/dev/null && echo purged orders.$1.$AGENT; nats stream subjects orders 2>&1 | grep -c 'orders.$1.$AGENT ' || true"; }

publish_envelope() { nats_run "base64 -d /envelope >/tmp/e && nats pub orders.$1.$AGENT --force-stdin </tmp/e 2>&1 | tail -n 1"; }

keep_envelope() {
    nats_run "nats stream get orders --last-for orders.$TENANT.$AGENT --json | jq -r .data" | server_stdin 'cat >/tmp/la4c3b-kept && cat /tmp/la4c3b-kept >/tmp/la4c3b-envelope'
    say "envelope kept: $(server 'base64 -d /tmp/la4c3b-envelope | sha256sum | cut -c1-12; base64 -d /tmp/la4c3b-envelope | wc -c' | tr '\n' ' ')bytes"
}

# hand_signed <seed> <key id> <class> <tenant> <sequence> <action> [parameter]: signed on the server, with the seed read there
hand_signed() {
    server "sudo $SERVER_TOOL sign \$(sudo cat $SEEDS_DIR/command_$1_seed) $2 $3 $AGENT $4 $5 $6 ${7:-} | xxd -r -p | base64 -w0 >/tmp/la4c3b-envelope; base64 -d /tmp/la4c3b-envelope | wc -c"
}

install_tool() {
    server 'touch /tmp/la4c3b-envelope'
    server_stdin "sudo install -D -m 0755 /dev/stdin $SERVER_TOOL" <"$UPDATE_PROOF_TOOL"
    expect "the signing tool is on the server" test "$(server "sha256sum $SERVER_TOOL | cut -c1-64")" = "$(digest_of "$UPDATE_PROOF_TOOL")"
}

number_is() { [[ "$1" =~ ^[0-9]+$ ]] && (($1 == $2)); }

number_is_not() { [[ "$1" =~ ^[0-9]+$ ]] && (($1 != $2)); }

# by_hand <label> <text of the refusal> <seed> <key id> <class> <sequence>
by_hand() {
    local label="$1" text="$2" sequence="$6" file digest bytes version before after since counts
    say "-- $label: signed on the server by $4 as $5, sequence $sequence"
    file="$(script_package hand)"
    digest="$(digest_of "$file")"
    bytes="$(stat -c %s "$file")"
    placed "$file"
    version="$(next_version)"
    purge_orders "$TENANT"
    expect "$label: the order was signed" number_is_not "$(hand_signed "$3" "$4" "$5" "$TENANT" "$sequence" update "$version,$digest,$bytes,$(sign "$version" "$digest" "$bytes")")" 0
    counts="$(counts_line)"
    before="$(client_state)"
    sleep 2
    since="$(client_now)"
    publish_envelope "$TENANT"
    poll "$label: the agent says $text" "$ORDER_LIFE_POLLS" journal_has "$since" "command refused reason=$text"
    read_counts_after
    after="$(client_state)"
    say "before: $(state_line "$before"); after: $(state_line "$after")"
    expect "$label: the program, its process and update/ are those of before" state_kept "$before" "$after"
    expect "$label: no update was begun" number_is "$(journal_count "$since" 'update settled')" 0
    expect "$label: nothing was served" counter_moved packages_served "$counts" "$COUNTS_AFTER" 0
    expect "$label: the gateway was asked for nothing" sum_moved "$counts" "$COUNTS_AFTER" 0
    journal "$since" | grep -e 'command refused' | tail -n 2
}

section_refusals_hand() {
    local sequence since file
    install_tool
    say "== attack 1: an update signed by a key that may not"
    file="$(script_package before-hand)"
    placed "$file"
    refusal "before the orders by hand" bad_signature none "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")" "$(sign "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")")"
    sequence=$((ORDER_SEQUENCE + 1))
    by_hand "attack 1, policy-1 as sensitive" 'action `update` is outside the scope of the signing key' policy policy-1 sensitive "$sequence"
    by_hand "attack 1, routine-1 as routine" 'sensitive action signed by a routine key' routine routine-1 routine "$sequence"
    say "== attack 6: a digest that is not in the store; its sequence shows that the orders by hand moved nothing"
    file="$(script_package missing)"
    expect "the store has no such file" absent server "sudo test -e $COMPOSE_DIR/packages/$(digest_of "$file")"
    since="$(client_now)"
    refusal_signed "attack 6, not in the store" fetch_failed missing "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")"
    expect "the platform's order had the number $sequence of the orders by hand, and was taken" test "$ORDER_SEQUENCE" = "$sequence"
    expect "the agent did not try the fetch again" number_is "$(journal_count "$since" 'package fetch was tried again')" 0
}

section_refusals_replay() {
    local sequence issued expires since expired
    server 'touch /tmp/la4c3b-envelope'
    say "== attack 2: the envelope of an accepted ping, again within its life, then after"
    purge_orders "$TENANT"
    since="$(client_now)"
    ping_answers
    sequence="$(cut -d' ' -f4 <<<"$PING_ANSWER")"
    issued="$(cut -d' ' -f5 <<<"$PING_ANSWER")"
    expires="$(cut -d' ' -f6 <<<"$PING_ANSWER")"
    [[ "$sequence" =~ ^[0-9]+$ && "$issued" =~ ^[0-9]+$ && "$expires" =~ ^[0-9]+$ ]] || {
        say "FAIL the platform gave no number, no issue time or no end of life for the ping: $PING_ANSWER"
        failures=$((failures + 1))
        return 1
    }
    keep_envelope
    purge_orders "$TENANT"
    sleep 2
    expired="$(client_now)"
    publish_envelope "$TENANT"
    say "published $(($(client 'date +%s') - issued)) s after its issue, it lives $((expires - issued)) s"
    poll "attack 2, within its life: ReplayedSequence" "$ORDER_LIFE_POLLS" journal_has "$expired" 'command refused reason=sequence number is not greater than the last accepted one'
    expect "attack 2: it was not expired then" number_is "$(journal_count "$expired" 'command is expired')" 0
    purge_orders "$TENANT"
    poll "the order is past its life" "$POLL_ATTEMPTS" client "test \$(date +%s) -gt $((expires + EXPIRED_AFTER_SECONDS))"
    expired="$(client_now)"
    publish_envelope "$TENANT"
    poll "attack 2, after its life: Expired" "$ORDER_LIFE_POLLS" journal_has "$expired" 'command refused reason=command is expired'
    expect "attack 2: that refusal is not the one of the number" number_is "$(journal_count "$expired" 'not greater than')" 0
    expect "attack 2: the ping was done once" number_is "$(journal_count "$since" "settled kind=\"ping\" sequence=$sequence ")" 1
    journal "$since" | grep -e 'command refused' -e 'settled kind' | tail -n 5
    purge_orders "$TENANT"
    ping_answers
}

store_case() {
    local reason="$1" file digest
    file="$(script_package "store-$reason")"
    digest="$(digest_of "$file")"
    say "== attack 5, $reason"
    placed "$file"
    case "$reason" in
    owner) server_file "chown 1000:1000 $digest" ;;
    link) server_file "ln $digest ../la4c3b-second-link" ;;
    symlink) server_file "mv $digest la4c3b-target" && server_file "ln -s la4c3b-target $digest" ;;
    size) server_file "truncate -s $OVERSIZE_BYTES $digest" ;;
    mode) server_file "chmod 0666 $digest" ;;
    esac
    server_file "stat -c '%F uid %u mode %a links %h size %s' $digest"
    refusal_signed "attack 5, $reason" fetch_failed "$reason" "$(next_version)" "$digest" "$(stat -c %s "$file")"
}

store_repaired() {
    local reason="$1" file digest
    file="$(script_package "store-$reason")"
    digest="$(digest_of "$file")"
    server_file "rm -f $digest la4c3b-target ../la4c3b-second-link"
    placed "$file"
}

section_refusals_store() {
    local reason
    for reason in owner link symlink size mode; do
        store_case "$reason"
    done
}

start_other_agent() {
    server "sudo rm -rf /root/bundle-other; cd $COMPOSE_DIR && sudo ./issue-agent.sh $OTHER_TENANT $AGENT /root/bundle-other $server_ip >/dev/null"
    server "sudo tar -C /root/bundle-other -cf - ." | client_stdin "sudo rm -rf $OTHER_DIR; sudo install -d -m 0700 $OTHER_DIR $OTHER_DIR/state $OTHER_DIR/state/source $OTHER_DIR/state/source/shell && sudo tar -C $OTHER_DIR -xpf -"
    client "sudo sed -e 's|/etc/ostyr/|$OTHER_DIR/|g' -e 's|/var/lib/ostyr-agent/|$OTHER_DIR/state/|g' -e 's|^tenant: .*|tenant: \"$OTHER_TENANT\"|' -e 's|^agent_id: .*|agent_id: \"$AGENT\"|' /etc/ostyr/agent.yaml | sudo tee $OTHER_DIR/agent.yaml >/dev/null"
    client "sudo sed -e 's|/etc/ostyr/|$OTHER_DIR/|g' -e 's|/var/lib/ostyr-agent/|$OTHER_DIR/state/|g' -e 's|enabled: true|enabled: false|' /etc/ostyr/linux.yaml | sudo tee $OTHER_DIR/linux.yaml >/dev/null"
    client "sudo systemd-run --quiet --collect --unit=$OTHER_UNIT --property=RuntimeMaxSec=3600 $BINARY $OTHER_DIR/linux.yaml"
}

# The orders one agent saw: taken, refused by its verifier or settled by its update thread.
orders_seen() { client "lines=\$(sudo journalctl -u $1 --no-pager --since '$2') || exit 2; grep -c -e 'settled kind' -e 'command refused' -e 'update settled' <<<\"\$lines\" || true"; }

saw() { client "lines=\$(sudo journalctl -u $1 --no-pager --since '$2') || exit 2; grep -q -e '$3' <<<\"\$lines\""; }

section_refusals_tenant() {
    local since file
    say "== 5: an agent $AGENT of the tenant $OTHER_TENANT beside $TENANT/$AGENT"
    [[ -n "$(server "test -x $SERVER_TOOL && echo present" || true)" ]] || install_tool
    start_other_agent
    sleep "$OTHER_FLOOR_SECONDS"
    expect "the other agent runs" client "systemctl is-active --quiet $OTHER_UNIT"
    purge_orders "$TENANT"
    sleep 2
    since="$(client_now)"
    hand_signed routine routine-1 routine "$OTHER_TENANT" 1 ping
    publish_envelope "$OTHER_TENANT"
    poll "the order of $OTHER_TENANT/$AGENT is done by its own agent" "$ORDER_LIFE_POLLS" saw "$OTHER_UNIT" "$since" 'settled kind="ping" sequence=1 result="ok"'
    sleep "$STREAM_TURN_SECONDS"
    expect "$TENANT/$AGENT saw none of it" number_is "$(orders_seen "$UNIT" "$since")" 0
    purge_orders "$OTHER_TENANT"
    sleep 2
    since="$(client_now)"
    file="$(script_package tenant)"
    placed "$file"
    refusal "step 5, an order for $TENANT/$AGENT" bad_signature none "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")" "$(sign "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")")"
    sleep "$STREAM_TURN_SECONDS"
    say "orders seen since: $TENANT/$AGENT $(orders_seen "$UNIT" "$since"), $OTHER_TENANT/$AGENT $(orders_seen "$OTHER_UNIT" "$since")"
    expect "$TENANT/$AGENT saw its orders" number_is_not "$(orders_seen "$UNIT" "$since")" 0
    expect "$OTHER_TENANT/$AGENT saw none of them" number_is "$(orders_seen "$OTHER_UNIT" "$since")" 0
    say "-- the last of them put on the subject of $OTHER_TENANT: the check above can fail"
    keep_envelope
    publish_envelope "$OTHER_TENANT"
    poll "$OTHER_TENANT/$AGENT sees it, and refuses it" "$ORDER_LIFE_POLLS" saw "$OTHER_UNIT" "$since" 'command refused reason=command addressed to another tenant'
    inverted "$OTHER_TENANT/$AGENT saw none of them" number_is "$(orders_seen "$OTHER_UNIT" "$since")" 0
    client "sudo journalctl -u $OTHER_UNIT --no-pager --since '$since' | grep -e 'command refused' -e settled | tail -n 2 | cut -c1-260"
    client "sudo systemctl stop $OTHER_UNIT"
    purge_orders "$OTHER_TENANT"
}

denied() {
    local answer
    answer="$(client "sudo -u $VISITOR $* </dev/null 2>&1; echo exit=\$?")"
    printf '     %s: %s\n' "$*" "$(tr '\n' ' ' <<<"$answer")" >&2
    [[ "$answer" == *'Permission denied'* && "$answer" == *'exit='[1-9]* ]]
}

guarded_state() { client "sudo stat -c '%n %F %U:%G %a %s %Y' /etc/ostyr $RELEASE_KEYS $PREVIOUS_DIR $PREVIOUS_DIR/ostyr-agent-linux.previous $STATE $STATE/update $STATE/update/stage; sudo sha256sum $RELEASE_KEYS $PREVIOUS_DIR/ostyr-agent-linux.previous | cut -c1-64"; }

section_refusals_user() {
    local before after line
    say "== attack 4: an ordinary user on the machine"
    client "id $VISITOR 2>/dev/null || sudo useradd --create-home $VISITOR; id $VISITOR"
    before="$(guarded_state)"
    printf '%s\n' "$before"
    expect "the seven places and the two digests were read" number_is "$(wc -l <<<"$before")" 9
    inverted "the user is refused in his own home" denied "touch /home/$VISITOR/own"
    for line in "tee -a $RELEASE_KEYS" "cp /etc/hostname $RELEASE_KEYS" "rm -f $RELEASE_KEYS" "mv /home/$VISITOR/own $RELEASE_KEYS" "touch /etc/ostyr/x" \
        "touch $PREVIOUS_DIR/x" "cp /usr/bin/true $PREVIOUS_DIR/ostyr-agent-linux.previous" "rm -f $PREVIOUS_DIR/ostyr-agent-linux.previous" \
        "mv -f /home/$VISITOR/own $PREVIOUS_DIR/ostyr-agent-linux.previous" "touch $STATE/update/stage/x" "cp /usr/bin/true $STATE/update/stage/x" "ls $STATE/update/stage" \
        "touch $STATE/update/pending" "rm -f $STATE/update/highest"; do
        expect "refused: $line" denied "$line"
    done
    after="$(guarded_state)"
    expect "nothing changed there" test "$after" = "$before"
}

# control <label> <arguments of refused>: the same checks on a good order, in place of the refused one; the word, the state and the store must each fail
control() {
    local label="$1" output line
    say "== control: a good order in place of: $label"
    output="$(refused_signed "$@" 2>&1)" || true
    sed 's/^/   | /' <<<"$output"
    for line in "the agent's word is" 'the platform stored a failure' 'the program, its process and update/ are those of before' 'nothing was served'; do
        expect "the check fails on a good order: $label: $line" grep -q -F "FAIL $label: $line" <<<"$output"
    done
    poll "$NEXT_VERSION runs again" "$POLL_ATTEMPTS" runs "$(digest_of "$UPDATE_PROOF_NEXT")"
    poll "the marker is gone" "$POLL_ATTEMPTS" absent marker_present
}

section_refusals_controls() {
    local reason file label word
    while IFS='|' read -r label word; do
        file="$(script_package "control-${word}-${label//[^a-z0-9]/}")"
        placed "$file"
        control "$label" "$word" none "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")" </dev/null
    done <<'CASES'
step 1, the version that runs|not_newer
step 2, another key|bad_signature
step 2, another size|bad_signature
step 3, another version|bad_signature
step 4, no keys file|release_keys_invalid
CASES
    for reason in owner link symlink size mode; do
        file="$(script_package "store-$reason")"
        store_repaired "$reason"
        control "attack 5, $reason" fetch_failed "$reason" "$(next_version)" "$(digest_of "$file")" "$(stat -c %s "$file")"
    done
    ping_answers
}

section_refusals() {
    local part
    for part in keys signature hand replay store tenant user controls; do
        "section_refusals_$part"
        say "part $part ended, failures so far: $failures"
    done
}

section_scan() {
    local file control seed found=0
    control="$(sed -n 's/^    public_key: //p' "$work/release/release-keys.yaml")"
    for file in "$@"; do
        say "scan $file: control value (release public key) lines=$(grep -c -F -- "$control" "$file" || true), release seed lines=$(grep -c -F -f "$work/release/release.seed" "$file" || true), bearer lines=$(grep -c 'Bearer [A-Za-z0-9_-]' "$file" || true), enrolment codes=$(grep -c -E 'enrol#[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}' "$file" || true)"
        expect "no release seed in $file" absent grep -q -F -f "$work/release/release.seed" "$file"
        if grep -q -F -- "$control" "$file"; then found=$((found + 1)); fi
    done
    expect "the seed file is not empty" test -s "$work/release/release.seed"
    expect "the control value was found in $found file(s)" test "$found" -ge 1
    cat "$@" | server_stdin "sudo install -m 0600 /dev/stdin /root/la4c3b-scan"
    expect "the server holds the whole transcript" test "$(server "sudo cat /root/la4c3b-scan | wc -c")" = "$(cat "$@" | wc -c)"
    for seed in "${COMMAND_SEEDS[@]}"; do
        expect "the seed file command_${seed}_seed holds 64 hexadecimal characters" server "sudo grep -q -x -E '[0-9a-f]{64}' $SEEDS_DIR/command_${seed}_seed"
        expect "no command_${seed}_seed in the transcripts" absent server "sudo grep -q -F -f $SEEDS_DIR/command_${seed}_seed /root/la4c3b-scan"
        expect "the same search finds command_${seed}_seed once it is added" server "sudo cat /root/la4c3b-scan $SEEDS_DIR/command_${seed}_seed | sudo grep -q -F -f $SEEDS_DIR/command_${seed}_seed"
    done
    server 'sudo rm -f /root/la4c3b-scan'
}

for section in "$@"; do
    case "$section" in
    scan)
        section_scan "${UPDATE_PROOF_LOGS:?}"/*.log
        break
        ;;
    setup | s1 | s2 | s3 | s4 | s5 | s6c | s6d | s7 | refusals | refusals_keys | refusals_signature | refusals_hand | refusals_replay | refusals_store | refusals_tenant | refusals_user | refusals_controls) "section_$section" ;;
    *)
        echo "update-linux-proof: unknown section $section" >&2
        exit 2
        ;;
    esac
    say "section $section ended, failures so far: $failures"
done
((failures == 0))
