#!/usr/bin/env bash
# Usage: deploy/compose/tests/crowdsec-lab.sh <task-id>
# Live proof of CrowdSec behind the WAF (T988C3b). Needs the v0-pair lab (LAB_PROFILE=v0-pair lab/up.sh <task-id>) with `server` holding the compose stack installed
# by compose-lab.sh (COMPOSE_LAB_VM=server) with the public name lab.example, and `client` as the off-host peer. Prints "ok" or "FAIL" per check (items 1 to 8), then
# "attack N" lines. A line starting "info" is a measurement.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
readonly TESTS_DIR REPO_DIR
readonly PUBLIC_HOST=lab.example
readonly API_PORT=8443
readonly COMPOSE_PATH=/srv/ostyr-lab/compose
readonly CS_ADDRESS=172.29.75.11
readonly WAF_CS_ADDRESS=172.29.75.10
readonly VOLUME=ostyr_crowdsecstate
readonly IMAGE=ostyr-crowdsec:local
readonly POLL_ATTEMPTS=45
readonly POLL_PAUSE_SECONDS=2
readonly XSS='%3Cscript%3Ealert%281%29%3C/script%3E'
readonly CRS_PATH="/health?q=$XSS"
readonly MODE_FILE=$COMPOSE_PATH/config/crowdsec-mode.yaml
readonly MODE_BLOCK_FILE=$COMPOSE_PATH/config/crowdsec-mode-block.yaml
readonly MODE_DETECT_KEEP=/tmp/crowdsec-mode-detect.keep
readonly NEEDLES=/root/cs-needles
readonly ROUTES=$COMPOSE_PATH/secrets/waf/routes.yaml
readonly BIG_BODY_BYTES=2097152
readonly MID_BODY_BYTES=900000
readonly HEALTH_AGE_ATTEMPTS=40
readonly CAPTURE_SECONDS=25
readonly UNHEALTHY_ATTEMPTS=60
readonly UNHEALTHY_PAUSE_SECONDS=10
readonly SILENT_PORT=9999
readonly APPSEC_PORT=7422
readonly HELD_MIN_SECONDS=28
readonly HELD_MAX_SECONDS=36
readonly REQUEST_GUARD_SECONDS=60
readonly LIFT_AFTER_SECONDS=10
readonly LOAD_SECONDS=20
readonly LOAD_LEAD_SECONDS=5

task_id="${1:?usage: crowdsec-lab.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_address="$(awk '$1 == "server" {print $3}' "$lab_state/vms.txt")"
client_address="$(awk '$1 == "client" {print $3}' "$lab_state/vms.txt")"
failures=0
pair_dir="$REPO_DIR/target/crowdsec-lab-$$"
mkdir -p "$pair_dir"
trap 'rm -rf "$pair_dir"' EXIT
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

on_server() {
    ssh -n "${ssh_options[@]}" "ubuntu@$server_address" "$@"
}

to_server() {
    ssh "${ssh_options[@]}" "ubuntu@$server_address" "$@"
}

on_client() {
    ssh -n "${ssh_options[@]}" "ubuntu@$client_address" "$@"
}

compose() {
    on_server "cd $COMPOSE_PATH && sudo docker compose --profile passkey $*"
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

absent() {
    ! "$@"
}

container_of() {
    compose "ps -q $1" | tr -d '\r'
}

pid_of() {
    on_server "sudo docker inspect -f '{{.State.Pid}}' $(container_of "$1")"
}

cscli() {
    on_server "sudo docker exec $(container_of crowdsec) cscli $*"
}

client_curl() {
    on_client "curl --silent --noproxy '*' --cacert /tmp/lab-ca.crt --resolve $PUBLIC_HOST:$API_PORT:$server_address $*"
}

server_curl() {
    on_server "sudo curl --silent --noproxy '*' --cacert $COMPOSE_PATH/secrets/ca.crt --resolve $PUBLIC_HOST:$API_PORT:$server_address $*"
}

status_of() {
    "$1" "-o /dev/null -w '%{http_code}' https://$PUBLIC_HOST:$API_PORT$2" || true
}

poll_status() {
    local caller="$1" path="$2" wanted="$3" _attempt status=""
    for _attempt in $(seq "$POLL_ATTEMPTS"); do
        status="$(status_of "$caller" "$path")"
        if [[ "$status" == "$wanted" ]]; then
            printf '%s' "$status"
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    printf '%s' "$status"
}

waf_log() {
    on_server "sudo docker logs $(container_of waf) 2>&1" | tail -n "$1"
}

crowdsec_log() {
    on_server "sudo docker logs $(container_of crowdsec) 2>&1" | tail -n "$1"
}

wait_healthy() {
    local state="" _attempt
    for _attempt in $(seq "$POLL_ATTEMPTS"); do
        state="$(compose "ps --format '{{.Health}}' $1" | tr -d '\r')"
        if [[ "$state" == healthy ]]; then
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    return 1
}

time_of() {
    "$1" "-o /dev/null -w '%{time_total}' https://$PUBLIC_HOST:$API_PORT$2" || true
}

health_script_status() {
    on_server "sudo docker exec $(container_of crowdsec) /usr/bin/timeout -k 1 7 /etc/ostyr-crowdsec/health.sh >/dev/null 2>&1; echo \$?"
}

wait_health_script() {
    local wanted="$1" _attempt
    for _attempt in $(seq "$HEALTH_AGE_ATTEMPTS"); do
        if [[ "$(health_script_status)" == "$wanted" ]]; then
            return 0
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    return 1
}

set_mode() {
    on_server "sudo tee $MODE_FILE <$1 >/dev/null && sudo $COMPOSE_PATH/reload.sh crowdsec >/dev/null"
}

volume_run() {
    local user="$1"
    shift
    on_server "sudo docker run --rm -u $user -v $VOLUME:/s:ro --entrypoint $*"
}

refuse_from_waf() {
    on_server "sudo nsenter -t $(pid_of crowdsec) -n iptables -I INPUT -p tcp --dport $1 -s $WAF_CS_ADDRESS -j $2"
}

allow_from_waf() {
    on_server "sudo nsenter -t $(pid_of crowdsec) -n iptables -D INPUT -p tcp --dport $1 -s $WAF_CS_ADDRESS -j $2"
}

answer_of() {
    client_curl "--max-time $REQUEST_GUARD_SECONDS -o /dev/null -w '%{http_code} %{time_total}' https://$PUBLIC_HOST:$API_PORT$1" || true
}

send_pair() {
    answer_of "/$1?q=$XSS" >"$pair_dir/crs" &
    answer_of /health >"$pair_dir/health" &
}

status_in() {
    awk '{print $1}' "$pair_dir/$1"
}

refused_late() {
    awk -v low="$HELD_MIN_SECONDS" -v high="$HELD_MAX_SECONDS" '{found = ($1 == 500 && $2 >= low && $2 <= high)} END {exit !found}' "$pair_dir/$1"
}

waf_refusal_lines() {
    on_server "sudo docker logs --since $1 $(container_of waf) 2>&1" | grep -c 'appsec component ' || true
}

platform_hits() {
    on_server "sudo docker logs $(container_of platform) 2>&1" | grep -c -F "$1" || true
}

server_now() {
    on_server 'date +%s.%N'
}

held_case() {
    local name="$1" target="$2" marker="f109i-$$-held-$3" since
    since="$(server_now)"
    refuse_from_waf 7422 "$target"
    send_pair "$marker"
    wait
    allow_from_waf 7422 "$target"
    printf 'info (4%s) AppSec %s: CRS request %s s, /health %s s\n' "$3" "$name" "$(cat "$pair_dir/crs")" "$(cat "$pair_dir/health")"
    expect "with AppSec $name the CRS request is refused 500 after $HELD_MIN_SECONDS to $HELD_MAX_SECONDS s" refused_late crs
    expect "with AppSec $name /health is refused 500 after $HELD_MIN_SECONDS to $HELD_MAX_SECONDS s" refused_late health
    expect "with AppSec $name the waf logs the refusal (appsec component)" test "$(waf_refusal_lines "$since")" -ge 1
    expect "with AppSec $name the refused CRS request never reaches the platform" test "$(platform_hits "$marker")" = 0
}

listeners_are_exact() {
    local listeners
    listeners="$(on_server "sudo nsenter -t $(pid_of crowdsec) -n ss -ltnH" | awk '$4 !~ /^127\.0\.0\.11:/ {print $4}' | sort | xargs)"
    printf 'info crowdsec listeners: %s\n' "$listeners"
    [[ "$listeners" == "$CS_ADDRESS:7422 $CS_ADDRESS:8081" ]]
}

ssh "${ssh_options[@]}" "ubuntu@$server_address" "sudo cat $COMPOSE_PATH/secrets/ca.crt" | ssh "${ssh_options[@]}" "ubuntu@$client_address" 'cat >/tmp/lab-ca.crt'
on_server "sudo cp -p $MODE_FILE $MODE_DETECT_KEEP"

printf 'info (1) detection, then blocking by the named file and SIGHUP, then detection again\n'
expect "the shipped mode file is detection: a CRS request gets 200" test "$(status_of client_curl "$CRS_PATH")" = 200
expect "the clean request gets 200" test "$(status_of client_curl /health)" = 200
printf 'info alerts after the detection request:\n%s\n' "$(cscli "alerts list -o raw" | head -n 3 | cut -c1-160)"
expect "the detection request raised an alert" grep -q 'anomaly score block' <<<"$(cscli "alerts list -o raw")"
set_mode "$MODE_BLOCK_FILE"
expect "after the blocking file and SIGHUP a CRS request is 403 within the poll" test "$(poll_status client_curl "$CRS_PATH" 403)" = 403
expect "the block is logged by crowdsec" grep -q 'WAF block' <<<"$(crowdsec_log 60)"
set_mode "$MODE_DETECT_KEEP"
expect "after the detection file and SIGHUP the CRS request is 200 again" test "$(poll_status client_curl "$CRS_PATH" 200)" = 200
expect "the mode file is byte for byte the shipped one" on_server "sudo cmp $MODE_FILE $MODE_DETECT_KEEP"

printf 'info (2) a ban decision for the client address\n'
cscli "decisions add --ip $client_address --duration 10m --reason lab-proof" >/dev/null
expect "the banned client gets 403 within the poll" test "$(poll_status client_curl /health 403)" = 403
expect "the server's own address still gets 200" test "$(status_of server_curl /health)" = 200

printf 'info (3) the LAPI refused to the waf: the existing ban still applies, a new request passes\n'
refuse_from_waf 8081 'REJECT --reject-with tcp-reset'
sleep "$((POLL_PAUSE_SECONDS * 8))"
expect "with the LAPI refused the existing ban still gives 403" test "$(status_of client_curl /health)" = 403
expect "with the LAPI refused the server's address still gets 200 (a new request passes)" test "$(status_of server_curl /health)" = 200
expect "with the LAPI refused the crowdsec health script fails within the poll (the stale last pull makes it loud)" wait_health_script 1
printf 'info waf log lines about crowdsec with the LAPI refused: %s\n' "$(waf_log 400 | grep -c '"logger":"crowdsec' || true)"
allow_from_waf 8081 'REJECT --reject-with tcp-reset'
expect "with the LAPI back the health script passes again within the poll" wait_health_script 0
cscli "decisions delete --ip $client_address" >/dev/null
expect "after the ban is deleted the client gets 200 within the poll" test "$(poll_status client_curl /health 200)" = 200

printf 'info (4) AppSec refused or silent to the waf: the request waits up to 30 s, then is refused; back in time, it is judged\n'
printf 'info latency of a clean request before: %s s\n' "$(time_of client_curl /health)"
set_mode "$MODE_BLOCK_FILE"
poll_status client_curl "$CRS_PATH" 403 >/dev/null
status_of client_curl "/f109i-$$-passes" >/dev/null
expect "the platform log counts a request that did pass (the hit counter works)" test "$(platform_hits "f109i-$$-passes")" -ge 1
held_case "refused (reset)" 'REJECT --reject-with tcp-reset' a

since="$(server_now)"
refuse_from_waf 7422 'REJECT --reject-with tcp-reset'
send_pair "f109i-$$-held-b"
sleep "$LIFT_AFTER_SECONDS"
allow_from_waf 7422 'REJECT --reject-with tcp-reset'
wait
printf 'info (4b) refusal lifted after %s s: CRS request %s s, /health %s s\n' "$LIFT_AFTER_SECONDS" "$(cat "$pair_dir/crs")" "$(cat "$pair_dir/health")"
expect "AppSec back within the grace: the held CRS request is judged, 403" test "$(status_in crs)" = 403
expect "AppSec back within the grace: the held /health is served, 200" test "$(status_in health)" = 200
expect "AppSec back within the grace: the waf logs no appsec component line" test "$(waf_refusal_lines "$since")" = 0

held_case "silent (DROP)" DROP c

ssh "${ssh_options[@]}" "ubuntu@$client_address" 'cat >/tmp/f109i-load.sh' <<'LOAD'
#!/bin/bash
set -u
base="https://$1:$3"
curl_one() {
    curl --silent --noproxy '*' --cacert /tmp/lab-ca.crt --resolve "$1:$3:$2" --max-time "$4" -o /dev/null -w "$5 %{http_code} %{time_total}\n" "$6"
}
rm -rf /tmp/f109i-load
mkdir /tmp/f109i-load
for i in $(seq "$5"); do
    if ((i % 2)); then
        curl_one "$1" "$2" "$3" "$4" crs "$base$6" >"/tmp/f109i-load/$i" &
    else
        curl_one "$1" "$2" "$3" "$4" health "$base/health" >"/tmp/f109i-load/$i" &
    fi
    sleep 1
done
wait
cat /tmp/f109i-load/*
LOAD
since="$(server_now)"
on_client "bash /tmp/f109i-load.sh $PUBLIC_HOST $server_address $API_PORT $REQUEST_GUARD_SECONDS $LOAD_SECONDS '$CRS_PATH'" >"$pair_dir/load" &
sleep "$LOAD_LEAD_SECONDS"
compose "restart crowdsec" >/dev/null 2>&1
wait
printf 'info (4d) restart of crowdsec under one request a second: statuses %s, longest wait %s s, appsec component lines %s\n' \
    "$(awk '{print $1 "/" $2}' "$pair_dir/load" | sort | uniq -c | xargs)" "$(awk '{print $3}' "$pair_dir/load" | sort -g | tail -n 1)" "$(waf_refusal_lines "$since")"
expect "a restart of crowdsec refuses nobody: no 500" test "$(awk '$2 == 500' "$pair_dir/load" | wc -l)" = 0
expect "a restart of crowdsec: every CRS request is 403 and every /health 200" test "$(grep -c -E '^(crs 403|health 200) ' "$pair_dir/load")" = "$LOAD_SECONDS"
expect "crowdsec is healthy again after the restart" wait_healthy crowdsec

printf 'info (5) docker kill -s KILL of waf, then crowdsec: both come back enforcing (blocking file still in place)\n'
on_server "sudo docker kill -s KILL $(container_of waf) >/dev/null"
on_server "sudo docker kill -s KILL $(container_of crowdsec) >/dev/null"
compose "up -d" >/dev/null 2>&1
expect "crowdsec is healthy again" wait_healthy crowdsec
expect "after the restart a CRS request is 403 within the poll" test "$(poll_status client_curl "$CRS_PATH" 403)" = 403
set_mode "$MODE_DETECT_KEEP"
expect "back to detection: the CRS request is 200 again" test "$(poll_status client_curl "$CRS_PATH" 200)" = 200
key_before="$(volume_run 0 sha256sum "$IMAGE" /s/bouncer/bouncer.key)"
compose "up -d crowdsecinit" >/dev/null 2>&1
key_after="$(volume_run 0 sha256sum "$IMAGE" /s/bouncer/bouncer.key)"
expect "a second crowdsecinit run leaves the key file byte for byte unchanged" test "$key_before" = "$key_after"

printf 'info (6) the key and the machine password in no log, inspect, health log, audit, caddy.json, state, layer, process list or database\n'
on_server "sudo rm -rf $NEEDLES && sudo mkdir -m 0700 $NEEDLES"
volume_run 0 cat "$IMAGE" /s/bouncer/bouncer.key | tr -d '\r\n' | to_server "sudo tee $NEEDLES/key >/dev/null"
volume_run 0 cat "$IMAGE" /s/db/local_api_credentials.yaml | sed -n 's/^password: //p' | tr -d '\r\n' | to_server "sudo tee $NEEDLES/password >/dev/null"
on_server "sudo cp $NEEDLES/key $NEEDLES/key.orig"
printf 'info needle sizes (key, password): %s %s\n' "$(on_server "sudo cat $NEEDLES/key | wc -c")" "$(on_server "sudo cat $NEEDLES/password | wc -c")"
expect "the key and the password needles are not empty" on_server "test \$(sudo cat $NEEDLES/key | wc -c) -gt 20 && test \$(sudo cat $NEEDLES/password | wc -c) -gt 20"
to_server "sudo tee $NEEDLES/scan.sh >/dev/null" <<'SCAN'
#!/bin/sh
set -u
cd /root/cs-needles
if [ "${1:-}" = control ]; then
    printf '%s\n' level=info '"Image"' crowdsec reverse_proxy SQLite dockerd >needles
else
    { cat key; echo; cat password; echo; } >needles
fi
total=0
add() { total=$((total + $1)); echo "  $2: $1" >&2; }
logs=0; inspect=0; layers=0; volumes=0; database=0; processes=0
for container in $(docker ps -aq); do
    logs=$((logs + $(docker logs "$container" 2>&1 | grep -cF -f needles || true)))
    inspect=$((inspect + $(docker inspect "$container" | grep -cF -f needles || true)))
done
for image in ostyr-crowdsec:local ostyr-waf:local ostyr-platform:local; do
    layers=$((layers + $(docker save "$image" | tar -xO 2>/dev/null | grep -acF -f needles || true)))
done
for volume in ostyr_wafstate ostyr_wafadmin; do
    volumes=$((volumes + $(docker run --rm -u 0 --entrypoint grep -v /root/cs-needles/needles:/n:ro -v "$volume":/v:ro ostyr-crowdsec:local -rlaF -f /n /v | wc -l)))
done
database=$(docker run --rm -u 0 --entrypoint grep -v /root/cs-needles/needles:/n:ro -v ostyr_crowdsecstate:/v:ro ostyr-crowdsec:local -caF -f /n /v/db/crowdsec.db || true)
processes=$(ps -eo args | grep -cF -f needles || true)
add "$logs" "docker logs (every container)"
add "$inspect" "docker inspect incl. Health log (every container)"
add "$layers" "image layers (crowdsec, waf, platform)"
add "$volumes" "files in wafstate (audit, caddy.json) and wafadmin"
add "$database" "crowdsec.db lines"
add "$processes" "host process list now"
echo "$total"
SCAN
scan_result="$(to_server "sudo sh $NEEDLES/scan.sh 2>&1")"
printf '%s\n' "$scan_result"
expect "no needle in any log, inspect, health log, audit, caddy.json, wafadmin, layer, database or process list" test "$(tail -n 1 <<<"$scan_result")" = 0
control_result="$(to_server "sudo sh $NEEDLES/scan.sh control 2>&1")"
printf 'info the same scan with six needles that are present (control):\n%s\n' "$control_result"
expect "the control scan finds a hit in every one of the six places (the scan can fail)" test "$(grep -c -E '^  .*: [1-9][0-9]*$' <<<"$control_result")" = 6
to_server "sudo tee $NEEDLES/init-probe.sh >/dev/null" <<'PROBE'
#!/bin/sh
set -u
cd /root/cs-needles
docker volume rm -f cs_probe >/dev/null
docker volume create cs_probe >/dev/null
( end=$(( $(date +%s) + 40 )); while [ "$(date +%s)" -lt "$end" ]; do ps -eo args >>ps-samples; done ) &
sampler=$!
docker run --rm -u 61182:61182 --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp -v /srv/ostyr-lab/compose/config/crowdsec-init.sh:/i.sh:ro \
    -v cs_probe:/var/lib/ostyr-crowdsec-state ostyr-crowdsec:local /bin/sh /i.sh
echo "init_exit $?"
kill "$sampler" 2>/dev/null
wait "$sampler" 2>/dev/null
docker run --rm -u 0 --entrypoint cat -v cs_probe:/s:ro ostyr-crowdsec:local /s/bouncer/bouncer.key | tr -d '\r\n' >probe-key
echo "probe_key_bytes $(wc -c <probe-key)"
echo "samples $(wc -l <ps-samples) key_in_samples $(grep -cF -f probe-key ps-samples || true)"
rm -f ps-samples
PROBE
probe="$(to_server "sudo sh $NEEDLES/init-probe.sh 2>&1")"
printf '%s\n' "$probe"
expect "a first crowdsecinit run on a fresh volume exits 0 and its key is in no sampled process list (about 40 s of ps)" grep -q '^init_exit 0' <<<"$probe"
expect "the sampled process lists held no key text" grep -q 'key_in_samples 0$' <<<"$probe"

printf 'info (7) listeners in the crowdsec namespace\n'
expect "ss -ltn in the crowdsec namespace shows exactly 8081 and 7422 on $CS_ADDRESS" listeners_are_exact

printf 'info (8) no egress outside waf_cs, no crowdsec.net DNS query\n'
bridge="$(on_server "sudo docker network inspect -f '{{.Id}}' ostyr_waf_cs" | cut -c1-12)"
on_server "sudo rm -f /tmp/cs-capture.txt; sudo timeout $CAPTURE_SECONDS tcpdump -n -l -i br-$bridge >/tmp/cs-capture.txt 2>&1 &" || true
sleep 2
compose "restart crowdsec" >/dev/null 2>&1
sleep "$CAPTURE_SECONDS"
on_server "sudo grep -c -E 'IP |ARP' /tmp/cs-capture.txt" | sed 's/^/info packets on the waf_cs bridge: /'
expect "every packet on the waf_cs bridge is between $WAF_CS_ADDRESS and $CS_ADDRESS (or ARP)" test "$(on_server "sudo grep ' IP ' /tmp/cs-capture.txt | grep -v -E '172\.29\.75\.(10|11)\.[0-9]+ > 172\.29\.75\.(10|11)\.[0-9]+' | wc -l")" = 0
expect "no DNS query (port 53) and no crowdsec.net name in the capture" test "$(on_server "sudo grep -c -i -E '\.53 |crowdsec\.net' /tmp/cs-capture.txt || true")" = 0
printf 'info routes in the crowdsec namespace: %s\n' "$(on_server "sudo nsenter -t $(pid_of crowdsec) -n ip route" | xargs)"
expect "the crowdsec namespace cannot connect to 1.1.1.1:443 nor to the host $server_address:22" absent on_server "sudo nsenter -t $(pid_of crowdsec) -n nc -z -w 4 1.1.1.1 443; sudo nsenter -t $(pid_of crowdsec) -n nc -z -w 4 $server_address 22"
wait_healthy crowdsec || true

printf 'info attacks\n'
on_client "sudo ip route replace 172.29.75.0/24 via $server_address"
lapi_from_client="$(on_client "nc -z -w 4 $CS_ADDRESS 8081 && echo open || echo closed")"
appsec_from_client="$(on_client "nc -z -w 4 $CS_ADDRESS 7422 && echo open || echo closed")"
on_client "sudo ip route del 172.29.75.0/24"
printf 'attack 1a client routed through the server to LAPI 8081: %s, AppSec 7422: %s\n' "$lapi_from_client" "$appsec_from_client"
expect "attack 1a: LAPI and AppSec are not reachable from the off-host client" test "$lapi_from_client/$appsec_from_client" = closed/closed
platform_reach="$(on_server "sudo nsenter -t $(pid_of platform) -n nc -z -w 4 $CS_ADDRESS 8081 && echo open || echo closed")/$(on_server "sudo nsenter -t $(pid_of web) -n nc -z -w 4 $CS_ADDRESS 7422 && echo open || echo closed")"
expect "attack 1b: a backend (platform, web) cannot reach LAPI or AppSec" test "$platform_reach" = closed/closed
on_server "sudo cp -p $ROUTES /tmp/routes.keep && { cat /tmp/routes.keep; printf '  - hosts: [$PUBLIC_HOST]\n    listen_port: 8443\n    paths: [/cs]\n    backends: [\"$CS_ADDRESS:8081\"]\n'; } | sudo tee $ROUTES.new >/dev/null && sudo chmod 0644 $ROUTES.new && sudo mv $ROUTES.new $ROUTES"
sleep "$((POLL_PAUSE_SECONDS * 6))"
cs_route="$(status_of client_curl /cs/v1/decisions/stream)/$(status_of client_curl /zz/v1/decisions/stream)"
printf 'attack 1c WAF route to %s:8081 (path /cs) and an unrouted path: %s\n' "$CS_ADDRESS" "$cs_route"
printf 'attack 1c wafapply log lines naming the refused routes:\n%s\n' "$(on_server "sudo docker logs $(container_of wafapply) 2>&1" | grep 'waf.refused' | tail -n 2 | cut -c1-200)"
expect "attack 1c: wafapply reloaded with a refused route (state key waf.refused)" test "$(on_server "sudo docker logs $(container_of wafapply) 2>&1" | grep -c 'keys="waf.refused"')" -ge 1
expect "attack 1c: a route whose backend is the CrowdSec address is refused, /cs answers like any unrouted path" test "${cs_route%/*}" = "${cs_route#*/}"
on_server "sudo cp -p /tmp/routes.keep $ROUTES.restore && sudo mv $ROUTES.restore $ROUTES"
expect "attack 1c: the routes file is restored" on_server "sudo cmp /tmp/routes.keep $ROUTES"

reader="$(volume_run 65534:65534 cat "$IMAGE" /s/bouncer/bouncer.key 2>&1 || true)"
printf 'attack 2a uid 65534 reading the key: %s\n' "$(tr -d '\r\n' <<<"$reader" | cut -c1-120)"
expect "attack 2a: uid 65534 cannot read bouncer.key" grep -q 'Permission denied' <<<"$reader"
wafapply_key="$(on_server "sudo docker cp $(container_of wafapply):/etc/ostyr-waf/crowdsec/bouncer.key - | tr -d '\0' | tail -c 40")"
expect "attack 2b: wafapply holds the stand-in file, not the key, and no crowdsecstate mount" test "$(grep -c 'ostyr-waf-validate-only' <<<"$wafapply_key")" = 1 -a "$(on_server "sudo docker inspect -f '{{json .Mounts}}' $(container_of wafapply) | grep -c crowdsecstate || true")" = 0

printf 'info attack 3: a wrong, then an empty key file\n'
on_server "echo -n ostyr-wrong-key-marker | sudo docker run --rm -i -u 0 -v $VOLUME:/s --entrypoint tee $IMAGE /s/bouncer/bouncer.key >/dev/null"
compose "restart waf" >/dev/null 2>&1
printf 'attack 3a wrong key: /health through the waf after the restart: %s\n' "$(poll_status client_curl /health 500)"
expect "attack 3a: with a wrong key the waf refuses every request (500)" test "$(status_of client_curl /health)" = 500
expect "attack 3a: the waf says why (appsec component not authenticated)" test "$(waf_log 200 | grep -c 'appsec component not authenticated')" -ge 1
expect "attack 3a: the key text is never logged" test "$(waf_log 200 | grep -c 'ostyr-wrong-key-marker' || true)" = 0
expect "attack 3a: with a wrong key the crowdsec health script fails (last pull stale) within the poll" wait_health_script 1
printf 'info health log streak: %s\n' "$(on_server "sudo docker inspect -f '{{.State.Health.FailingStreak}} {{.State.Health.Status}}' $(container_of crowdsec)")"
on_server "sudo docker run --rm -u 0 -v $VOLUME:/s --entrypoint truncate $IMAGE -s 0 /s/bouncer/bouncer.key"
compose "restart waf" >/dev/null 2>&1
sleep "$((POLL_PAUSE_SECONDS * 20))"
printf 'attack 3b empty key file: /health %s, waf log tail:\n%s\n' "$(status_of client_curl /health)" "$(waf_log 6 | cut -c1-240)"
printf 'attack 3b wafapply log tail:\n%s\n' "$(on_server "sudo docker logs $(container_of wafapply) 2>&1" | tail -n 4 | cut -c1-240)"
on_server "sudo cat $NEEDLES/key.orig | sudo docker run --rm -i -u 0 -v $VOLUME:/s --entrypoint tee $IMAGE /s/bouncer/bouncer.key >/dev/null"
compose "restart waf" >/dev/null 2>&1
expect "attack 3: the real key restored, the waf serves and the health script passes again" test "$(poll_status client_curl /health 200)" = 200
expect "attack 3: the real key is back byte for byte" test "$(volume_run 0 sha256sum "$IMAGE" /s/bouncer/bouncer.key)" = "$key_before"
expect "attack 3: the health script passes again within the poll" wait_health_script 0

to_server "sudo tee $NEEDLES/plant.sh >/dev/null" <<'PLANT'
#!/bin/sh
set -u
cd /root/cs-needles
docker volume rm -f cs_plant >/dev/null
docker volume create cs_plant >/dev/null
run_init() {
    docker run --rm -u 61182:61182 --network none --read-only --cap-drop ALL --tmpfs /tmp -v /srv/ostyr-lab/compose/config/crowdsec-init.sh:/i.sh:ro \
        -v cs_plant:/var/lib/ostyr-crowdsec-state ostyr-crowdsec:local /bin/sh /i.sh
}
run_init >/dev/null 2>&1
echo "first_exit $?"
docker run --rm -u 61182:61182 --network none -v cs_plant:/var/lib/ostyr-crowdsec-state ostyr-crowdsec:local cscli bouncers delete caddy >/dev/null 2>&1
echo "delete_exit $?"
run_init 2>plant-err
echo "planted_exit $?"
cat plant-err
echo "bouncers_after: $(docker run --rm -u 61182:61182 --network none -v cs_plant:/var/lib/ostyr-crowdsec-state ostyr-crowdsec:local cscli bouncers list -o raw | cut -d, -f1 | grep -cxF caddy)"
docker volume rm -f cs_plant cs_probe >/dev/null
PLANT
plant="$(to_server "sudo sh $NEEDLES/plant.sh 2>&1")"
printf 'attack 4 planted key file with no bouncer:\n%s\n' "$plant"
expect "attack 4: a key file whose bouncer is missing is a named refusal (exit 1) and no bouncer is registered again" test "$(grep -c -e '^planted_exit 1' -e 'refusing to register it again' -e 'bouncers_after: 0' <<<"$plant")" = 3

on_client "head -c $BIG_BODY_BYTES /dev/zero | tr '\0' 'a' >/tmp/big.body; head -c $MID_BODY_BYTES /dev/zero | tr '\0' 'a' >/tmp/mid.body"
big="$(client_curl "-X POST --data-binary @/tmp/big.body -o /dev/null -w '%{http_code}/%{time_total}' https://$PUBLIC_HOST:$API_PORT/health" || true)"
mid="$(client_curl "-X POST --data-binary @/tmp/mid.body -o /dev/null -w '%{http_code}/%{time_total}' https://$PUBLIC_HOST:$API_PORT/health" || true)"
printf 'attack 5 body of %s bytes: %s; of %s bytes: %s\n' "$BIG_BODY_BYTES" "$big" "$MID_BODY_BYTES" "$mid"
expect "attack 5: a body over 1 MiB gets the same status as a smaller one and crowdsec stays healthy" test "${big%/*}" = "${mid%/*}" -a "$(health_script_status)" = 0

curl_marked="-o /dev/null -w '%{http_code}' -H 'Cookie: sid=MARKERCOOKIE0001' -H 'Authorization: Bearer MARKERAUTH0001' 'https://$PUBLIC_HOST:$API_PORT/health?code=MARKERCODE0001&q=$XSS'"
printf 'attack 6 marked CRS request status: %s\n' "$(client_curl "$curl_marked")"
sleep 6
markers="MARKERCOOKIE0001 MARKERAUTH0001 MARKERCODE0001"
for marker in $markers; do
    in_logs="$(on_server "sudo docker logs $(container_of crowdsec) 2>&1 | grep -c $marker || true")"
    in_alerts="$(cscli "alerts list -o json" | grep -c "$marker" || true)"
    in_db="$(on_server "sudo docker run --rm -u 0 -v $VOLUME:/s:ro --entrypoint grep $IMAGE -caF $marker /s/db/crowdsec.db || true")"
    in_waf="$(waf_log 400 | grep -c "$marker" || true)"
    printf 'attack 6 %s: crowdsec log %s, alerts json %s, crowdsec.db %s, waf log %s\n' "$marker" "$in_logs" "$in_alerts" "$in_db" "$in_waf"
done

docker_health() {
    on_server "sudo docker inspect -f '{{.State.Health.Status}}' $(container_of crowdsec)"
}

wait_docker_health() {
    local wanted="$1" _attempt
    for _attempt in $(seq "$UNHEALTHY_ATTEMPTS"); do
        if [[ "$(docker_health)" == "$wanted" ]]; then
            return 0
        fi
        sleep "$UNHEALTHY_PAUSE_SECONDS"
    done
    return 1
}

netns_run() {
    on_server "sudo nsenter -t $(pid_of crowdsec) -n $*"
}

lapi_status() {
    cscli "lapi status" >/dev/null 2>&1
    printf '%s' "$?"
}

printf 'info (F098) AppSec probe: a silent AppSec turns the container unhealthy\n'
expect "F098 nominal: the healthcheck test is the timeout wrapper" test "$(on_server "sudo docker inspect -f '{{json .Config.Healthcheck.Test}}' $(container_of crowdsec)")" = '["CMD","/usr/bin/timeout","-k","1","7","/etc/ostyr-crowdsec/health.sh"]'
to_server "cat >/tmp/probe-answer.sh" <<'PROBE'
exec 3<>/dev/tcp/172.29.75.11/7422
echo -n $'GET / HTTP/1.1\r\nHost: 172.29.75.11\r\nConnection: close\r\n\r\n' >&3
IFS= read -r -t 4 -n 64 answer <&3
echo "answer=[$answer]"
PROBE
printf 'info (F098) nominal probe answer: %s\n' "$(on_server "sudo docker exec -i $(container_of crowdsec) /bin/bash </tmp/probe-answer.sh" | od -c | head -4)"
to_server "cat >/tmp/silent.py" <<'SILENT'
import socket
import sys
import time
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("0.0.0.0", int(sys.argv[1])))
listener.listen(64)
time.sleep(3000)
SILENT
expect "F098 nominal: health.sh exits 0 and Docker says healthy" test "$(health_script_status)" = 0 -a "$(docker_health)" = healthy
expect "F098 the probe's own line is in the crowdsec log" test "$(crowdsec_log 400 | grep -c 'missing API key')" -gt 0
expect "F098 no key text in docker inspect" test "$(on_server "sudo docker inspect $(container_of crowdsec)" | grep -ci 'api.key')" -eq 0

netns_run "iptables -I INPUT -p tcp --dport $APPSEC_PORT -j DROP"
expect "F098 DROP on 7422: health.sh fails within its bound" test "$(health_script_status)" != 0
expect "F098 DROP on 7422: Docker turns unhealthy within the retry window" wait_docker_health unhealthy
netns_run "iptables -D INPUT -p tcp --dport $APPSEC_PORT -j DROP"
expect "F098 DROP removed: healthy again" wait_docker_health healthy

on_server "sudo nsenter -t $(pid_of crowdsec) -n timeout 3000 python3 /tmp/silent.py $SILENT_PORT >/dev/null 2>&1 &"
netns_run "iptables -t nat -I OUTPUT -p tcp -d $CS_ADDRESS --dport $APPSEC_PORT -j REDIRECT --to-ports $SILENT_PORT"
expect "F098 accept-and-silent: health.sh fails while LAPI still answers" test "$(health_script_status)" != 0 -a "$(lapi_status)" = 0
expect "F098 accept-and-silent: Docker turns unhealthy within the retry window" wait_docker_health unhealthy
netns_run "iptables -t nat -D OUTPUT -p tcp -d $CS_ADDRESS --dport $APPSEC_PORT -j REDIRECT --to-ports $SILENT_PORT"
expect "F098 accept-and-silent removed: healthy again" wait_docker_health healthy

on_server "sudo docker kill -s STOP $(container_of crowdsec) >/dev/null"
expect "F098 SIGSTOP of crowdsec: health.sh fails" test "$(health_script_status)" != 0
expect "F098 SIGSTOP of crowdsec: Docker turns unhealthy within the retry window" wait_docker_health unhealthy
on_server "sudo docker kill -s CONT $(container_of crowdsec) >/dev/null"
expect "F098 SIGCONT: healthy again" wait_docker_health healthy

printf '%s check(s) failed\n' "$failures"
exit "$((failures != 0))"
