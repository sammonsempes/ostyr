#!/usr/bin/env bash
# Usage: deploy/compose/tests/conncap-proof.sh <task-id>     (host side; the lab is `LAB_PROFILE=v0-pair lab/up.sh <task-id>` with install.sh already run on `server`)
# Holds 300 TCP connections from `client` to the WAF port 8443 on `server` and reads back: 256 open and 44 refused, a new request from the same source refused,
# a request from a second address of `client` served, the source served again once its connections close, the kernel log at most once a second, one table.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$COMPOSE_DIR")")"
readonly TESTS_DIR COMPOSE_DIR REPO_DIR
readonly PORT=8443
readonly HOLD_COUNT=300
readonly HOLD_SECONDS=60
readonly EXPECTED_OPEN=256
readonly EXPECTED_REFUSED=44
readonly SECOND_ADDRESS_SUFFIX=46
readonly SSH_TIMEOUT=120
readonly SETTLE_ATTEMPTS=40
task_id="${1:?usage: conncap-proof.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
server_ip="$(awk '$1 == "server" { print $3 }' "$lab_state/vms.txt")"
client_ip="$(awk '$1 == "client" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$server_ip" && -n "$client_ip" ]] || { echo "conncap-proof: $lab_state/vms.txt names no server and client" >&2; exit 1; }
second_ip="${client_ip%.*}.$SECOND_ADDRESS_SUFFIX"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0

server() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "$@"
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

status_from() {
    client "curl -sk --noproxy '*' -m 5 ${1:+--interface $1} -o /dev/null -w '%{http_code}' https://ostyr.lab:$PORT/health || true"
}

timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$TESTS_DIR/conncap-hold.py" "ubuntu@$client_ip:/tmp/conncap-hold.py"
client "sudo ip addr replace $second_ip/24 dev \$(ip -o -4 route get $server_ip | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')"
server 'sudo dmesg -C'
expect "a request from the source is served before the hold" test "$(status_from)" = 200
client "ulimit -n 4096; rm -f /tmp/conncap-hold.out; (python3 /tmp/conncap-hold.py $server_ip $PORT $HOLD_COUNT $HOLD_SECONDS >/tmp/conncap-hold.out 2>&1 &)"
settled=0
for _ in $(seq 1 "$SETTLE_ATTEMPTS"); do
    if [[ "$(client 'cat /tmp/conncap-hold.out 2>/dev/null || true')" == open* ]]; then
        settled=1
        break
    fi
    sleep 1
done
result="$(client 'cat /tmp/conncap-hold.out')"
printf '%s\n' "$result"
expect "the hold finished its attempts" test "$settled" -eq 1
expect "exactly $EXPECTED_OPEN connections are open and $EXPECTED_REFUSED refused" test "$result" = "open $EXPECTED_OPEN refused $EXPECTED_REFUSED other 0"
expect "a new request from the held source is refused with a reset" test "$(status_from)" = 000
expect "a request from another address is served while the source is capped" test "$(status_from "$second_ip")" = 200
lines="$(server "sudo dmesg | grep -c ostyr-waf-conncap || true")"
duplicates="$(server "sudo dmesg | grep ostyr-waf-conncap | sed -n 's/^\\[ *\\([0-9]*\\)\\..*/\\1/p' | sort | uniq -d | wc -l")"
expect "the kernel log names ostyr-waf-conncap and never twice in one second ($lines lines)" test "$lines" -ge 1 -a "$duplicates" -eq 0
expect "the log line names the source address" server "sudo dmesg | grep ostyr-waf-conncap | grep -q SRC=$client_ip"
for _ in $(seq 1 "$SETTLE_ATTEMPTS"); do
    [[ "$(client 'pgrep -x python3 || true')" == "" ]] && break
    sleep 2
done
expect "the source is served again once its connections closed" test "$(status_from)" = 200
expect "exactly one ostyr_waf_conncap table is loaded" test "$(server 'sudo nft list tables | grep -c ostyr_waf_conncap')" = 1
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
