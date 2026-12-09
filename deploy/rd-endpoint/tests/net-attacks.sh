#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-attacks.sh <task-id>      (host side, after net-surface.sh left the pinned binary running on the device of a rustdesk-measure lab)
# Attack 2: settings that turn stock flows back on (direct-server Y with a port, enable-lan-discovery Y, api-server pointed at the viewer) set through the service:
# no listener on the device and no packet from the device to the viewer. Attack 3: from the viewer, TCP connects to 21114, 21115, 21118, 21119 and a UDP datagram
# to 21119 get no answer. Attack 4: the service restarts --server for a new login session (a new ssh login): the same socket set and the same counters.
# Prints counts and socket lines only; every FAIL makes the exit status non-zero. Every wait is a capped poll.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-attacks.sh <task-id>"
readonly SSH_TIMEOUT=240
readonly TABLE="ostyrcount"
readonly VIEWER_API_PORT=21114
readonly DIRECT_PORT=21118
readonly DISCOVERY_PORT=21119
readonly STOCK_PORTS="21114 21115 21118 21119"
readonly RESTART_ATTEMPTS=30
readonly RESTART_DELAY_SECONDS=2
readonly OBSERVE_SECONDS=20
readonly PRIVILEGED_PORT_LIMIT=1024

task_id="${1:?$USAGE}"
lab_state="$(state_dir "$task_id")"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0
declare -A address user

for name in relay device viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done

vm() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@"
}

say() { printf '%s\n' "$*"; }

check() {
    local description="$1"
    shift
    if "$@"; then
        say "ok   $description"
    else
        say "FAIL $description"
        failures=$((failures + 1))
    fi
}

counter() {
    vm device "sudo nft list chain inet $TABLE out" | awk -v name="$1" '
        { if (match($0, /packets [0-9]+/)) { packets = substr($0, RSTART + 8, RLENGTH - 8) }
          if (match($0, "comment \"" name "\"")) { print packets } }'
}

server_pid() {
    vm device "pgrep -a -x rustdesk | awk '/--server/ {print \$1}' | head -n 1"
}

rustdesk_sockets() {
    vm device "sudo ss -H -tulpn" | awk '$NF ~ /"rustdesk"/ {print $1, $5}' | sort -u
}

socket_set_ok() {
    local listing="$1"
    [[ "$(grep -c '^tcp' <<<"$listing")" -eq 0 && "$(grep -c '^udp' <<<"$listing")" -eq 1 ]] &&
        awk -v privileged="$PRIVILEGED_PORT_LIMIT" '{ n = split($2, p, ":"); exit !(p[n] + 0 >= privileged && p[n] + 0 != 21119) }' <<<"$listing"
}

wait_for_new_server() {
    local old="$1" attempt current
    for ((attempt = 0; attempt < RESTART_ATTEMPTS; attempt++)); do
        current="$(server_pid)"
        [[ -n "$current" && "$current" != "$old" ]] && return 0
        sleep "$RESTART_DELAY_SECONDS"
    done
    return 1
}

refused() {
    ! vm viewer "nc -z -w 3 ${address[device]} $1"
}

say "== attack 2: settings that turn stock flows back on"
vm device "sudo rustdesk --option direct-server Y; sudo rustdesk --option direct-access-port $DIRECT_PORT; sudo rustdesk --option enable-lan-discovery Y; \
    sudo rustdesk --option api-server http://${address[viewer]}:$VIEWER_API_PORT; sudo systemctl restart rustdesk"
vm viewer "sudo rm -f /tmp/api.pcap; sudo -b timeout 120 tcpdump -i ens3 -n -U -w /tmp/api.pcap 'host ${address[device]} and not port 22' >/dev/null 2>&1 </dev/null; sleep 2"
before_other="$(counter other)"
sleep "$OBSERVE_SECONDS"
listing="$(rustdesk_sockets)"
say "$listing" | sed 's/^/  /'
check "attack 2: one udp socket and no tcp listener with the stock settings turned on" socket_set_ok "$listing"
check "attack 2: no packet to a destination outside the relay (other counter $before_other then $(counter other))" test "$(counter other)" = "$before_other"
vm viewer "sudo pkill -x tcpdump || true; sleep 1"
check "attack 2: no packet between the device and the viewer ($(vm viewer "sudo tcpdump -nr /tmp/api.pcap 2>/dev/null | wc -l") seen)" test "$(vm viewer "sudo tcpdump -nr /tmp/api.pcap 2>/dev/null | wc -l")" = 0

say "== attack 3: connects and a datagram from the viewer"
for port in $STOCK_PORTS; do
    check "attack 3: tcp $port on the device refuses the viewer" refused "$port"
done
answer="$(vm viewer "printf 'ping' | nc -u -w 3 ${address[device]} $DISCOVERY_PORT | wc -c")"
check "attack 3: udp $DISCOVERY_PORT sends no answer to a datagram ($answer bytes)" test "$answer" = 0

say "== attack 4: the service restarts --server for a new login session"
old_pid="$(server_pid)"
rustdesk_before="$(counter other)"
timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" -o ControlMaster=no -o ControlPath=none "${user[device]}@${address[device]}" "sleep $OBSERVE_SECONDS; true"
say "  login alone: server pid $old_pid then $(server_pid)"
vm device "sudo systemctl restart rustdesk"
check "attack 4: --server restarted by the service after the new login ($old_pid then $(server_pid))" wait_for_new_server "$old_pid"
sleep "$OBSERVE_SECONDS"
listing="$(rustdesk_sockets)"
say "$listing" | sed 's/^/  /'
check "attack 4: the same socket set after the restart" socket_set_ok "$listing"
check "attack 4: no packet outside the relay ($rustdesk_before then $(counter other))" test "$(counter other)" = "$rustdesk_before"

((failures == 0)) || die "$failures check(s) failed"
say "net-attacks: all checks passed"
