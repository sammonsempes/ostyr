#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-attacks.sh <task-id>      (host side, after net-surface.sh left the pinned binary running on the device of a rustdesk-measure lab)
# Attack 2: settings that turn stock flows back on (direct-server Y with a port, enable-lan-discovery Y, api-server pointed at the viewer) set through the service:
# no listener on the device and no packet from the device to the viewer. Attack 3: from the viewer, TCP connects to 21114, 21115, 21118, 21119 and a UDP datagram
# to 21119 get no answer. Attack 4: the service restarts --server for a new login session (a new ssh login): the same socket set and the same counters.
# Attack 5: from the viewer's own address, a RegisterPkResponse UUID_MISMATCH and a PunchHole sent to the registration socket (tests/fake-hbbs.py): the id is unchanged and
# no packet leaves for hbbs TCP, the relay or the viewer. Attack 6: hbbs silent (a drop rule on the relay, so no ICMP): the socket is rebound and connected again; hbbs stopped,
# then started: the named error, the same id, the registration counter rising.
# Attack 7: 1000 crafted datagrams from the viewer (tests/fake-hbbs.py flood): the same fd count, the same connected socket, an empty listening set and no packet outside hbbs and the relay.
# Attack 8: 1000 PunchHoleRequests through the real hbbs (tests/fake-hbbs.py punch-flood) while the relay drops every SYN: at most 32 relay setups in flight (SYN-SENT
# sockets to the relay, the fds of --server), the named declined line, then the places come back and a new setup is accepted (a SYN-SENT socket again).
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
readonly POLL_ATTEMPTS=60
readonly POLL_DELAY_SECONDS=3
readonly RELAY_UDP_PORT=21116
readonly FLOOD_COUNT=1000
readonly PUNCH_FLOOD_COUNT=1000
readonly RELAY_SETUP_LIMIT=32
readonly RELAY_SETUP_FDS=2
readonly FD_SLACK=16
readonly RELAY_TCP_PORT=21117
readonly WATCH_SAMPLES=20
readonly DECLINED_LOG="declined a relay: "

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
    [[ -z "$1" ]]
}

device_log_count() {
    vm device "sudo grep -r -c -F '$1' /root/.local/share/logs /home/ubuntu/.local/share/logs 2>/dev/null | awk -F: '{n += \$NF} END {print n + 0}'"
}

registration_port() {
    vm device "sudo ss -H -uapn" | awk '$NF ~ /"rustdesk"/ {n = split($4, parts, ":"); print parts[n]}'
}

registration_state() {
    vm device "sudo ss -H -uapn" | awk '$NF ~ /"rustdesk"/ {print $1, $5}'
}

registration_connected() { test "$(registration_state)" = "ESTAB ${address[relay]}:$RELAY_UDP_PORT"; }

poll() {
    local attempt
    for ((attempt = 0; attempt < POLL_ATTEMPTS; attempt++)); do
        if "$@"; then return 0; fi
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

registered_again() { test "$(counter hbbs_udp_21116)" -gt "$1"; }
socket_rebound() { test -n "$(registration_port)" && test "$(registration_port)" != "$1"; }
error_logged() { test "$(device_log_count 'rendezvous mediator error: Connection refused')" -gt "$1"; }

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
check "attack 2: no socket in the listening set with the stock settings turned on" socket_set_ok "$listing"
check "attack 2: the --server process runs and its registration socket is connected to hbbs ($(registration_state))" registration_connected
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
check "attack 4: the restarted --server runs and its registration socket is connected to hbbs ($(registration_state))" registration_connected
check "attack 4: no packet outside the relay ($rustdesk_before then $(counter other))" test "$(counter other)" = "$rustdesk_before"

say "== attack 5: datagrams from the viewer to the registration socket"
device_port="$(registration_port)"
check "attack 5: the registration port was read" test -n "$device_port"
timeout "$SSH_TIMEOUT" scp -q "${ssh_options[@]}" "$(dirname "${BASH_SOURCE[0]}")/fake-hbbs.py" "${user[viewer]}@${address[viewer]}:/tmp/"
id_before="$(vm device "timeout 30 rustdesk --get-id")"
mismatch_before="$(device_log_count 'UUID_MISMATCH received')"
tcp_before="$(counter hbbs_tcp_21116)"
relay_before="$(counter hbbr_tcp_21117)"
other_before="$(counter other)"
for spoof in uuid-mismatch punch-hole; do
    say "  $(vm viewer "python3 -I /tmp/fake-hbbs.py spoof ${address[device]} $device_port $spoof ${address[viewer]}")"
done
sleep "$OBSERVE_SECONDS"
check "attack 5: the id is unchanged by the spoofed UUID_MISMATCH" test "$(vm device "timeout 30 rustdesk --get-id")" = "$id_before"
check "attack 5: no UUID_MISMATCH line in the device logs (count $mismatch_before then $(device_log_count 'UUID_MISMATCH received'))" \
    test "$(device_log_count 'UUID_MISMATCH received')" = "$mismatch_before"
check "attack 5: no TCP to hbbs after the spoofed PunchHole ($tcp_before then $(counter hbbs_tcp_21116))" test "$(counter hbbs_tcp_21116)" = "$tcp_before"
check "attack 5: no TCP to the relay port ($relay_before then $(counter hbbr_tcp_21117))" test "$(counter hbbr_tcp_21117)" = "$relay_before"
check "attack 5: no packet to the viewer ($other_before then $(counter other))" test "$(counter other)" = "$other_before"

say "== attack 6: hbbs silent, then stopped and started"
port_before="$(registration_port)"
vm relay "sudo iptables -I INPUT -p udp --dport $RELAY_UDP_PORT -j DROP"
check "attack 6: after enough failed registrations the socket is rebound (port $port_before)" poll socket_rebound "$port_before"
check "attack 6: the rebound socket is connected to hbbs ($(registration_state))" test "$(registration_state)" = "ESTAB ${address[relay]}:$RELAY_UDP_PORT"
vm relay "sudo iptables -D INPUT -p udp --dport $RELAY_UDP_PORT -j DROP"
check "attack 6: registration resumes after the drop rule is removed" poll registered_again "$(counter hbbs_udp_21116)"
check "attack 6: the id is unchanged" test "$(vm device "timeout 30 rustdesk --get-id")" = "$id_before"
refused_before="$(device_log_count 'rendezvous mediator error: Connection refused')"
vm relay "sudo systemctl stop rustdesk-hbbs"
check "attack 6: the device logs the named error while hbbs is stopped" poll error_logged "$refused_before"
vm relay "sudo systemctl start rustdesk-hbbs"
check "attack 6: the device registers again after hbbs started" poll registered_again "$(counter hbbs_udp_21116)"
check "attack 6: the id is unchanged after the restart" test "$(vm device "timeout 30 rustdesk --get-id")" = "$id_before"
check "attack 6: the socket is connected again ($(registration_state))" test "$(registration_state)" = "ESTAB ${address[relay]}:$RELAY_UDP_PORT"

say "== attack 7: $FLOOD_COUNT crafted datagrams from the viewer to the registration socket"
flood_port="$(registration_port)"
flood_pid="$(server_pid)"
fds_before="$(vm device "sudo ls /proc/$flood_pid/fd | wc -l")"
state_before="$(registration_state)"
other_before="$(counter other)"
say "  $(vm viewer "python3 -I /tmp/fake-hbbs.py flood ${address[device]} $flood_port $FLOOD_COUNT ${address[viewer]}")"
sleep "$RESTART_DELAY_SECONDS"
check "attack 7: no new socket and no growth (fds $fds_before then $(vm device "sudo ls /proc/$flood_pid/fd | wc -l"))" \
    test "$(vm device "sudo ls /proc/$flood_pid/fd | wc -l")" = "$fds_before"
check "attack 7: the registration socket is the same ($state_before then $(registration_state))" test "$(registration_state)" = "$state_before"
check "attack 7: the listening set is still empty" socket_set_ok "$(rustdesk_sockets)"
check "attack 7: no packet to a destination outside hbbs and the relay ($other_before then $(counter other))" test "$(counter other)" = "$other_before"

syn_sent_to_relay() {
    vm device "sudo ss -H -tn state syn-sent" | awk -v port=":$RELAY_TCP_PORT" '$NF ~ port "$" {n++} END {print n + 0}'
}

server_fds() {
    vm device "sudo ls /proc/$1/fd | wc -l"
}

setups_released() { test "$(syn_sent_to_relay)" -eq 0 && test "$(server_fds "$1")" -le "$2"; }
setup_in_flight() { test "$(syn_sent_to_relay)" -ge 1; }

punch_once() {
    vm viewer "python3 -I /tmp/fake-hbbs.py punch-flood ${address[relay]} $pool_id '$pool_key' 1" >/dev/null
    sleep "$POLL_DELAY_SECONDS"
    setup_in_flight
}

say "== attack 8: $PUNCH_FLOOD_COUNT PunchHoleRequests through the real hbbs, the relay silent"
pool_pid="$(server_pid)"
pool_id="$(vm device "timeout 30 rustdesk --get-id")"
pool_key="$(vm relay "sudo cat /var/lib/rustdesk/id_ed25519.pub")"
pool_fds_before="$(server_fds "$pool_pid")"
vm relay "sudo iptables -I INPUT -p tcp --dport $RELAY_TCP_PORT -j DROP"
check "attack 8: hbbs lists the device online (one PunchHoleRequest opens one setup)" poll punch_once
check "attack 8: that setup ends (no SYN-SENT left)" poll setups_released "$pool_pid" $((pool_fds_before + FD_SLACK))
pool_fds_before="$(server_fds "$pool_pid")"
declined_before="$(device_log_count "$DECLINED_LOG")"
vm viewer "python3 -I /tmp/fake-hbbs.py punch-flood ${address[relay]} $pool_id '$pool_key' $PUNCH_FLOOD_COUNT" | sed 's/^/  /'
max_syn=0
max_fds=0
for ((sample = 0; sample < WATCH_SAMPLES; sample++)); do
    current_syn="$(syn_sent_to_relay)"
    current_fds="$(server_fds "$pool_pid")"
    ((current_syn <= max_syn)) || max_syn="$current_syn"
    ((current_fds <= max_fds)) || max_fds="$current_fds"
    sleep 1
done
say "  most SYN-SENT sockets to the relay: $max_syn, most fds of --server: $max_fds (before: $pool_fds_before)"
check "attack 8: relay setups were in flight (most SYN-SENT to the relay $max_syn)" test "$max_syn" -ge 1
check "attack 8: at most $RELAY_SETUP_LIMIT relay setups in flight (most SYN-SENT to the relay $max_syn)" test "$max_syn" -le "$RELAY_SETUP_LIMIT"
check "attack 8: the fds of --server stay bounded (most $max_fds, before $pool_fds_before, budget $((RELAY_SETUP_LIMIT * RELAY_SETUP_FDS + FD_SLACK)))" \
    test "$max_fds" -le $((pool_fds_before + RELAY_SETUP_LIMIT * RELAY_SETUP_FDS + FD_SLACK))
check "attack 8: the device named the declined setups (count $declined_before then $(device_log_count "$DECLINED_LOG"))" \
    test "$(device_log_count "$DECLINED_LOG")" -gt "$declined_before"
vm relay "sudo iptables -D INPUT -p tcp --dport $RELAY_TCP_PORT -j DROP"
check "attack 8: the places come back (no SYN-SENT left, fds back near $pool_fds_before)" poll setups_released "$pool_pid" $((pool_fds_before + FD_SLACK))
vm relay "sudo iptables -I INPUT -p tcp --dport $RELAY_TCP_PORT -j DROP"
vm viewer "python3 -I /tmp/fake-hbbs.py punch-flood ${address[relay]} $pool_id '$pool_key' 1" | sed 's/^/  /'
check "attack 8: a new setup is accepted once the places are back (a SYN-SENT socket to the relay again)" poll setup_in_flight
vm relay "sudo iptables -D INPUT -p tcp --dport $RELAY_TCP_PORT -j DROP"
check "attack 8: the listening set is still empty" socket_set_ok "$(rustdesk_sockets)"

((failures == 0)) || die "$failures check(s) failed"
say "net-attacks: all checks passed"
