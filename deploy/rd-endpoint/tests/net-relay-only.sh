#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-relay-only.sh <task-id> [<cases>]      (host side, after net-surface.sh left the binary running on the device of a rustdesk-measure lab)
# RD3B-S2b2b: every punch path takes the relay branch and only the pinned relay is used. The real hbbs on the relay VM is stopped and tests/fake-hbbs.py serves
# 21116 (UDP and TCP) for one case at a time: a PunchHole (a), a PunchHole with a v6 address (b), one with an offer that does not parse (c), a FetchLocalAddr (d),
# a PunchHole offering the viewer as relay with relay-server unset (e), a RequestRelay naming the viewer with relay-server set (f), a RequestRelay naming the relay
# VM with relay-server unset (g), a FetchLocalAddr offering the viewer as relay with relay-server unset (h), the same message with relay-server set, which stock get_relay_server swaps for the pinned relay (i), a PunchHole with hbbr stopped (j: no uuid in any device log, RD3B-S2b2c). Each case reads the nftables counters of the endpoint slice, the device logs (counts only) and a capped watch of the device sockets
# (a TCP listener or a v6 UDP socket of the binary at any second of the window fails). Then the real hbbs runs without ALWAYS_USE_RELAY, without and with --mask over
# the lab subnet, and the stock viewer opens one session through it. The device VM gets a 2001:db8::/64 address and a v6 default route (this VM only) so that a v6
# punch would leave a packet and a socket. <cases> is a subset of "abcdefghijr" (default all; j is a PunchHole with hbbr stopped, whose error line must hold no uuid; r is the real hbbs part), used to run one mutant against its own case. Prints counts and socket lines only; every FAIL makes the exit status non-zero. Every wait is a capped poll.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-relay-only.sh <task-id> [<cases>]"
readonly SSH_TIMEOUT=240
readonly TABLE="ostyrcount"
readonly FAKE_SECONDS=120
readonly FAKE_ATTEMPTS=60
readonly WATCH_SECONDS=20
readonly POLL_DELAY_SECONDS=2
readonly SESSION_ATTEMPTS=6
readonly CONNECT_ATTEMPTS=5
readonly UI_SETTLE_SECONDS=12
readonly SETTLE_SECONDS=8
readonly SESSION_HOLD_SECONDS=15
readonly HBBS_ATTEMPTS=30
readonly VIEWER_V6_NET="2001:db8::10/64"
readonly VIEWER_V6_GATEWAY="2001:db8::1"
readonly WEBRTC_LOG="failed to create WebRTC answer"
readonly REFUSAL_LOG="refused a relay: not the pinned relay-server"
readonly RELAY_DIR="/opt/ostyr/rustdesk"
readonly HBBS_RUN_SECONDS=900
readonly RELAY_PORT=21117
readonly HBBS_UNIT="ostyr-hbbs-test"
readonly RELAY_ERROR_LOG="Failed to create relay connection for"
readonly UUID_REGEX='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}'

task_id="${1:?$USAGE}"
wanted="${2:-abcdefghijr}"
[[ "$wanted" =~ ^[a-jr]+$ ]] || die "$USAGE"
lab_state="$(state_dir "$task_id")"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0
declare -A address user

for name in relay device viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done
subnet="${address[relay]%.*}.0/24"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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

snapshot() {
    local name
    for name in hbbs_tcp_21116 hbbr_tcp_21117 dns_53 other; do
        printf '%s %s\n' "$name" "$(counter "$name")"
    done
}

delta() {
    local before after
    before="$(awk -v name="$1" '$1 == name {print $2}' <<<"$2")"
    after="$(awk -v name="$1" '$1 == name {print $2}' <<<"$3")"
    echo $((after - before))
}

device_log_count() {
    vm device "sudo grep -r -c -F '$1' /root/.local/share/logs /home/ubuntu/.local/share/logs 2>/dev/null | awk -F: '{n += \$NF} END {print n + 0}'"
}

uuid_log_count() {
    vm device "{ sudo grep -r -h -o -E '$UUID_REGEX' /root/.local/share/logs/RustDesk /home/*/.local/share/logs/RustDesk 2>/dev/null; \
        sudo journalctl -u rustdesk --no-pager --since '$uuid_since' 2>/dev/null | grep -o -E '$UUID_REGEX'; } | wc -l"
}

expect_no_uuid() {
    check "$1: no uuid-v4 shaped text in any device log directory or the journal (count $(uuid_log_count))" test "$(uuid_log_count)" -eq 0
}

tcp_listeners() {
    vm device "sudo ss -H -tlpn" | awk '$NF ~ /"rustdesk"/ {print $4}' | sort -u
}

v6_sockets() {
    vm device "sudo ss -H -6 -uapn" | awk '$NF ~ /"rustdesk"/ {print $1, $5}' | sort -u
}

watch_sockets() {
    local second tcp="" v6="" found
    for ((second = 0; second < WATCH_SECONDS; second++)); do
        found="$(tcp_listeners)"
        [[ -z "$found" ]] || tcp="$tcp $found"
        found="$(v6_sockets)"
        [[ -z "$found" ]] || v6="$v6 $found"
        sleep 1
    done
    watched_tcp="${tcp# }"
    watched_v6="${v6# }"
}

fake_field_lines() {
    vm relay "grep -c -F -e '$2' /tmp/fake-$1.log || true"
}

wait_for_fake() {
    local attempt
    for ((attempt = 0; attempt < FAKE_ATTEMPTS; attempt++)); do
        [[ "$(vm relay "grep -c -F -e '$2' /tmp/fake-$1.log || true")" -gt 0 ]] && return 0
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

wait_for_pairing() {
    local attempt current
    for ((attempt = 0; attempt < SESSION_ATTEMPTS; attempt++)); do
        current="$(relay_pairings)"
        [[ "$current" -gt "$1" ]] && break
        sleep "$POLL_DELAY_SECONDS"
    done
    echo "$current"
}

relay_pairings() { vm relay "grep -c 'Both are raw' /tmp/m/hbbr-open.log || true"; }

wants() { [[ "$wanted" == *"$1"* ]]; }

run_case() {
    local case_name="$1" before after
    before="$(snapshot)"
    webrtc_before="$(device_log_count "$WEBRTC_LOG")"
    refusal_before="$(device_log_count "$REFUSAL_LOG")"
    vm relay "sudo rm -f /tmp/fake-$case_name.log; sudo -b timeout $FAKE_SECONDS python3 -I /tmp/fake-hbbs.py serve $case_name ${address[viewer]} ${address[relay]} ${address[device]} \
        $FAKE_SECONDS >/tmp/fake-$case_name.log 2>&1 </dev/null; sleep 1"
    check "case $case_name: the device registered and received the crafted message" wait_for_fake "$case_name" "sent $case_name"
    watch_sockets
    wait_for_fake "$case_name" "done" || true
    after="$(snapshot)"
    case_before="$before"
    case_after="$after"
    say "  case $case_name: tcp 21116 $(delta hbbs_tcp_21116 "$before" "$after"), relay 21117 $(delta hbbr_tcp_21117 "$before" "$after"), dns $(delta dns_53 "$before" "$after")," \
        "other $(delta other "$before" "$after"), fake saw: $(vm relay "grep -F 'tcp recv' /tmp/fake-$case_name.log | tr '\n' ' '")"
}

expect_no_listener_no_v6() {
    check "case $1: no tcp listener of the binary at any second of the window (saw: ${watched_tcp:-none})" test -z "$watched_tcp"
    check "case $1: no v6 udp socket of the binary at any second of the window (saw: ${watched_v6:-none})" test -z "$watched_v6"
}

expect_quiet() {
    check "case $1: no packet to a destination outside hbbs and the pinned relay (other delta $(delta other "$case_before" "$case_after"))" \
        test "$(delta other "$case_before" "$case_after")" -eq 0
    check "case $1: no dns lookup (delta $(delta dns_53 "$case_before" "$case_after"))" test "$(delta dns_53 "$case_before" "$case_after")" -eq 0
}

expect_no_relay_flow() {
    check "case $1: no tcp to port 21117 (delta $(delta hbbr_tcp_21117 "$case_before" "$case_after"))" test "$(delta hbbr_tcp_21117 "$case_before" "$case_after")" -eq 0
}

uuid_since="$(vm device "date '+%F %T'")"
say "== setup: v6 address on the device VM, the real hbbs stopped, the fake hbbs copied"
device_nic="$(vm device "ip -4 -o addr show scope global | awk '{print \$2; exit}'")"
vm device "sudo ip -6 addr replace $VIEWER_V6_NET dev $device_nic; sudo ip -6 route replace default via $VIEWER_V6_GATEWAY dev $device_nic onlink"
vm viewer "sudo pkill -x rustdesk || true; sleep $SETTLE_SECONDS; true"
check "the viewer holds no session (no rustdesk process left)" test "$(vm viewer "pgrep -c -x rustdesk || true")" = 0
check "the device has a global v6 address and a v6 default route" test "$(vm device "ip -6 route show default | grep -c $VIEWER_V6_GATEWAY || true")" -ge 1
timeout "$SSH_TIMEOUT" scp -q "${ssh_options[@]}" "$here/fake-hbbs.py" "${user[relay]}@${address[relay]}:/tmp/"
vm relay "sudo systemctl stop rustdesk-hbbs $HBBS_UNIT 2>/dev/null; sleep 1; sudo ss -H -tulpn | grep -c ':21116 ' || true"

if wants a; then
    say "== case a: PunchHole, asymmetric, no udp port, no offer: the relay branch"
    run_case a
    check "case a: the device answered hbbs with a RelayResponse (field 19)" test "$(fake_field_lines a 'tcp recv fields [19]')" -ge 1
    check "case a: the device connected to the pinned relay (21117 delta $(delta hbbr_tcp_21117 "$case_before" "$case_after"))" test "$(delta hbbr_tcp_21117 "$case_before" "$case_after")" -ge 1
    expect_quiet a
    expect_no_listener_no_v6 a
    expect_no_uuid "case a"
fi

if wants b; then
    say "== case b: PunchHole with a v6 address: no v6 punch"
    run_case b
    expect_quiet b
    expect_no_listener_no_v6 b
    check "case b: the device answered with a RelayResponse" test "$(fake_field_lines b 'tcp recv fields [19]')" -ge 1
fi

if wants c; then
    say "== case c: PunchHole with an offer that does not parse: no WebRTC answerer"
    run_case c
    check "case c: no '$WEBRTC_LOG' line (count $webrtc_before then $(device_log_count "$WEBRTC_LOG"))" test "$(device_log_count "$WEBRTC_LOG")" -eq "$webrtc_before"
    check "case c: the device answered with a RelayResponse" test "$(fake_field_lines c 'tcp recv fields [19]')" -ge 1
    expect_quiet c
fi

if wants d; then
    say "== case d: FetchLocalAddr: the relay, never a LocalAddr"
    run_case d
    check "case d: the device answered with a RelayResponse (field 19)" test "$(fake_field_lines d 'tcp recv fields [19]')" -ge 1
    check "case d: no LocalAddr (field 13) came back" test "$(fake_field_lines d 'fields [13]')" -eq 0
    expect_quiet d
    expect_no_listener_no_v6 d
fi

if wants e || wants g || wants f || wants h || wants i; then
    say "== cases e, f, g: a relay other than the pinned one"
    vm device "sudo rustdesk --option relay-server ''"
    if wants e; then
        run_case e
        check "case e: the device refused the offered relay with a named log line (count $refusal_before then $(device_log_count "$REFUSAL_LOG"))" \
            test "$(device_log_count "$REFUSAL_LOG")" -gt "$refusal_before"
        check "case e: no RelayResponse reached hbbs" test "$(fake_field_lines e 'tcp recv')" -eq 0
        expect_no_relay_flow e
        expect_quiet e
    fi
    if wants h; then
        vm device "sudo systemctl restart rustdesk"
        sleep "$SETTLE_SECONDS"
        run_case h
        check "case h: a FetchLocalAddr offering the viewer as relay with relay-server unset is refused with the named line once (count $refusal_before then $(device_log_count "$REFUSAL_LOG"))" \
            test "$(device_log_count "$REFUSAL_LOG")" -eq $((refusal_before + 1))
        check "case h: no RelayResponse reached hbbs" test "$(fake_field_lines h 'tcp recv')" -eq 0
        expect_no_relay_flow h
        expect_quiet h
    fi
    if wants g; then
        run_case g
        check "case g: a RequestRelay with relay-server unset gets no RelayResponse" test "$(fake_field_lines g 'tcp recv')" -eq 0
        expect_no_relay_flow g
        expect_quiet g
    fi
    vm device "sudo rustdesk --option relay-server ${address[relay]}"
    if wants f; then
        run_case f
        check "case f: a RequestRelay naming the viewer is refused (no RelayResponse)" test "$(fake_field_lines f 'tcp recv')" -eq 0
        expect_no_relay_flow f
        expect_quiet f
    fi
    if wants i; then
        run_case i
        check "case i: a FetchLocalAddr offering the viewer as relay with relay-server set gets a RelayResponse (field 19)" test "$(fake_field_lines i 'tcp recv fields [19]')" -ge 1
        check "case i: the device connected to the pinned relay, not the offered one (21117 delta $(delta hbbr_tcp_21117 "$case_before" "$case_after"))" \
            test "$(delta hbbr_tcp_21117 "$case_before" "$case_after")" -ge 1
        expect_quiet i
    fi
fi

if wants j; then
    say "== case j: the pinned relay refuses the connection: the error line names no uuid"
    vm device "sudo rustdesk --option relay-server ${address[relay]}"
    vm relay "sudo pkill -x hbbr || true; sleep 2; true"
    check "case j: hbbr is stopped (no listener on $RELAY_PORT)" test "$(vm relay "sudo ss -H -tlpn 'sport = :$RELAY_PORT' | grep -c hbbr || true")" = 0
    relay_error_before="$(device_log_count "$RELAY_ERROR_LOG")"
    run_case j
    check "case j: the device answered with a RelayResponse (field 19)" test "$(fake_field_lines j 'tcp recv fields [19]')" -ge 1
    check "case j: the relay connection failed and the device logged it (count $relay_error_before then $(device_log_count "$RELAY_ERROR_LOG"))" \
        test "$(device_log_count "$RELAY_ERROR_LOG")" -gt "$relay_error_before"
    expect_no_uuid "case j"
    vm relay "cd /tmp/m && sudo -b timeout 3600 /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >>/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1"
fi

start_hbbs() {
    local mask="$1" attempt
    vm relay "sudo systemctl stop $HBBS_UNIT 2>/dev/null || true; sleep 1; sudo systemd-run --unit=$HBBS_UNIT --uid=rustdesk --working-directory=/var/lib/rustdesk \
        -p RuntimeMaxSec=$HBBS_RUN_SECONDS /usr/bin/env LOCAL-IP=${address[relay]} $RELAY_DIR/hbbs -k _ -r ${address[relay]}:21117 $mask >/dev/null 2>&1; sleep 1"
    for ((attempt = 0; attempt < HBBS_ATTEMPTS; attempt++)); do
        [[ "$(vm relay "sudo ss -H -tlpn 'sport = :21116' | grep -c hbbs || true")" -ge 1 ]] && return 0
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

restart_viewer_ui() {
    vm viewer "sudo pkill -x rustdesk || true; sleep 2; sudo systemctl restart rustdesk; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep $UI_SETTLE_SECONDS; true"
}

open_session() {
    local label="$1" before pairings_before pairings attempt device_id password
    password="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    vm relay "sudo systemctl stop rustdesk-hbbs || true"
    start_hbbs "$2"
    sleep "$SESSION_HOLD_SECONDS"
    device_id="$(vm device "timeout 30 rustdesk --get-id")"
    vm device "sudo timeout 30 rustdesk --password $password >/dev/null 2>&1 || true"
    pairings_before="$(relay_pairings)"
    before="$(snapshot)"
    pairings="$pairings_before"
    for ((attempt = 0; attempt < CONNECT_ATTEMPTS && pairings <= pairings_before; attempt++)); do
        restart_viewer_ui
        vm viewer "sudo env DISPLAY=:99 rustdesk --connect ${device_id}${3:-} --password $password >/tmp/rd-conn.log 2>&1 </dev/null; true" || say "viewer connect command did not return"
        pairings="$(wait_for_pairing "$pairings_before")"
    done
    check "$label: the session opened through the real hbbs and the relay (pairings $pairings_before then $pairings)" test "$pairings" -gt "$pairings_before"
    watch_sockets
    case_before="$before"
    case_after="$(snapshot)"
    expect_no_listener_no_v6 "$label"
    expect_quiet "$label"
    expect_no_uuid "$label"
    vm viewer "sudo pkill -x rustdesk || true; sleep $SETTLE_SECONDS; true"
}

if wants r; then
    say "== the real hbbs without ALWAYS_USE_RELAY, then with --mask over $subnet: relay only, the session opens"
    open_session "real hbbs" ""
    open_session "real hbbs, viewer forcing the relay" "" "/r"
    open_session "real hbbs with --mask" "--mask $subnet"
    open_session "real hbbs with --mask, viewer forcing the relay" "--mask $subnet" "/r"
fi
vm relay "sudo systemctl stop $HBBS_UNIT 2>/dev/null || true; sleep 1; sudo systemctl start rustdesk-hbbs"

((failures == 0)) || die "$failures check(s) failed"
say "net-relay-only: all checks passed"
