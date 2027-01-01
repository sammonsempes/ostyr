#!/usr/bin/env bash
# Usage: net-surface.sh <task-id> <rustdesk.exe> <good|drop-NNNN> [case ...]      (host side, on a booted rd-win-measure lab: ws, relay, viewer)
# RD3B-S6B2. Runs the Windows endpoint exe as `--server` of SYSTEM (a scheduled task; the exe sits at the install path so --password works) on `ws`, pointed
# at the lab hbbs and hbbr of `relay`, with the stock Linux client on `viewer`. Cases (default: all):
#   surface   at rest, in one password session, after it: no TCP listener of the endpoint, no UDP 21118 or 21119, at most one UDP socket and it is the one that sends to
#             hbbs:21116, no packet to hbbs 21114 or 21115 (host tcpdump on the ws tap), the registration traffic is seen (positive control)
#   login     a file-transfer, camera, terminal and port-forward login is refused with the fixed line before the password check, with the right and a wrong password;
#             the plain remote session is accepted (positive control)
#   punch     a forged PunchHole from the lab's fake hbbs: no packet from ws to the viewer and no TCP listener (patch 0010)
#   pool      1000 punch requests while the relay drops every SYN: at most 32 setups in flight, the named declined line (patch 0016)
#   idkeep    100 forged UUID_MISMATCH answers: the id is unchanged, the fixed line is logged (patch 0020)
#   gate      (S6C, RD_GATE_BINARY and RD_TOKEN_TOOL set to the musl ostyr-rd-gate and the relay_token example) the real hbbs and hbbr behind the real ostyr-rd-gate with a token
#             issued for the device id: the handoff written by script carries it, a stock viewer is paired with the device half (audit record), the file is gone and the viewer
#             logged in with the file's password; the exe without 1001 sends no token and the gate records bad_peer for it
#   handoff   (S6C, patch 1001) a script-written handoff file per variant, a relay request by the real hbbs (punch-flood of one): the valid file is consumed and a frame reaches
#             hbbr, every refused variant sends no SYN to hbbr and leaves the file in place, a second request after consumption sends nothing, and the token and the password
#             appear in no endpoint log, no Application or System event and no process command line. login, punch and pool need a relay request without a handoff file, so they
#             run on the series without 1001 (the `drop-1001` exe, equal to the S6B2 pin) and are not in the default list.
# RD_HANDOFF_ONLY="symlink otherowner" limits the handoff case to those attack variants (the nofile, valid, replay and secrets checks always run; mutant runs).
# `good` expects every check to pass. `drop-NNNN` is the exe built without that patch: the run must fail the check named for it (0010 punch, 0016 pool, 0005 surface
# "nothing to 21114") and the script exits 0 only then. The session password travels in a file (never an argument of ssh) and is random per run.
# Every wait is a capped poll; every ssh and scp runs under timeout.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-surface.sh <task-id> <rustdesk.exe> <good|drop-NNNN> [case ...]"
readonly SSH_TIMEOUT=300
readonly COPY_TIMEOUT=900
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
readonly DEVICE_DIR='C:/ostyr-rd'
readonly DEVICE_TEMP='C:/Windows/Temp'
readonly REST_HOLD_SECONDS=25
readonly SESSION_HOLD_SECONDS=25
readonly CAPTURE_SECONDS=240
readonly CAPTURE_TAIL_SECONDS=8
readonly RELAY_PORT=21117
readonly HBBS_PORT=21116
readonly API_PORT=21114
readonly NAT_PORT=21115
readonly DIRECT_PORT=21118
readonly DISCOVERY_PORT=21119
readonly LOGIN_REFUSED_LOG="refused a login: not a plain remote session"
readonly LOGIN_ACCEPTED_LOG="new wakelock"
readonly ID_KEPT_LOG="refused an id change asked by hbbs, the id is kept"
readonly DECLINED_LOG="declined a relay: "
readonly LOG_INTERVAL_SECONDS=61
readonly LOGIN_SETTLE_SECONDS=25
readonly POOL_MAX=32
readonly POOL_SAMPLES=6
readonly PUNCH_FLOOD_COUNT=1000
readonly FAKE_HBBS_SECONDS=150
readonly FAKE_ATTEMPTS=40
readonly FAKE_DELAY_SECONDS=3
readonly FORWARD_FIELDS_Y=105
readonly FORWARD_LOCAL_X=212
readonly FORWARD_HOST_X=625
readonly FORWARD_REMOTE_X=1005
readonly FORWARD_ADD_X=1237
readonly FORWARD_TYPE_DELAY_MS=200
readonly FORWARD_ADD_SETTLE_SECONDS=8
readonly FORWARD_USE_SECONDS=6
readonly ALL_CASES="surface idkeep handoff gate"
readonly VIEWER_RESTART='
sudo pkill -x rustdesk || true
sleep 2
sudo rm -rf /root/.config/rustdesk/peers
pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null
sleep 1
sudo systemctl restart rustdesk
sleep 3
sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null
sleep 10
true'

declare -A MUTANT_CHECKS=(
    [drop-0005]="nothing to hbbs:$API_PORT"
    [drop-0010]="punch: no packet from ws to the viewer"
    [drop-0016]="pool: the declined line is named"
    [drop-1001]="handoff valid: the file is consumed"
    [mut-noreparse]="handoff symlink: the link target is never read or deleted"
    [mut-noowner]="handoff otherowner: no SYN reached hbbr"
    [mut-nodelete]="handoff valid: the file is consumed"
    [mut-pwlog]="handoff secrets: the token and the password appear in no endpoint log"
)
task_id="${1:?$USAGE}"
exe="${2:?$USAGE}"
label="${3:?$USAGE}"
shift 3
cases="${*:-$ALL_CASES}"
[[ "$label" == good || "$label" =~ ^drop-(00|10)[0-9]{2}$ || "$label" =~ ^mut-[a-z]+$ ]] || die "$USAGE"
[[ -f "$exe" && ! -L "$exe" ]] || die "no regular file $exe"
exe="$(realpath "$exe")"
exe_digest="$(sha256sum "$exe" | cut -d' ' -f1)"
lab_state="$(state_dir "$task_id")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_tests="$here/../../rd-endpoint/tests"
work="$(mktemp -d "$REPO_DIR/target/rd-win-net.XXXXXX")"
trap 'rm -rf "$work"' EXIT
declare -A address user
for name in ws relay viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
relay_address="${address[relay]}"
viewer_address="${address[viewer]}"
ws_address="${address[ws]}"
failures=0
failed_names=()
(umask 077 && head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$work/devpw")

say() { printf '%s\n' "$*"; }

check() {
    local description="$1"
    shift
    if "$@"; then
        say "ok   $description"
    else
        say "FAIL $description"
        failures=$((failures + 1))
        failed_names+=("$description")
    fi
}

vm() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@" | tr -d '\r'
}

vm_script() {
    local name="$1"
    timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "${user[$name]}@${address[$name]}" bash -s | tr -d '\r'
}

push_ws() {
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$1" "${user[ws]}@${ws_address}:$2"
}

device() {
    vm ws "& '$POWERSHELL' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $DEVICE_TEMP/device.ps1 -Action $1 ${2:+-Needle '$2'}"
}

relay_vm() { vm relay "$@"; }

viewer_vm() { vm viewer "$@"; }

tap_name() {
    virsh_lab domiflist "ostyr-$task_id-ws" | awk 'NR > 2 && $1 != "" {print $1; exit}'
}

capture_start() {
    local name="$1"
    timeout "$CAPTURE_SECONDS" tcpdump -i "$(tap_name)" -n -U -s 256 -w "$work/$name.pcap" "host $ws_address" >"$work/$name.td.log" 2>&1 &
    capture_pid=$!
    sleep 3
}

capture_stop() {
    sleep "$CAPTURE_TAIL_SECONDS"
    kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
}

packets() {
    local name="$1" filter="$2"
    tcpdump -n -r "$work/$name.pcap" "src host $ws_address and ($filter)" 2>/dev/null | wc -l
}

registration_ports() {
    tcpdump -n -r "$work/$1.pcap" "src host $ws_address and dst host $relay_address and udp and dst port $HBBS_PORT" 2>/dev/null |
        awk '{ src = $3; n = split(src, p, "."); print p[n] }' | sort -u | tr '\n' ' '
}

destinations() {
    tcpdump -n -r "$work/$1.pcap" "src host $ws_address and not src port 22" 2>/dev/null |
        awk '$2 == "IP" { dst = $5; sub(/:$/, "", dst); n = split(dst, p, "."); print p[1] "." p[2] "." p[3] "." p[4] ":" p[n] }' | sort | uniq -c | sort -rn
}

dns_names() {
    { tcpdump -n -r "$work/$1.pcap" 'udp port 53' 2>/dev/null | grep -o -E ' (A|AAAA)\? [^ ]+' | awk '{print $2}' | sed 's/\.$//' | sort | uniq -c | sort -rn; } || true
}

log_count() {
    device logcount "$1" | awk '/^count / {print $2}'
}

relay_key() {
    relay_vm 'sudo cat /var/lib/rustdesk/id_ed25519.pub'
}

write_config() {
    local key="$1"
    printf "rendezvous_server = '%s:%s'\nnat_type = 1\nserial = 0\nkey = '%s'\n\n[options]\ncustom-rendezvous-server = '%s'\nrelay-server = '%s'\nkey = '%s'\nallow-always-relay = 'Y'\napprove-mode = 'password'\nverification-method = 'use-temporary-password'\n" \
        "$relay_address" "$HBBS_PORT" "$key" "$relay_address" "$relay_address" "$key" >"$work/RustDesk2.toml.new"
}

setup_device() {
    local key
    key="$(relay_key)"
    write_config "$key"
    printf '%s' "$exe_digest" >"$work/expected.sha256"
    vm ws "New-Item -ItemType Directory -Force C:\\ostyr-rd | Out-Null; & \$env:SystemRoot\\System32\\icacls.exe C:\\ostyr-rd /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null" >/dev/null
    push_ws "$exe" "$DEVICE_DIR/rustdesk.exe"
    push_ws "$work/expected.sha256" "$DEVICE_DIR/expected.sha256"
    push_ws "$work/devpw" "$DEVICE_DIR/devpw"
    push_ws "$work/RustDesk2.toml.new" "$DEVICE_DIR/RustDesk2.toml.new"
    push_ws "$here/device.ps1" "$DEVICE_TEMP/device.ps1"
    device install
    device config
    device start
    device password
    device_id="$(device getid | tr -dc 0-9)"
    [[ "$device_id" =~ ^[0-9]{6,12}$ ]] || die "the endpoint reports no device id"
    relay_vm "sudo systemctl stop ostyr-rd-gate 2>/dev/null; sudo systemctl stop rustdesk-hbbr; sudo pkill -x hbbr; sleep 1; sudo mkdir -p /tmp/m; sudo chmod 1777 /tmp/m; \
        sudo -b timeout 7200 /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1; true"
    for pair in "custom-rendezvous-server $relay_address" "relay-server $relay_address" "key $key" "allow-always-relay Y"; do
        viewer_vm "sudo rustdesk --option ${pair%% *} '${pair#* }'" >/dev/null
    done
    scp_to_viewer "$work/devpw" /tmp/devpw
    say "device ready: exe $exe_digest, device id kept out of the output"
}

scp_to_viewer() {
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$1" "${user[viewer]}@${viewer_address}:$2"
}

viewer_open() {
    local arguments="$1"
    printf '%s\n' "$VIEWER_RESTART" | vm_script viewer
    viewer_vm "(sudo -b env DISPLAY=:99 rustdesk $arguments --password \$(cat /tmp/devpw) >/tmp/rd-conn.log 2>&1 </dev/null); true"
}

viewer_close() {
    viewer_vm "sudo pkill -x rustdesk || true; sudo systemctl restart rustdesk; true" >/dev/null
}

no_tcp_listener() {
    ! grep -q -E '^tcp (Listen|Listening) ' "$1"
}

no_udp_port() {
    ! grep -q -E "^udp [^ ]+:($DIRECT_PORT|$DISCOVERY_PORT)\$" "$1"
}

udp_at_most_one() {
    test "$(grep -c '^udp ' "$1")" -le 1
}

case_surface() {
    say "== surface: listeners and egress at rest, in a password session, after it"
    capture_start surface
    sleep "$REST_HOLD_SECONDS"
    device listeners >"$work/surface-rest.out"
    cat "$work/surface-rest.out"
    viewer_open "--connect $device_id"
    sleep "$SESSION_HOLD_SECONDS"
    device listeners >"$work/surface-session.out"
    cat "$work/surface-session.out"
    viewer_close
    sleep "$REST_HOLD_SECONDS"
    device listeners >"$work/surface-after.out"
    cat "$work/surface-after.out"
    capture_stop
    local phase
    for phase in rest session after; do
        check "surface $phase: no TCP listener of the endpoint" no_tcp_listener "$work/surface-$phase.out"
        check "surface $phase: no UDP socket on 21118 or 21119" no_udp_port "$work/surface-$phase.out"
        check "surface $phase: at most one UDP socket (the registration socket)" udp_at_most_one "$work/surface-$phase.out"
    done
    local udp_port
    udp_port="$(awk '/^udp / {n = split($2, p, ":"); print p[n]; exit}' "$work/surface-rest.out")"
    say "registration source ports seen in the capture: $(registration_ports surface)(UDP socket at rest: ${udp_port:-none})"
    check "positive control: the registration traffic to hbbs:$HBBS_PORT is in the capture ($(packets surface "dst host $relay_address and dst port $HBBS_PORT") packets)" \
        test "$(packets surface "dst host $relay_address and dst port $HBBS_PORT")" -gt 0
    check "the one UDP socket is the one that sends to hbbs:$HBBS_PORT" test "$(registration_ports surface)" = "${udp_port:-none} "
    check "nothing to hbbs:$API_PORT (count $(packets surface "dst host $relay_address and dst port $API_PORT"))" \
        test "$(packets surface "dst host $relay_address and dst port $API_PORT")" = 0
    check "nothing to hbbs:$NAT_PORT (count $(packets surface "dst host $relay_address and dst port $NAT_PORT"))" \
        test "$(packets surface "dst host $relay_address and dst port $NAT_PORT")" = 0
    check "nothing to the viewer address (count $(packets surface "dst host $viewer_address"))" test "$(packets surface "dst host $viewer_address")" = 0
    say "baseline for S6D (not asserted): DNS names asked from ws during the window:"
    dns_names surface | sed 's/^/  /'
    say "baseline for S6D (not asserted): destinations of ws during the window:"
    destinations surface | sed 's/^/  /'
}

refused_count() { log_count "$LOGIN_REFUSED_LOG"; }

accepted_count() { log_count "$LOGIN_ACCEPTED_LOG"; }

forward_add() {
    local origin x y
    origin="$(viewer_vm "DISPLAY=:99 xwininfo -root -tree | grep 'Port Forward' | sed -E 's/.* [0-9]+x[0-9]+\\+([0-9]+)\\+([0-9]+) .*/\\1 \\2/'" | head -n 1)"
    x="${origin% *}"
    y="${origin#* }"
    [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]] || return 0
    viewer_vm "export DISPLAY=:99; xdotool windowfocus \$(xdotool search --name 'Port Forward' | head -1); sleep 1; \
        xdotool mousemove $((x + FORWARD_LOCAL_X)) $((y + FORWARD_FIELDS_Y)) click 1; sleep 1; xdotool type --delay $FORWARD_TYPE_DELAY_MS 22222; \
        xdotool mousemove $((x + FORWARD_HOST_X)) $((y + FORWARD_FIELDS_Y)) click 1; sleep 1; xdotool type --delay $FORWARD_TYPE_DELAY_MS 127.0.0.1; \
        xdotool mousemove $((x + FORWARD_REMOTE_X)) $((y + FORWARD_FIELDS_Y)) click 1; sleep 1; xdotool type --delay $FORWARD_TYPE_DELAY_MS 445; \
        xdotool mousemove $((x + FORWARD_ADD_X)) $((y + FORWARD_FIELDS_Y)) click 1; sleep $FORWARD_ADD_SETTLE_SECONDS; \
        python3 -c \"import socket,time; s=socket.create_connection(('127.0.0.1',22222),timeout=5); s.sendall(b'x'); time.sleep($FORWARD_USE_SECONDS)\"; true" >/dev/null
}

login_attempt() {
    local kind="$1" wrong="$2" password_command='$(cat /tmp/devpw)'
    [[ "$wrong" == right ]] || password_command='wrong-password-not-the-device-one'
    sleep "$LOG_INTERVAL_SECONDS"
    printf '%s\n' "$VIEWER_RESTART" | vm_script viewer
    viewer_vm "(sudo -b env DISPLAY=:99 rustdesk --$kind $device_id --password $password_command >/tmp/rd-conn.log 2>&1 </dev/null); true"
    sleep "$LOGIN_SETTLE_SECONDS"
    if [[ "$kind" == port-forward ]]; then forward_add; sleep "$LOGIN_SETTLE_SECONDS"; fi
    viewer_close
}

refused_kind() {
    local kind="$1" refused accepted
    refused="$(refused_count)"
    accepted="$(accepted_count)"
    login_attempt "$kind" right
    check "login $kind (right password): the fixed refusal line is logged (count $refused then $(refused_count))" test "$(refused_count)" -gt "$refused"
    check "login $kind (right password): no login accepted (count $accepted then $(accepted_count))" test "$(accepted_count)" = "$accepted"
    refused="$(refused_count)"
    login_attempt "$kind" wrong
    check "login $kind (wrong password): still the fixed line, so the refusal is before the password check (count $refused then $(refused_count))" \
        test "$(refused_count)" -gt "$refused"
}

case_forward() {
    say "== forward: the port-forward login (a rule typed into the stock client's page) is refused before the password check"
    refused_kind port-forward
}

case_login() {
    local kind refused accepted
    say "== login: only the default remote session proceeds; file transfer, camera, terminal and port forward are refused before the password check"
    refused="$(refused_count)"
    accepted="$(accepted_count)"
    login_attempt connect wrong
    check "control: a default session with the wrong password is refused by the password check, not by the kind check (lines $refused then $(refused_count))" \
        test "$(refused_count)" = "$refused"
    for kind in file-transfer view-camera terminal port-forward; do
        refused_kind "$kind"
    done
    refused="$(refused_count)"
    accepted="$(accepted_count)"
    login_attempt connect right
    check "positive control: the default remote session with the right password is accepted (count $accepted then $(accepted_count))" test "$(accepted_count)" -gt "$accepted"
    check "positive control: the default session adds no refusal line (count $refused then $(refused_count))" test "$(refused_count)" = "$refused"
}

fake_output_done() {
    relay_vm "sudo grep -q '^sent $1' /tmp/fake-$1.out"
}

fake_serve() {
    local case_name="$1"
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$repo_tests/fake-hbbs.py" "${user[relay]}@${relay_address}:/tmp/"
    relay_vm "sudo systemctl stop rustdesk-hbbs; sudo rm -f /tmp/fake-$case_name.out; \
        sudo -b timeout $FAKE_HBBS_SECONDS python3 -I /tmp/fake-hbbs.py serve $case_name $viewer_address $relay_address $ws_address $FAKE_HBBS_SECONDS >/tmp/fake-$case_name.out 2>&1 </dev/null; sleep 2; true"
}

fake_wait() {
    local case_name="$1" attempt
    for ((attempt = 0; attempt < FAKE_ATTEMPTS; attempt++)); do
        if fake_output_done "$case_name"; then
            return 0
        fi
        sleep "$FAKE_DELAY_SECONDS"
    done
    return 0
}

fake_stop() {
    relay_vm "sudo pkill -x python3 || true; sleep 1; sudo systemctl start rustdesk-hbbs; sleep 2; true" >/dev/null || true
}

case_punch() {
    say "== punch: a forged PunchHole makes the device relay and nothing else (no packet to the viewer, no TCP listener)"
    capture_start punch
    fake_serve a
    device stop >/dev/null
    device start >/dev/null
    fake_wait a
    sleep "$REST_HOLD_SECONDS"
    device listeners >"$work/punch.out"
    cat "$work/punch.out"
    capture_stop
    fake_stop
    check "the fake hbbs sent the PunchHole" fake_output_done a
    check "punch: no packet from ws to the viewer (count $(packets punch "dst host $viewer_address"))" test "$(packets punch "dst host $viewer_address")" = 0
    check "punch: no TCP listener after the PunchHole" no_tcp_listener "$work/punch.out"
    check "punch: positive control, the device reached the relay or hbbs TCP (count $(packets punch "dst host $relay_address and tcp"))" \
        test "$(packets punch "dst host $relay_address and tcp")" -gt 0
}

case_pool() {
    local key declined_before declined_after synsent peak=0 attempt flood_pid
    say "== pool: $PUNCH_FLOOD_COUNT punch requests while the relay drops every SYN: at most $POOL_MAX setups in flight, the declined line named"
    key="$(relay_key)"
    device stop >/dev/null
    device start >/dev/null
    relay_vm "sudo nft delete table inet rdwinpool 2>/dev/null; sudo nft add table inet rdwinpool && sudo nft add chain inet rdwinpool in '{ type filter hook input priority 0; policy accept; }' && \
        sudo nft add rule inet rdwinpool in ip saddr $ws_address tcp dport $RELAY_PORT drop; true"
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$repo_tests/fake-hbbs.py" "${user[viewer]}@${viewer_address}:/tmp/"
    declined_before="$(log_count "$DECLINED_LOG")"
    viewer_vm "python3 -I /tmp/fake-hbbs.py punch-flood $relay_address $device_id '$key' $PUNCH_FLOOD_COUNT" >"$work/flood.out" &
    flood_pid=$!
    for ((attempt = 0; attempt < POOL_SAMPLES; attempt++)); do
        synsent="$(device synsent | awk '/^synsent / {print $2}')"
        if [[ "$synsent" =~ ^[0-9]+$ && "$synsent" -gt "$peak" ]]; then peak="$synsent"; fi
    done
    wait "$flood_pid" || true
    sed 's/^/  /' "$work/flood.out"
    sleep "$LOGIN_SETTLE_SECONDS"
    declined_after="$(log_count "$DECLINED_LOG")"
    relay_vm "sudo nft delete table inet rdwinpool 2>/dev/null; true" >/dev/null
    check "pool: at most $POOL_MAX setups in flight (peak of SYN-SENT sockets of the endpoint over $POOL_SAMPLES samples: $peak)" test "$peak" -le "$POOL_MAX"
    check "pool: positive control, setups were in flight (peak $peak)" test "$peak" -gt 0
    check "pool: the declined line is named (count $declined_before then $declined_after)" test "$declined_after" -gt "$declined_before"
}

readonly HANDOFF_TOKEN='AbCdEf0123-_AbCdEf0123-_AbCdEf0123-_AbCdEf0123-_'
readonly HANDOFF_OBSERVE_SECONDS=12
readonly HANDOFF_KEPT="long600 token513 hardlink symlink junction otherowner usersace userswritedir usersreaddir plantedowner streamonly"
readonly HANDOFF_BURNED="tokenequals tokenplus tokennul tokencr line1short line1long fourlines"

device_plant() {
    vm ws "& '$POWERSHELL' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $DEVICE_TEMP/device.ps1 -Action plant -Variant $1"
}

handoff_present() {
    device handoffstate | grep -q '^handoff present'
}

handoff_trigger() {
    local key="$1"
    viewer_vm "python3 -I /tmp/fake-hbbs.py punch-flood $relay_address $device_id '$key' 1" >/dev/null
}

relay_syns() {
    packets "$1" "dst host $relay_address and dst port $RELAY_PORT and tcp[tcpflags] & tcp-syn != 0"
}

handoff_observe() {
    local name="$1" key="$2"
    capture_start "$name"
    handoff_trigger "$key"
    sleep "$HANDOFF_OBSERVE_SECONDS"
    capture_stop
}

case_handoff() {
    local key variant accepted
    say "== handoff: the Windows reader of patch 1001, one script-written file per variant"
    key="$(relay_key)"
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$repo_tests/fake-hbbs.py" "${user[viewer]}@${viewer_address}:/tmp/"
    { printf '%s\n' "$HANDOFF_TOKEN"; cat "$work/devpw"; echo; } >"$work/needles"
    push_ws "$work/needles" "$DEVICE_DIR/needles"
    device_plant none >/dev/null
    handoff_observe nofile "$key"
    check "handoff nofile: no SYN reached hbbr (count $(relay_syns nofile))" test "$(relay_syns nofile)" = 0
    device_plant valid >/dev/null
    check "handoff valid: the planted file is in place" handoff_present
    accepted="$(accepted_count)"
    viewer_open "--connect $device_id"
    sleep "$SESSION_HOLD_SECONDS"
    viewer_close
    check "handoff valid: the file is consumed (removed) by the relay request" fails_present
    check "handoff valid: the viewer logged in with the file's password (accepted $accepted then $(accepted_count))" test "$(accepted_count)" -gt "$accepted"
    handoff_observe replay "$key"
    check "handoff replay: no second frame after consumption (SYN count $(relay_syns replay))" test "$(relay_syns replay)" = 0
    for variant in $HANDOFF_KEPT; do
        [[ -z "${RD_HANDOFF_ONLY:-}" || " $RD_HANDOFF_ONLY " == *" $variant "* ]] || continue
        device_plant "$variant" >/dev/null
        handoff_observe "att-$variant" "$key"
        check "handoff $variant: no SYN reached hbbr (count $(relay_syns "att-$variant"))" test "$(relay_syns "att-$variant")" = 0
        check "handoff $variant: the refused file is left in place" handoff_present
        if [[ "$variant" == symlink ]]; then check "handoff symlink: the link target is never read or deleted" device_target_present; fi
    done
    for variant in $HANDOFF_BURNED; do
        [[ -z "${RD_HANDOFF_ONLY:-}" || " $RD_HANDOFF_ONLY " == *" $variant "* ]] || continue
        device_plant "$variant" >/dev/null
        handoff_observe "att-$variant" "$key"
        check "handoff $variant: no SYN reached hbbr (count $(relay_syns "att-$variant"))" test "$(relay_syns "att-$variant")" = 0
        check "handoff $variant: a file refused by its grammar is consumed, never replayed" fails_present
    done
    device_plant none >/dev/null
    device_plant valid >/dev/null
    handoff_observe good "$key"
    check "handoff after the attacks: a good file still goes through (SYN count $(relay_syns good))" test "$(relay_syns good)" -ge 1
    check "handoff after the attacks: the good file is consumed" fails_present
    check "handoff secrets: the token and the password appear in no endpoint log, event or command line" test "$(device secretcount | awk '/^secrets / {print $2}')" = 0
    device_plant none >/dev/null
}

device_target_present() {
    device targetstate | grep -q '^target present'
}

fails_present() {
    ! handoff_present
}

readonly GATE_KEY_ID="relay-1"
readonly GATE_TOKEN_SECONDS=60
readonly GATE_SESSION_SECONDS=120
readonly GATE_KEY_VALID_SECONDS=40000
readonly GATE_READY_ATTEMPTS=30
readonly GATE_AUDIT_ATTEMPTS=40
readonly GATE_AUDIT_DELAY_SECONDS=3
readonly GATE_AUDIT_LOG=/var/lib/ostyr-rd-gate/audit.log

copy_relay() {
    timeout "$COPY_TIMEOUT" scp -q "${ssh_options[@]}" "$@" "${user[relay]}@${relay_address}:/tmp/"
}

gate_setup() {
    local images_dir="$REPO_DIR/lab/images/rustdesk-relay" attempt
    "$RD_TOKEN_TOOL" keygen "$work/seed" "$work/public" >"$work/keygen.out"
    cat >"$work/rd-relay-keys.yaml" <<EOF
keys:
  - id: $GATE_KEY_ID
    class: relay
    public_key: $(cat "$work/public")
    not_before: 1
    not_after: $(($(date +%s) + GATE_KEY_VALID_SECONDS))
    revoked: false
EOF
    copy_relay "$RD_GATE_BINARY" "$work/rd-relay-keys.yaml" "$images_dir/ostyr-rd-gate.service" "$images_dir/rd-gate.yaml.in" "$images_dir/ostyr-rd-gate-start" \
        "$images_dir/ostyr-rustdesk-start" "$images_dir/ostyr-rustdesk.nft"
    relay_vm "sudo pkill -x hbbr; id ostyr-rd-gate >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/ostyr-rd-gate --no-create-home --shell /usr/sbin/nologin ostyr-rd-gate; \
        sudo install -m 755 /tmp/ostyr-rd-gate /usr/local/bin/ostyr-rd-gate && sudo install -d -m 755 /etc/ostyr && \
        sudo install -m 644 /tmp/rd-relay-keys.yaml /etc/ostyr/rd-relay-keys.yaml && sudo install -m 644 /tmp/rd-gate.yaml.in /etc/ostyr/rd-gate.yaml.in && \
        sudo install -m 755 /tmp/ostyr-rd-gate-start /usr/local/sbin/ostyr-rd-gate-start && sudo install -m 644 /tmp/ostyr-rd-gate.service /etc/systemd/system/ostyr-rd-gate.service && \
        sudo install -m 755 /tmp/ostyr-rustdesk-start /usr/local/sbin/ostyr-rustdesk-start && sudo install -m 644 /tmp/ostyr-rustdesk.nft /etc/nftables.conf && \
        sudo nft -f /etc/nftables.conf && sudo systemctl daemon-reload && sudo systemctl restart rustdesk-hbbr && sudo rm -f $GATE_AUDIT_LOG; \
        sudo systemctl restart ostyr-rd-gate || sudo systemctl enable --now ostyr-rd-gate"
    for ((attempt = 0; attempt < GATE_READY_ATTEMPTS; attempt++)); do
        if viewer_vm "nc -z -w 3 $relay_address $RELAY_PORT"; then break; fi
        sleep 2
    done
    check "gate: the gate answers on $RELAY_PORT" viewer_vm "nc -z -w 3 $relay_address $RELAY_PORT"
    relay_vm "sudo grep -q allow_tokenless_viewer /run/ostyr-rd-gate/rd-gate.yaml || echo 'allow_tokenless_viewer: true' | sudo tee -a /run/ostyr-rd-gate/rd-gate.yaml >/dev/null; \
        sudo systemctl reload ostyr-rd-gate"
    sleep 3
}

gate_audit_has() {
    local pattern="$1" attempt
    for ((attempt = 0; attempt < GATE_AUDIT_ATTEMPTS; attempt++)); do
        if relay_vm "sudo grep -q -E '$pattern' $GATE_AUDIT_LOG"; then return 0; fi
        sleep "$GATE_AUDIT_DELAY_SECONDS"
    done
    return 1
}

case_gate() {
    local session token accepted
    [[ -f "${RD_GATE_BINARY:-}" && -x "${RD_TOKEN_TOOL:-}" ]] || die "case gate needs RD_GATE_BINARY (musl ostyr-rd-gate) and RD_TOKEN_TOOL (musl relay_token example)"
    say "== gate: the real hbbs and hbbr behind the real ostyr-rd-gate, a token issued for the device id"
    gate_setup
    session="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    token="$("$RD_TOKEN_TOOL" issue "$work/seed" "{\"key_id\":\"$GATE_KEY_ID\",\"tenant\":\"lab\",\"device_peer_id\":\"$device_id\",\"role\":\"device\",\"session_id\":\"$session\",\"lifetime_seconds\":$GATE_TOKEN_SECONDS,\"session_seconds\":$GATE_SESSION_SECONDS}")"
    { printf '%s\n%s\n' "$session" "$token"; cat "$work/devpw"; echo; } >"$work/handoff-lines"
    { printf '%s\n' "$token"; cat "$work/devpw"; echo; } >"$work/needles"
    push_ws "$work/handoff-lines" "$DEVICE_DIR/handoff-lines"
    push_ws "$work/needles" "$DEVICE_DIR/needles"
    device_plant fromfile >/dev/null
    accepted="$(accepted_count)"
    viewer_open "--connect $device_id"
    sleep "$SESSION_HOLD_SECONDS"
    check "gate: the gate paired the stock viewer with the device half of this session (audit record with viewer_mode tokenless)" gate_audit_has "relay.paired.*viewer_mode.*tokenless"
    check "gate: the handoff file is gone" fails_present
    check "gate: the viewer logged in with the file's password (accepted $accepted then $(accepted_count))" test "$(accepted_count)" -gt "$accepted"
    say "gate: bad_peer records in the audit log: $(relay_vm "sudo grep -c bad_peer $GATE_AUDIT_LOG || true")"
    viewer_close
    check "gate: the token and the password appear in no endpoint log, event or command line" test "$(device secretcount | awk '/^secrets / {print $2}')" = 0
    device_plant none >/dev/null
}

case_idkeep() {
    local id_before id_after kept_before
    say "== idkeep: 100 forged UUID_MISMATCH answers change no id and the fixed line is logged"
    id_before="$(device getid | tr -dc 0-9)"
    kept_before="$(log_count "$ID_KEPT_LOG")"
    fake_serve k
    device stop >/dev/null
    device start >/dev/null
    fake_wait k
    sleep "$REST_HOLD_SECONDS"
    id_after="$(device getid | tr -dc 0-9)"
    fake_stop
    check "the fake hbbs sent the 100 forged answers" relay_vm "sudo grep -q '^sent k: 100 UUID_MISMATCH' /tmp/fake-k.out"
    check "the id was read before the forged answers (a numeric id, kept out of the output)" test "${#id_before}" -ge 6
    check "the id reported by the endpoint is unchanged after the forged answers" test "$id_after" = "$id_before"
    check "the fixed refusal line is logged (count $kept_before then $(log_count "$ID_KEPT_LOG"))" test "$(log_count "$ID_KEPT_LOG")" -gt "$kept_before"
}

say "== net-surface: exe $exe_digest, label $label, cases: $cases"
setup_device
for case_name in $cases; do
    case "$case_name" in
    surface) case_surface ;;
    login) case_login ;;
    forward) case_forward ;;
    punch) case_punch ;;
    pool) case_pool ;;
    idkeep) case_idkeep ;;
    handoff) case_handoff ;;
    gate) case_gate ;;
    *) die "unknown case $case_name" ;;
    esac
done
device stop >/dev/null || true
if [[ "$label" == good ]]; then
    ((failures == 0)) || die "$failures check(s) failed"
    say "net-surface: all checks passed for the good build"
else
    say "net-surface: $failures check(s) failed for $label:"
    printf '  %s\n' "${failed_names[@]}"
    ((failures > 0)) || die "the mutant $label failed no check: the patch is not covered"
    expected_check="${MUTANT_CHECKS[$label]:-}"
    [[ -n "$expected_check" ]] || die "no named check is recorded for $label"
    printf '%s\n' "${failed_names[@]}" | grep -q -F -e "$expected_check" || die "the mutant $label failed other checks but not the named one: $expected_check"
    say "net-surface: the mutant $label was caught by the named check: $expected_check"
fi
