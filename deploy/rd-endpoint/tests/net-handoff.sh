#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-handoff.sh <task-id> <binary> <ostyr-rd-gate musl> <relay_token musl example> [<cases>]      (host side, on a booted rustdesk-measure lab)
# RD3B-S2c: the handoff reader of patch 0017. The binary replaces the client binary of the device VM and runs as `--server` of the user ubuntu (uid 1000, a root server has no
# handoff by design) in a transient unit; the real hbbs and hbbr of the relay VM sit behind the real ostyr-rd-gate (allow_tokenless_viewer: true, tokens signed by a key of
# this run). The handoff file is written by tests/rd-handoff-write.py following the RD3B-S4A text (three ASCII lines, created O_EXCL at 0600 then chowned) and the endpoint is
# made to receive a relay request by the REAL hbbs through tests/fake-hbbs.py punch-flood (a stock viewer's PunchHoleRequest for the device id). <cases> is a subset of
# "nofile consume session replay concurrent attacks rotate newer flood secrets root stock login twofa idkeep" (default all, and the single attacks symlink and owner, used by the mutant runs; the setup always runs and is idempotent). Counts of frames at the gate
# are SYN packets from the device to the gate port seen by tcpdump on the relay VM. The token, password, session id, peer id and uuid are never printed: they stay in shell
# variables and in the VMs; every FAIL line makes the exit status non-zero. Every wait is a capped poll.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-handoff.sh <task-id> <binary> <gate binary> <relay_token example> [<cases>]"
readonly ALL_CASES="nofile consume session replay concurrent attacks rotate newer flood secrets root stock login twofa idkeep"
readonly SSH_TIMEOUT=300
readonly FETCH_TIMEOUT=1500
readonly RELAY_PORT=21117
readonly DEVICE_UID=1000
readonly HANDOFF_DIR="/run/user/$DEVICE_UID"
readonly KEY_ID="relay-1"
readonly TOKEN_SECONDS=60
readonly SESSION_SECONDS=120
readonly READY_ATTEMPTS=30
readonly REGISTRATION_SECONDS=60
readonly OBSERVE_SECONDS=12
readonly SYN_WATCH_SECONDS=40
readonly AUDIT_ATTEMPTS=40
readonly AUDIT_DELAY_SECONDS=3
readonly UNUSED_PASSWORD_SECONDS=65
readonly ROTATION_MARGIN_SECONDS=8
readonly NEWER_GAP_SECONDS=12
readonly NEWER_CHECK_OFFSET_SECONDS=5
readonly LOG_INTERVAL_SECONDS=61
readonly FLOOD_COUNT=1000
readonly CONTROL_PERSIST_SECONDS=10800
readonly NO_HANDOFF_LOG="relay request with no handoff"
readonly LOGIN_REFUSED_LOG="refused a login: not a plain remote session"
readonly LOGIN_ACCEPTED_LOG="wakelock: "
readonly LOGIN_KINDS="file-transfer view-camera terminal"
readonly COUNT_TABLE="ostyrcount"
readonly COUNT_SLICE="ostyrcount.slice"
readonly TWOFA_REACHED_LOG="Failed to send 2fa code to telegram bot: the Telegram 2FA message is not sent"
readonly ID_KEPT_LOG="refused an id change asked by hbbs, the id is kept"
readonly FAKE_HBBS_SECONDS=150
readonly FAKE_ATTEMPTS=60
readonly FAKE_DELAY_SECONDS=3
readonly MIN_REG_TIMEOUT_SECONDS=3
readonly MISMATCH_WINDOW_SECONDS=25
readonly MISMATCH_REGISTRATIONS_MAX=$(((MISMATCH_WINDOW_SECONDS + MIN_REG_TIMEOUT_SECONDS - 1) / MIN_REG_TIMEOUT_SECONDS + 1))
readonly LOGIN_SETTLE_SECONDS=25
readonly PLAIN_RELAY_UNIT="ostyr-plain-hbbr"
readonly UUID_REGEX='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}'
readonly GRAMMAR_VARIANTS="token-eq token-plus token-nul token-newline token-513 line1-31 line1-33 fourth-line crlf nonascii noeol upperhex oversize"
readonly KEPT_VARIANTS="symlink fifo hardlink owner empty"
readonly DEVICE_LOGS="/home/ubuntu/.local/share/logs/RustDesk /root/.local/share/logs/RustDesk"
readonly RD_PACKAGE_LIST="libvpx9=1.14.0-1ubuntu2.3 libopus0=1.4-1build1 libaom3=3.8.2-2ubuntu0.2 libyuv0=0.0~git202401110.af6ac82-1 libxdo3=1:3.20160805.1-5build1 libpulse0=1:16.1+dfsg1-2ubuntu10.1"

task_id="${1:?$USAGE}"
binary="${2:?$USAGE}"
gate_binary="${3:?$USAGE}"
token_tool="${4:?$USAGE}"
cases="${5:-$ALL_CASES}"
[[ -f "$binary" && -f "$gate_binary" && -x "$token_tool" ]] || die "$USAGE (a file is missing)"
for case_name in $cases; do
    [[ " $ALL_CASES symlink owner " == *" $case_name "* ]] || die "$USAGE (unknown case $case_name)"
done
binary="$(realpath "$binary")"
gate_binary="$(realpath "$gate_binary")"
token_tool="$(realpath "$token_tool")"
lab_state="$(state_dir "$task_id")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
images_dir="$REPO_DIR/lab/images/rustdesk-relay"
control_dir="$(mktemp -d "$REPO_DIR/target/rdhandoff.XXXX")"
cd "$control_dir"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ControlMaster=auto -o "ControlPath=ctl-%C" -o "ControlPersist=$CONTROL_PERSIST_SECONDS")
work="$(mktemp -d "$REPO_DIR/target/rd-net-handoff.XXXXXX")"
failures=0
declare -A address user
secrets=()

for name in relay device viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done
relay_address="${address[relay]}"
device_address="${address[device]}"
binary_digest="$(sha256sum "$binary" | cut -d' ' -f1)"

vm() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@"
}

vm_stdin() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@"
}

vm_script() {
    local name="$1" script="$2"
    printf '%s\n' "$script" | timeout "$FETCH_TIMEOUT" ssh "${ssh_options[@]}" "${user[$name]}@${address[$name]}" bash -s
}

copy_to() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" scp -q "${ssh_options[@]}" "$@" "${user[$name]}@${address[$name]}:/tmp/"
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

wanted() { [[ " $cases " == *" $1 "* ]]; }

readonly CLIENT_RESTART='
sudo pkill -x rustdesk || true
sleep 2
pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null
sleep 1
sudo systemctl restart rustdesk
sleep 3
sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null
sleep 12
true'

random_hex() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

install_binary() {
    local target
    target="$(vm device "readlink -f /usr/bin/rustdesk")"
    vm device "test -f /usr/share/rustdesk/rustdesk.stock || sudo cp $target /usr/share/rustdesk/rustdesk.stock"
    copy_to device "$binary"
    vm device "sudo systemctl stop rustdesk ostyr-rd-server 2>/dev/null; sudo pkill -x rustdesk || true; sudo install -m 755 /tmp/$(basename "$binary") $target"
    check "the binary on the device has the digest of the file on the host" test "$(vm device "sha256sum $target" | cut -d' ' -f1)" = "$binary_digest"
    say "device ldd not-found count: $(vm device "ldd $target | grep -c 'not found' || true")"
}

setup_relay() {
    "$token_tool" keygen "$work/seed" "$work/public" >"$work/keygen.out"
    cat >"$work/rd-relay-keys.yaml" <<EOF
keys:
  - id: $KEY_ID
    class: relay
    public_key: $(cat "$work/public")
    not_before: 1
    not_after: $(($(date +%s) + 40000))
    revoked: false
EOF
    copy_to relay "$gate_binary" "$work/rd-relay-keys.yaml" "$images_dir/ostyr-rd-gate.service" "$images_dir/rd-gate.yaml.in" "$images_dir/ostyr-rd-gate-start" \
        "$images_dir/ostyr-rustdesk-start" "$images_dir/ostyr-rustdesk.nft"
    vm relay "id ostyr-rd-gate >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/ostyr-rd-gate --no-create-home --shell /usr/sbin/nologin ostyr-rd-gate; \
        sudo install -m 755 /tmp/ostyr-rd-gate /usr/local/bin/ostyr-rd-gate && sudo install -d -m 755 /etc/ostyr && \
        sudo install -m 644 /tmp/rd-relay-keys.yaml /etc/ostyr/rd-relay-keys.yaml && sudo install -m 644 /tmp/rd-gate.yaml.in /etc/ostyr/rd-gate.yaml.in && \
        sudo install -m 755 /tmp/ostyr-rd-gate-start /usr/local/sbin/ostyr-rd-gate-start && sudo install -m 644 /tmp/ostyr-rd-gate.service /etc/systemd/system/ostyr-rd-gate.service && \
        sudo install -m 755 /tmp/ostyr-rustdesk-start /usr/local/sbin/ostyr-rustdesk-start && sudo install -m 644 /tmp/ostyr-rustdesk.nft /etc/nftables.conf && \
        sudo nft -f /etc/nftables.conf && sudo systemctl daemon-reload && sudo systemctl restart rustdesk-hbbr && sudo rm -f /var/lib/ostyr-rd-gate/audit.log; \
        sudo systemctl restart ostyr-rd-gate || sudo systemctl enable --now ostyr-rd-gate"
    local attempt
    for ((attempt = 0; attempt < READY_ATTEMPTS; attempt++)); do
        if vm viewer "nc -z -w 3 $relay_address $RELAY_PORT"; then break; fi
        sleep 2
    done
    check "the gate answers on $RELAY_PORT" vm viewer "nc -z -w 3 $relay_address $RELAY_PORT"
    vm relay "sudo grep -q allow_tokenless_viewer /run/ostyr-rd-gate/rd-gate.yaml || echo 'allow_tokenless_viewer: true' | sudo tee -a /run/ostyr-rd-gate/rd-gate.yaml >/dev/null; \
        sudo systemctl reload ostyr-rd-gate"
    sleep 3
}

write_device_config() {
    local home="$1" relay_key="$2"
    vm device "sudo mkdir -p $home/.config/rustdesk && sudo tee $home/.config/rustdesk/RustDesk2.toml >/dev/null <<EOF
rendezvous_server = '$relay_address:21116'
nat_type = 1
serial = 0
key = '$relay_key'

[options]
custom-rendezvous-server = '$relay_address'
relay-server = '$relay_address'
key = '$relay_key'
verification-method = 'use-temporary-password'
approve-mode = 'password'
EOF
sudo chown -R \$(stat -c %u $home) $home/.config"
}

start_server() {
    local run_as="$1" slice="${2:-}"
    vm device "sudo systemctl stop ostyr-rd-server 2>/dev/null; sudo systemctl reset-failed ostyr-rd-server 2>/dev/null; \
        sudo systemd-run --unit=ostyr-rd-server --collect -p RuntimeMaxSec=14400 ${slice:+--slice=$slice} $run_as -E HOME=\$(getent passwd ${run_as##*=} | cut -d: -f6) -E DISPLAY=:99 \
        /usr/share/rustdesk/rustdesk --server >/dev/null 2>&1; sleep $REGISTRATION_SECONDS"
}

start_fake_cm() {
    vm device "sudo systemctl stop ostyr-fake-cm 2>/dev/null; sudo systemctl reset-failed ostyr-fake-cm 2>/dev/null; true"
    copy_to device "$REPO_DIR/lab/tests/rd-fake-cm.py"
    vm device "sudo systemd-run --unit=ostyr-fake-cm --uid=ubuntu python3 -I /tmp/rd-fake-cm.py /tmp/RustDesk-$DEVICE_UID/ipc_cm /tmp/fake-cm.log >/dev/null 2>&1; sleep 1"
}

install_clients() {
    local name
    for name in device viewer; do
        if ! vm "$name" "test -x /usr/share/rustdesk/rustdesk"; then
            [[ -d "$work/deb" ]] || "$REPO_DIR/lab/rustdesk-client-fetch.sh" host "$work/deb" >/dev/null
            vm "$name" "sudo systemctl stop unattended-upgrades 2>/dev/null; sudo systemctl mask unattended-upgrades >/dev/null 2>&1; true"
            copy_to "$name" "$REPO_DIR/lab/rustdesk-client-fetch.sh"
            say "$name: $(vm_script "$name" 'sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E "^(rustdesk deb sha256|rustdesk [0-9])"' | tr '\n' ' ')"
        fi
    done
}

setup_all() {
    local relay_key
    vm relay "true"
    install_clients
    vm device "sudo systemctl stop unattended-upgrades 2>/dev/null; sudo systemctl mask unattended-upgrades >/dev/null 2>&1; sudo loginctl enable-linger ubuntu; \
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades $RD_PACKAGE_LIST >/dev/null 2>&1; pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null; true"
    install_binary
    setup_relay
    relay_key="$(vm relay "sudo cat /var/lib/rustdesk/id_ed25519.pub")"
    relay_key_text="$relay_key"
    write_device_config /home/ubuntu "$relay_key"
    vm device "sudo systemctl stop ostyr-rd-server 2>/dev/null; sudo rm -rf $DEVICE_LOGS"
    start_server --uid=ubuntu
    device_id="$(vm device "timeout 30 rustdesk --get-id")"
    check "the device registered with an id" test -n "$device_id"
    start_fake_cm
    copy_to device "$here/rd-handoff-write.py" "$here/rd-ipc-password.py"
    copy_to viewer "$here/fake-hbbs.py"
    vm viewer "sudo rustdesk --option custom-rendezvous-server $relay_address; sudo rustdesk --option relay-server $relay_address; sudo rustdesk --option key '$relay_key'"
    vm_script viewer "$CLIENT_RESTART"
    say "== setup done: binary $binary_digest"
}

issue_good() {
    session="$(random_hex)"
    password="$(random_hex)"
    token="$("$token_tool" issue "$work/seed" "{\"key_id\":\"$KEY_ID\",\"tenant\":\"lab\",\"device_peer_id\":\"$device_id\",\"role\":\"device\",\"session_id\":\"$session\",\"lifetime_seconds\":$TOKEN_SECONDS,\"session_seconds\":$SESSION_SECONDS}")"
    secrets+=("$session" "$token" "$password")
}

write_handoff() {
    printf '%s\n%s\n%s\n' "$session" "$token" "$password" | vm_stdin device "sudo python3 -I /tmp/rd-handoff-write.py $1 $HANDOFF_DIR $DEVICE_UID"
}

clear_handoff() {
    vm device "sudo rm -f $HANDOFF_DIR/ostyr-rd-handoff $HANDOFF_DIR/ostyr-rd-target $HANDOFF_DIR/ostyr-rd-other"
}

handoff_present() { [[ "$(vm device "sudo ls -A $HANDOFF_DIR | grep -c '^ostyr-rd-handoff$' || true")" == 1 ]]; }
handoff_gone() { ! handoff_present; }

trigger() {
    vm viewer "python3 -I /tmp/fake-hbbs.py punch-flood $relay_address $device_id '$relay_key_text' $1 >/dev/null"
}

syn_watch_start() {
    vm relay "sudo rm -f /tmp/syn.txt; sudo -b sh -c 'timeout $SYN_WATCH_SECONDS tcpdump -l -n -i ens3 \"tcp dst port $RELAY_PORT and src host $device_address and tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn\" >/tmp/syn.txt 2>/dev/null' </dev/null >/dev/null 2>&1; sleep 2"
}

syn_count() { vm relay "grep -c . /tmp/syn.txt || true"; }

ipc_password_state() {
    printf '%s\n' "$1" | vm_stdin device "python3 -I /tmp/rd-ipc-password.py /tmp/RustDesk-$DEVICE_UID/ipc"
}

audit_has() {
    local pattern="$1" attempt
    for ((attempt = 0; attempt < AUDIT_ATTEMPTS; attempt++)); do
        if vm relay "sudo grep -q -E '$pattern' /var/lib/ostyr-rd-gate/audit.log"; then return 0; fi
        sleep "$AUDIT_DELAY_SECONDS"
    done
    return 1
}

no_handoff_lines() {
    vm device "sudo grep -r -h -F '$NO_HANDOFF_LOG' $DEVICE_LOGS 2>/dev/null | sort -u | wc -l"
}

case_nofile() {
    say "== nofile: a relay request with no file sends nothing to the relay"
    clear_handoff
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "no file: no frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 0
    check "no file: the fixed 'no handoff' line is in the device log" test "$(no_handoff_lines)" -ge 1
}

case_consume() {
    say "== consume: a good file is read once, unlinked, and one frame goes to the gate"
    clear_handoff
    issue_good
    write_handoff good
    check "the good file is in place" handoff_present
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "good file: exactly one frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 1
    check "good file: the file is gone after the request" handoff_gone
    check "good file: the in-process temporary password is the file's third line" test "$(ipc_password_state "$password")" = same
}

case_replay() {
    say "== replay: a second request after consumption sends nothing"
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "replay: no second frame (SYN count $(syn_count))" test "$(syn_count)" = 0
}

case_concurrent() {
    say "== concurrent: two requests with one file give one frame"
    clear_handoff
    issue_good
    write_handoff good
    syn_watch_start
    trigger 2
    sleep "$OBSERVE_SECONDS"
    check "two requests, one file: one frame only (SYN count $(syn_count))" test "$(syn_count)" = 1
    check "two requests, one file: the file is gone" handoff_gone
}

attack_kept() {
    local variant="$1" target_before target_after
    clear_handoff
    issue_good
    write_handoff "$variant"
    if [[ "$variant" == symlink ]]; then
        target_before="$(vm device "stat -c %X $HANDOFF_DIR/ostyr-rd-target")"
    fi
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "$variant: no frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 0
    check "$variant: the name is left in place, not unlinked" handoff_present
    if [[ "$variant" == symlink ]]; then
        target_after="$(vm device "stat -c %X $HANDOFF_DIR/ostyr-rd-target")"
        check "symlink: the target was never read (access time $target_before then $target_after)" test "$target_before" = "$target_after"
    fi
    clear_handoff
}

attack_consumed() {
    local variant="$1"
    clear_handoff
    issue_good
    write_handoff "$variant"
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "$variant: no frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 0
    check "$variant: a file owned by the user is consumed (removed)" handoff_gone
    clear_handoff
}

case_attacks() {
    local variant
    say "== attacks: hostile files at the handoff name"
    for variant in $KEPT_VARIANTS; do
        attack_kept "$variant"
    done
    for variant in $GRAMMAR_VARIANTS; do
        attack_consumed "$variant"
    done
    clear_handoff
    issue_good
    write_handoff good
    syn_watch_start
    trigger 1
    sleep "$OBSERVE_SECONDS"
    check "after the FIFO and every refusal the next good file still goes through (SYN count $(syn_count))" test "$(syn_count)" = 1
}

case_symlink() { attack_kept symlink; }

case_owner() { attack_kept owner; }

case_session() {
    local accepted
    say "== session: a stock viewer, the real hbbs and hbbr behind the gate, a token-bearing device half"
    clear_handoff
    vm_script viewer "$CLIENT_RESTART"
    accepted="$(accepted_logins)"
    issue_good
    write_handoff good
    vm viewer "sudo env DISPLAY=:99 rustdesk --connect $device_id --password $password >/tmp/rd-conn.log 2>&1 </dev/null; sleep 5; true"
    check "the gate paired the stock viewer with the device half of this session (audit record with viewer_mode tokenless)" audit_has "relay.paired.*viewer_mode.*tokenless"
    check "the handoff file is gone" handoff_gone
    sleep "$OBSERVE_SECONDS"
    check "the viewer logged in with the file's password (accepted logins $accepted then $(accepted_logins))" test "$(accepted_logins)" -gt "$accepted"
    check "after the first accepted login the temporary password is no longer the file's" test "$(ipc_password_state "$password")" = different
    vm viewer "sudo pkill -x rustdesk || true; sudo systemctl restart rustdesk; true"
}

refused_login_lines() {
    vm device "sudo grep -r -h -c -F '$LOGIN_REFUSED_LOG' $DEVICE_LOGS 2>/dev/null | awk '{n += \$1} END {print n + 0}'"
}

accepted_logins() {
    vm device "sudo grep -r -h -c -F '$LOGIN_ACCEPTED_LOG' $DEVICE_LOGS 2>/dev/null | awk '{n += \$1} END {print n + 0}'"
}

login_attempt() {
    local kind="$1" which_password="$2" shown_password
    [[ "$kind" == connect ]] || sleep "$LOG_INTERVAL_SECONDS"
    clear_handoff
    vm_script viewer "$CLIENT_RESTART"
    issue_good
    write_handoff good
    shown_password="$password"
    [[ "$which_password" == right ]] || shown_password="$(random_hex)"
    vm viewer "sudo env DISPLAY=:99 rustdesk --$kind $device_id --password $shown_password >/tmp/rd-conn.log 2>&1 </dev/null; sleep $LOGIN_SETTLE_SECONDS; true"
    vm viewer "sudo pkill -x rustdesk || true; sudo systemctl restart rustdesk; true"
}

plain_relay_start() {
    vm relay "sudo systemctl stop ostyr-rd-gate; sudo systemctl stop $PLAIN_RELAY_UNIT 2>/dev/null; sudo systemctl reset-failed $PLAIN_RELAY_UNIT 2>/dev/null; \
        sudo systemd-run --unit=$PLAIN_RELAY_UNIT --uid=rustdesk --property=WorkingDirectory=/var/lib/rustdesk -p RuntimeMaxSec=7200 /opt/ostyr/rustdesk/hbbr -k _ -p $RELAY_PORT >/dev/null 2>&1; sleep 3; true"
}

plain_relay_stop() {
    vm relay "sudo systemctl stop $PLAIN_RELAY_UNIT 2>/dev/null; sudo systemctl restart ostyr-rd-gate; sleep 3; true"
}

case_login() {
    local kind refused accepted
    say "== login: only the default remote session proceeds; file transfer, camera and terminal are refused before the password check"
    say "the gate refuses these viewers itself (conn_type); it is replaced by a plain hbbr on $RELAY_PORT so that the endpoint's own refusal is what is measured"
    plain_relay_start
    refused="$(refused_login_lines)"
    accepted="$(accepted_logins)"
    login_attempt connect wrong
    check "control: a default session with the wrong password is refused by the password check, not by P8 (P8 lines $refused then $(refused_login_lines), accepted $accepted then $(accepted_logins))" \
        test "$(refused_login_lines)" = "$refused" -a "$(accepted_logins)" = "$accepted"
    for kind in $LOGIN_KINDS; do
        refused="$(refused_login_lines)"
        accepted="$(accepted_logins)"
        login_attempt "$kind" right
        check "$kind with the right password: refused with the fixed P8 line (count $refused then $(refused_login_lines))" test "$(refused_login_lines)" -gt "$refused"
        check "$kind with the right password: not accepted (accepted logins $accepted then $(accepted_logins))" test "$(accepted_logins)" = "$accepted"
        refused="$(refused_login_lines)"
        login_attempt "$kind" wrong
        check "$kind with a wrong password: still the P8 line, so the refusal comes before the password check (count $refused then $(refused_login_lines))" \
            test "$(refused_login_lines)" -gt "$refused"
    done
    refused="$(refused_login_lines)"
    accepted="$(accepted_logins)"
    login_attempt connect right
    check "positive control: the default remote session with the right password is accepted (accepted logins $accepted then $(accepted_logins))" test "$(accepted_logins)" -gt "$accepted"
    check "positive control: the default remote session adds no P8 line (count $refused then $(refused_login_lines))" test "$(refused_login_lines)" = "$refused"
    plain_relay_stop
}

count_rules() {
    cat <<RULES
table inet $COUNT_TABLE {
    chain out {
        type filter hook output priority 0; policy accept;
        socket cgroupv2 level 1 "$COUNT_SLICE" ip daddr $relay_address counter accept comment "relay"
        socket cgroupv2 level 1 "$COUNT_SLICE" meta l4proto { tcp, udp } th dport 53 counter accept comment "dns_53"
        socket cgroupv2 level 1 "$COUNT_SLICE" counter accept comment "other"
    }
}
RULES
}

count_value() {
    vm device "sudo nft list chain inet $COUNT_TABLE out" | awk -v name="$1" '
        { if (match($0, /packets [0-9]+/)) { packets = substr($0, RSTART + 8, RLENGTH - 8) }
          if (match($0, "comment \"" name "\"")) { print packets } }'
}

device_log_lines() {
    vm device "sudo grep -r -h -c -F '$1' $DEVICE_LOGS 2>/dev/null | awk '{n += \$1} END {print n + 0}'"
}

two_factor_options() {
    vm device "sudo python3 -I /tmp/rd-2fa-values.py | sudo tee -a /home/ubuntu/.config/rustdesk/RustDesk2.toml >/dev/null; sudo chown ubuntu /home/ubuntu/.config/rustdesk/RustDesk2.toml"
}

case_twofa() {
    local dns_before other_before relay_before reached_before
    say "== twofa: a correct password with 2fa and bot set sends nothing to Telegram (no DNS, no packet outside hbbs and the relay)"
    plain_relay_start
    copy_to device "$here/rd-2fa-values.py"
    vm device "sudo systemctl stop ostyr-rd-server; sudo systemctl start $COUNT_SLICE; sudo nft delete table inet $COUNT_TABLE 2>/dev/null; true"
    count_rules >"$work/count.nft"
    copy_to device "$work/count.nft"
    vm device "sudo nft -f /tmp/count.nft"
    write_device_config /home/ubuntu "$relay_key_text"
    two_factor_options
    start_server --uid=ubuntu "$COUNT_SLICE"
    start_fake_cm
    check "positive control: the registration traffic is counted ($(count_value relay) packets to the relay)" test "$(count_value relay)" -gt 0
    dns_before="$(count_value dns_53)"
    other_before="$(count_value other)"
    relay_before="$(count_value relay)"
    reached_before="$(device_log_lines "$TWOFA_REACHED_LOG")"
    login_attempt connect right
    check "the login ran against the relay (packets $relay_before then $(count_value relay))" test "$(count_value relay)" -gt "$relay_before"
    check "the 2fa path was reached with valid values: the fixed refusal is logged (lines $reached_before then $(device_log_lines "$TWOFA_REACHED_LOG"))" \
        test "$(device_log_lines "$TWOFA_REACHED_LOG")" -gt "$reached_before"
    check "no DNS query after the correct password (dns_53 $dns_before then $(count_value dns_53))" test "$(count_value dns_53)" = "$dns_before"
    check "no packet outside hbbs and the relay (other $other_before then $(count_value other))" test "$(count_value other)" = "$other_before"
    write_device_config /home/ubuntu "$relay_key_text"
    vm device "sudo systemctl stop ostyr-rd-server; sudo nft delete table inet $COUNT_TABLE 2>/dev/null; true"
    start_server --uid=ubuntu
    start_fake_cm
    plain_relay_stop
}

fake_output_done() { vm relay "sudo grep -q '^done' /tmp/fake-k.out"; }

registrations_after_burst() {
    vm relay "sudo awk '/^sent k/ {seen = 1; next} seen && /^udp recv fields \\[15\\]/ {n++} END {print n + 0}' /tmp/fake-k.out"
}

case_idkeep() {
    local id_before attempt
    say "== idkeep: 100 forged UUID_MISMATCH answers from the hbbs address change no id and trigger at most $MISMATCH_REGISTRATIONS_MAX registrations in the window"
    id_before="$(vm device "timeout 30 rustdesk --get-id")"
    copy_to relay "$here/fake-hbbs.py"
    vm relay "sudo systemctl stop rustdesk-hbbs; sudo rm -f /tmp/fake-k.out; \
        sudo -b timeout $FAKE_HBBS_SECONDS python3 -I /tmp/fake-hbbs.py serve k ${address[viewer]} $relay_address $device_address 100 >/tmp/fake-k.out 2>&1 </dev/null; sleep 2"
    start_server --uid=ubuntu
    for ((attempt = 0; attempt < FAKE_ATTEMPTS; attempt++)); do
        if fake_output_done; then break; fi
        sleep "$FAKE_DELAY_SECONDS"
    done
    check "the fake hbbs sent the 100 forged answers" vm relay "sudo grep -q '^sent k: 100 UUID_MISMATCH' /tmp/fake-k.out"
    check "the id is unchanged after the forged answers" test "$(vm device "timeout 30 rustdesk --get-id")" = "$id_before"
    check "at most $MISMATCH_REGISTRATIONS_MAX RegisterPk after the burst, not one per answer (count $(registrations_after_burst))" \
        test "$(registrations_after_burst)" -le "$MISMATCH_REGISTRATIONS_MAX"
    check "the fixed refusal line is logged ($(device_log_lines "$ID_KEPT_LOG") lines)" test "$(device_log_lines "$ID_KEPT_LOG")" -ge 1
    vm relay "sudo systemctl start rustdesk-hbbs; true"
}

case_rotate() {
    say "== rotate: an unused password is replaced after $UNUSED_PASSWORD_SECONDS s"
    clear_handoff
    issue_good
    write_handoff good
    trigger 1
    sleep "$ROTATION_MARGIN_SECONDS"
    check "installed: the temporary password is the file's" test "$(ipc_password_state "$password")" = same
    sleep "$((UNUSED_PASSWORD_SECONDS + ROTATION_MARGIN_SECONDS))"
    check "after $UNUSED_PASSWORD_SECONDS s unused: the temporary password was replaced" test "$(ipc_password_state "$password")" = different
}

case_newer() {
    local first_password first_at wait_seconds
    say "== newer: the first timer must not replace a newer installed password"
    clear_handoff
    issue_good
    first_password="$password"
    write_handoff good
    trigger 1
    first_at="$(date +%s)"
    sleep "$NEWER_GAP_SECONDS"
    issue_good
    write_handoff good
    trigger 1
    check "second install: the temporary password is the second file's" test "$(ipc_password_state "$password")" = same
    wait_seconds=$((first_at + UNUSED_PASSWORD_SECONDS + NEWER_CHECK_OFFSET_SECONDS - $(date +%s)))
    sleep "$((wait_seconds > 0 ? wait_seconds : 0))"
    check "after the first timer fired and before the second: the newer password is kept" test "$(ipc_password_state "$password")" = same
    check "the first password is not installed" test "$(ipc_password_state "$first_password")" = different
    sleep "$((UNUSED_PASSWORD_SECONDS + ROTATION_MARGIN_SECONDS))"
    check "after the second timer: the newer password was replaced" test "$(ipc_password_state "$password")" = different
}

case_flood() {
    local before after
    say "== flood: $FLOOD_COUNT no-file requests give one log line per interval"
    clear_handoff
    sleep "$LOG_INTERVAL_SECONDS"
    before="$(no_handoff_lines)"
    syn_watch_start
    trigger "$FLOOD_COUNT"
    sleep "$OBSERVE_SECONDS"
    after="$(no_handoff_lines)"
    check "flood: no frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 0
    check "flood: $FLOOD_COUNT requests added exactly one log line ($before then $after)" test "$((after - before))" = 1
}

secret_count() {
    printf '%s\n' "${secrets[@]}" | vm_stdin device "{ sudo grep -r -h -c -F -f /dev/stdin $DEVICE_LOGS 2>/dev/null | awk '{n += \$1} END {print n + 0}'; } "
}

case_secrets() {
    local logs journal proc pid uuids
    say "== secrets: no token, password or session id in any device log, the journal or the process"
    check "positive control: the same grep finds a known fixed line" test "$(no_handoff_lines)" -ge 1
    logs="$(printf '%s\n' "${secrets[@]}" | vm_stdin device "sudo grep -r -h -F -f /dev/stdin $DEVICE_LOGS 2>/dev/null | wc -l")"
    journal="$(printf '%s\n' "${secrets[@]}" | vm_stdin device "sudo journalctl --no-pager 2>/dev/null | grep -F -f /dev/stdin | wc -l")"
    pid="$(vm device "systemctl show -p MainPID --value ostyr-rd-server")"
    proc="$(printf '%s\n' "${secrets[@]}" | vm_stdin device "sudo cat /proc/$pid/cmdline /proc/$pid/environ | tr '\\0' '\\n' | grep -c -F -f /dev/stdin || true")"
    uuids="$(vm device "{ sudo grep -r -h -o -E '$UUID_REGEX' $DEVICE_LOGS 2>/dev/null; sudo journalctl -u ostyr-rd-server -u ostyr-fake-cm --no-pager 2>/dev/null | grep -o -E '$UUID_REGEX'; } | wc -l")"
    say "counts over ${#secrets[@]} secrets: logs $logs, journal $journal, cmdline and environ $proc, uuid-shaped text $uuids"
    check "no secret in the device logs" test "$logs" = 0
    check "no secret in the journal" test "$journal" = 0
    check "no secret in /proc/<pid>/cmdline or environ of --server" test "$proc" = 0
    check "no uuid-shaped text in the device logs or the journal" test "$uuids" = 0
}

case_root() {
    local root_id
    say "== root: a --server running as root gets no handoff"
    clear_handoff
    write_device_config /root "$relay_key_text"
    vm device "sudo mkdir -p /run/user/0 && sudo chmod 700 /run/user/0"
    start_server --uid=root
    root_id="$(vm device "sudo -H timeout 30 rustdesk --get-id")"
    issue_good
    printf '%s\n%s\n%s\n' "$session" "$token" "$password" | vm_stdin device "sudo python3 -I /tmp/rd-handoff-write.py good /run/user/0 0"
    syn_watch_start
    vm viewer "python3 -I /tmp/fake-hbbs.py punch-flood $relay_address $root_id '$relay_key_text' 1 >/dev/null"
    sleep "$OBSERVE_SECONDS"
    check "root server: no frame reached the gate (SYN count $(syn_count))" test "$(syn_count)" = 0
    check "root server: the root-owned file is left in place" vm device "sudo test -e /run/user/0/ostyr-rd-handoff"
    vm device "sudo rm -f /run/user/0/ostyr-rd-handoff; sudo systemctl stop ostyr-rd-server; true"
    start_server --uid=ubuntu
    start_fake_cm
}

case_stock() {
    say "== stock: an endpoint without the patch is refused by the gate as bad_peer"
    vm device "sudo systemctl stop ostyr-rd-server; sudo install -m 755 /usr/share/rustdesk/rustdesk.stock /usr/share/rustdesk/rustdesk"
    start_server --uid=ubuntu
    trigger 1
    check "the gate audit names the stock device half as bad_peer" audit_has "bad_peer"
    check "positive control: the stock endpoint logs the uuid text the patched one does not" test "$(vm device "sudo grep -r -h -o -E '$UUID_REGEX' $DEVICE_LOGS 2>/dev/null | wc -l")" -ge 1
    install_binary
    start_server --uid=ubuntu
}

say "== net-handoff: binary $binary_digest, cases: $cases"
setup_all
for case_name in $cases; do
    case "$case_name" in
    nofile) case_nofile ;;
    consume) case_consume ;;
    session) case_session ;;
    replay) case_replay ;;
    concurrent) case_concurrent ;;
    attacks) case_attacks ;;
    symlink) case_symlink ;;
    owner) case_owner ;;
    rotate) case_rotate ;;
    newer) case_newer ;;
    flood) case_flood ;;
    secrets) case_secrets ;;
    root) case_root ;;
    stock) case_stock ;;
    login) case_login ;;
    twofa) case_twofa ;;
    idkeep) case_idkeep ;;
    *) die "unknown case $case_name" ;;
    esac
done
vm device "sudo systemctl stop ostyr-rd-server ostyr-fake-cm 2>/dev/null; true"
((failures == 0)) || die "$failures check(s) failed"
say "net-handoff: all checks passed"
