#!/usr/bin/env bash
# Usage: lab/tests/rd-ipc-measure.sh <task-id> <phase ...>      (host side, on a booted rustdesk-measure lab whose device runs the pinned endpoint)
# RD3BS2e0: measures the local IPC surface of the pinned RustDesk endpoint on the `device` VM (GNOME autologin of ubuntu uid 1000, second uid 1001, nobody;
# set up by `rd-linux-consent-probe.sh <task> setup restore q4` with RD_ENDPOINT_BINARY). Phases: m0 (source text, needs RD_BUILD_TASK, the rd-build lab),
# m1 (sockets and peer checks), m2 (config reaching root and the next user), m3 (push by a second server and by the LD_PRELOAD shim), m4 (squatted socket
# directory), m5 (cm-less session), m6 (tray). Every output line is a fact; none is a pass or fail. Replies of the IPC are never printed (key pair,
# password hash): only tags, lengths and key names. Every ssh runs under `timeout`, every wait is a capped poll.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly SSH_ATTEMPTS=3
readonly SSH_FAILED=255
readonly POLL_DELAY_SECONDS=3
readonly POLL_ATTEMPTS=40
readonly ACTIVE_UID=1000
readonly SECOND_UID=1001
readonly WORK_DIR=/tmp/rdm
readonly HANDOFF_DIR=/run/user/1000
readonly SERVICE_SOCKET=/tmp/RustDesk-service/ipc_service
readonly SYNC_NONE='{"t":"SyncConfig","c":null}'
readonly SQUAT_WATCH_SECONDS=60
readonly SESSION_SETTLE_SECONDS=14
readonly AUTHORIZED_BYTES=2000
readonly RELAY_PORT=21117
readonly REGISTRATION_SECONDS=15
readonly CONNECT_ATTEMPTS=3
readonly IDLE_ATTEMPTS=5

task_id="${1:?usage: rd-ipc-measure.sh <task-id> <phase ...>}"
shift
phases="${*:?no phase}"
lab_state="$(state_dir "$task_id")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
handoff_password=""
expect_session=yes

say() { printf '%s\n' "$*"; }

read_vm() { awk -v name="$1" '$1 == name {print $3}' "$lab_state/vms.txt"; }

vm_on() {
    local name="$1" attempt status=0
    shift
    for ((attempt = 0; attempt < SSH_ATTEMPTS; attempt++)); do
        status=0
        timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$(read_vm "$name")" "$@" || status=$?
        [[ "$status" == "$SSH_FAILED" ]] || break
        say "  ssh to $name failed (255), attempt $((attempt + 1))" >&2
        sleep "$POLL_DELAY_SECONDS"
    done
    return "$status"
}

vm() { vm_on device "$@"; }

vm_script() { printf '%s\n' "$1" | timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$(read_vm device)" bash -s; }

as_uid() {
    local who="$1"
    shift
    vm "sudo -u '$who' $*"
}

install_tools() {
    local address
    address="$(read_vm device)"
    gcc -Wall -Wextra -Werror -shared -fPIC -o "$REPO_DIR/target/rd-service-push.so" "$here/rd-service-push.c"
    vm "sudo install -d -m 755 $WORK_DIR"
    timeout "$SSH_TIMEOUT" scp -q "${ssh_options[@]}" "$here/rd-ipc-frame.py" "$here/rd-fake-cm.py" "$here/../../deploy/rd-endpoint/tests/rd-handoff-write.py" "$REPO_DIR/target/rd-service-push.so" "ubuntu@$address:/tmp/"
    vm "sudo install -m 755 /tmp/rd-ipc-frame.py /tmp/rd-fake-cm.py /tmp/rd-handoff-write.py /tmp/rd-service-push.so $WORK_DIR/"
}

frame() {
    local who="$1" socket="$2"
    shift 2
    as_uid "$who" "python3 -I $WORK_DIR/rd-ipc-frame.py '$socket' 3 $*" 2>&1 | sed "s/^/    /"
}

server_pids() { vm 'for p in $(pgrep -x rustdesk); do printf "%s uid=%s %s\n" "$p" "$(stat -c %u /proc/$p)" "$(tr "\0" " " </proc/$p/cmdline)"; done'; }

root_log_lines() {
    vm "sudo find /root/.local/share/logs -name '*.log' -exec cat {} + 2>/dev/null | grep -c -E '$1' || true"
}

random_hex() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

write_handoff() {
    local session token
    session="$(random_hex)"
    token="$(head -c 24 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=')"
    handoff_password="$(random_hex)"
    printf '%s\n%s\n%s\n' "$session" "$token" "$handoff_password" |
        timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$(read_vm device)" "sudo rm -f $HANDOFF_DIR/ostyr-rd-handoff; sudo python3 -I $WORK_DIR/rd-handoff-write.py good $HANDOFF_DIR $ACTIVE_UID"
}

device_connections() { vm "ss -H -tn state established 'dport = :$RELAY_PORT' | wc -l"; }

wait_idle() {
    local attempt
    for ((attempt = 0; attempt < IDLE_ATTEMPTS; attempt++)); do
        [[ "$(device_connections)" == 0 ]] && return 0
        sleep "$POLL_DELAY_SECONDS"
    done
    say "  the device still holds a relay connection after $((IDLE_ATTEMPTS * POLL_DELAY_SECONDS)) s"
}

server_running() { server_pids | grep -q "uid=$ACTIVE_UID .*--server"; }

connect_viewer() {
    local password="$1" attempt
    for ((attempt = 0; attempt < POLL_ATTEMPTS; attempt++)); do
        server_running && break
        sleep "$POLL_DELAY_SECONDS"
    done
    sleep "$REGISTRATION_SECONDS"
    for ((attempt = 0; attempt < CONNECT_ATTEMPTS; attempt++)); do
        wait_idle
        write_handoff
        [[ "$password" == right ]] && password="$handoff_password"
        vm_on viewer "sudo pkill -x rustdesk; sleep 2; sudo rm -rf /root/.config/rustdesk/peers; sudo systemctl restart rustdesk; sleep 3; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep 6; \\
            sudo -b env DISPLAY=:99 rustdesk --connect '$(vm 'rustdesk --get-id')' --password '$password' >/tmp/rd-conn.log 2>&1 </dev/null; true"
        sleep "$SESSION_SETTLE_SECONDS"
        [[ "$(relay_sent_bytes)" -gt "$AUTHORIZED_BYTES" ]] && break
        [[ "$expect_session" == yes ]] || break
    done
}

relay_sent_bytes() { vm "ss -H -tin state established 'dport = :$RELAY_PORT' | grep -o 'bytes_sent:[0-9]*' | cut -d: -f2 | sort -n | tail -n 1" || true; }

phase_m0() {
    local build_task="${RD_BUILD_TASK:-${task_id}B}" state address
    state="$(state_dir "$build_task")"
    address="$(awk '$1 == "build" {print $3}' "$state/vms.txt")"
    say "== m0: hbb_common ipc_path text at the pinned gitlink (build VM $build_task)"
    timeout "$SSH_TIMEOUT" ssh -n -i "$state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "ubuntu@$address" \
        'cd ~/rustdesk/libs/hbb_common && git rev-parse HEAD && sed -n 125,145p src/config.rs && sed -n 981,1030p src/config.rs'
}

phase_m1() {
    local who
    if [[ -n "${RD_SESSION:-}" ]]; then
        connect_viewer right
        say "== m1 during a session: relay bytes sent by the device $(relay_sent_bytes)"
    fi
    say "== m1: sockets ${RD_SESSION:+during a session}${RD_SESSION:+}$([[ -n "${RD_SESSION:-}" ]] || echo at rest) ($(server_pids | wc -l) rustdesk processes)"
    server_pids | sed 's/^/  proc: /'
    vm 'sudo ss -H -xlpn | grep RustDesk | sed -E "s/ +/ /g"'
    vm "sudo find /tmp -maxdepth 2 -path '/tmp/RustDesk-*' -printf '%m %u %p\\n' | sort -k3"
    say "== m1: connect plus one SyncConfig(None) frame, per uid, per socket"
    for socket in /tmp/RustDesk-service/ipc_service /tmp/RustDesk-$ACTIVE_UID/ipc /tmp/RustDesk-$ACTIVE_UID/ipc_cm /tmp/RustDesk-0/ipc; do
        for who in root "#$ACTIVE_UID" "#$SECOND_UID" nobody; do
            say "  uid $who -> $socket"
            frame "$who" "$socket" "'$SYNC_NONE'"
        done
    done
    say "  root service log: lines 'Rejected unauthorized' $(root_log_lines 'Rejected unauthorized'), of which executable mismatch $(root_log_lines 'executable mismatch'), uid refusals $(root_log_lines 'peer_uid=Some')"
}

toml_line() { vm "sudo grep -h -E '^($2)' $1 2>/dev/null | sed -E 's/^(key_pair|password|salt|enc_id|keys_confirmed)( *=).*/\1\2 <hidden>/'" || true; }

enc_id_digest() { vm "sudo grep -h '^enc_id' $1 | sha256sum | cut -c1-12"; }

id_over_ipc() { frame "#$1" "/tmp/RustDesk-$1/ipc" "'{\"t\":\"Config\",\"c\":[\"id\",null]}'" | grep 'reply'; }

wait_for_text() {
    local description="$1" attempt
    shift
    for ((attempt = 0; attempt < POLL_ATTEMPTS; attempt++)); do
        if "$@"; then
            say "  $description: after $((attempt * POLL_DELAY_SECONDS)) s"
            return 0
        fi
        sleep "$POLL_DELAY_SECONDS"
    done
    say "  $description: not reached in $((POLL_ATTEMPTS * POLL_DELAY_SECONDS)) s"
}

root_has_marker() { vm "sudo cat /root/.config/rustdesk/RustDesk2.toml /root/.config/rustdesk/RustDesk.toml" | grep -q -F -- "$1"; }

user_has_marker() { vm "sudo cat /home/$1/.config/rustdesk/RustDesk2.toml /home/$1/.config/rustdesk/RustDesk.toml" | grep -q -F -- "$2"; }

phase_m2() {
    local marker="m2-marker-$$" new_id="m2id$((RANDOM + 100000))"
    say "== m2: as uid $ACTIVE_UID, set the option $marker over its own cli (Options over /tmp/RustDesk-$ACTIVE_UID/ipc) and the id $new_id (Config over the same socket)"
    say "  id of the user server before: $(id_over_ipc $ACTIVE_UID); digest of the enc_id line: root $(enc_id_digest /root/.config/rustdesk/RustDesk.toml), ubuntu $(enc_id_digest /home/ubuntu/.config/rustdesk/RustDesk.toml)"
    as_uid "#$ACTIVE_UID" "/usr/bin/rustdesk --option ostyr-m2 $marker" 2>&1 | sed 's/^/  cli as the user: /' || true
    frame "#$ACTIVE_UID" /tmp/RustDesk-$ACTIVE_UID/ipc "'@option:ostyr-m2=$marker'"
    frame "#$ACTIVE_UID" /tmp/RustDesk-$ACTIVE_UID/ipc "'{\"t\":\"Config\",\"c\":[\"id\",\"$new_id\"]}'"
    wait_for_text "the marker is in root's toml" root_has_marker "$marker"
    say "  root RustDesk2.toml: $(toml_line /root/.config/rustdesk/RustDesk2.toml 'ostyr-m2')"
    sleep "$POLL_DELAY_SECONDS"
    say "  id of the user server after: $(id_over_ipc $ACTIVE_UID); digest of the enc_id line: root $(enc_id_digest /root/.config/rustdesk/RustDesk.toml), ubuntu $(enc_id_digest /home/ubuntu/.config/rustdesk/RustDesk.toml)"
    printf '%s %s\n' "$marker" "$new_id" >"$lab_state/m2-values"
}

phase_m2b() {
    local marker new_id
    read -r marker new_id <"$lab_state/m2-values"
    say "== m2b: after the fast user switch, uid $SECOND_UID's --server (marker $marker, id $new_id)"
    server_pids | sed 's/^/  proc: /'
    wait_for_text "the marker is in second's toml" user_has_marker second "$marker"
    say "  second RustDesk2.toml: $(toml_line /home/second/.config/rustdesk/RustDesk2.toml 'ostyr-m2')"
    say "  second enc_id digest: $(enc_id_digest /home/second/.config/rustdesk/RustDesk.toml), root $(enc_id_digest /root/.config/rustdesk/RustDesk.toml)"
    say "  id of the second user server: $(id_over_ipc $SECOND_UID)"
    say "  hbbs lines naming that id (relay VM):"
    vm_on relay "sudo journalctl -u rustdesk-hbbs --no-pager 2>/dev/null | grep -- '$new_id' | tail -n 3 | cut -c1-200 | sed 's/^/    /'" || true
}

phase_m3() {
    say "== m3a: a second --server of uid $ACTIVE_UID with a crafted HOME (exe path of the real binary)"
    vm "sudo rm -rf $WORK_DIR/home3; sudo install -d -m 700 -o $ACTIVE_UID -g $ACTIVE_UID $WORK_DIR/home3 $WORK_DIR/home3/.config $WORK_DIR/home3/.config/rustdesk"
    vm "printf '[options]\nostyr-measure-marker = \"m3a\"\n' | sudo -u '#$ACTIVE_UID' tee $WORK_DIR/home3/.config/rustdesk/RustDesk2.toml >/dev/null"
    as_uid "#$ACTIVE_UID" "env HOME=$WORK_DIR/home3 DISPLAY=:0 XAUTHORITY=/run/user/$ACTIVE_UID/gdm/Xauthority timeout 20 /usr/share/rustdesk/rustdesk --server; echo exit=\$?" 2>&1 | tail -n 2 | sed 's/^/  second server: /'
    vm "sudo find $WORK_DIR/home3 -name '*.log' -exec cat {} + 2>/dev/null | cut -c1-200 | tail -n 6 | sed 's/^/  its log: /'"
    say "  root marker lines after: $(vm "sudo grep -c 'm3a' /root/.config/rustdesk/RustDesk2.toml || true")"
    say "== m3b: the shim (LD_PRELOAD of the endpoint binary, mode marker) as uid $ACTIVE_UID against $SERVICE_SOCKET"
    as_uid "#$ACTIVE_UID" "env RD_PUSH_SOCKET=$SERVICE_SOCKET RD_PUSH_MODE=marker LD_PRELOAD=$WORK_DIR/rd-service-push.so /usr/share/rustdesk/rustdesk --version" 2>&1 | sed 's/^/  /'
    say "  root RustDesk2.toml marker: $(toml_line /root/.config/rustdesk/RustDesk2.toml 'ostyr-measure-marker')"
    say "== m3c: the shim, mode big (one megabyte option value)"
    as_uid "#$ACTIVE_UID" "env RD_PUSH_SOCKET=$SERVICE_SOCKET RD_PUSH_MODE=big LD_PRELOAD=$WORK_DIR/rd-service-push.so /usr/share/rustdesk/rustdesk --version" 2>&1 | sed 's/^/  /'
    say "  size of root RustDesk2.toml: $(vm 'sudo stat -c %s /root/.config/rustdesk/RustDesk2.toml'), marker lines: $(vm "sudo grep -c 'ostyr-measure-marker' /root/.config/rustdesk/RustDesk2.toml || true"), longest line: $(vm "sudo awk '{ if (length(\$0) > n) n = length(\$0) } END { print n }' /root/.config/rustdesk/RustDesk2.toml")"
    say "  root service log lines naming the sync: $(root_log_lines 'sync')"
    say "  rustdesk processes: $(server_pids | wc -l)"
}

phase_clean() {
    local squat="/tmp/RustDesk-$ACTIVE_UID"
    say "== clean: remove a squatted $squat, the measurement options of every configuration file, and restart the service"
    vm "sudo systemctl stop rustdesk; sudo pkill -x rustdesk; sudo pkill -x python3; sleep 2; sudo umount -l $squat/cliprdr-server 2>/dev/null; true"
    vm "if sudo test -L $squat || test \"\$(sudo stat -c %u $squat 2>/dev/null)\" = $SECOND_UID; then sudo rm -rf $squat /tmp/rdm-victim; fi; true"
    vm "for f in /root /home/ubuntu /home/second; do sudo sed -i '/^ostyr-m/d' \$f/.config/rustdesk/RustDesk2.toml 2>/dev/null; done; sudo systemctl start rustdesk; sleep 10; sudo stat -c '%s %n' /root/.config/rustdesk/RustDesk2.toml"
}

count_since() {
    vm "sudo find /home/ubuntu/.local/share/logs -name '*.log' -exec cat {} + | awk -v since='$1' 'substr(\$0, 2, 19) >= since' | grep -c -- '$2' || true"
}

phase_m4() {
    local mode="${RD_M4_MODE:-dir}" distinct since
    say "== m4 ($mode): uid $SECOND_UID creates /tmp/RustDesk-$ACTIVE_UID before uid $ACTIVE_UID logs in"
    vm "sudo sed -i 's/^AutomaticLoginEnable=.*/AutomaticLoginEnable=false/' /etc/gdm3/custom.conf; sudo systemctl restart gdm3; sleep 8; sudo systemctl stop rustdesk; sudo pkill -x rustdesk; sleep 2; sudo umount -l /tmp/RustDesk-$ACTIVE_UID/cliprdr-server 2>/dev/null; sudo rm -rf /tmp/RustDesk-$ACTIVE_UID; true"
    if [[ "$mode" == symlink ]]; then
        as_uid "#$SECOND_UID" "mkdir -p /tmp/rdm-victim"
        as_uid "#$SECOND_UID" "ln -s /tmp/rdm-victim /tmp/RustDesk-$ACTIVE_UID"
    else
        as_uid "#$SECOND_UID" "install -d -m 777 /tmp/RustDesk-$ACTIVE_UID"
    fi
    vm "sudo stat -c '%a %U %F %n' /tmp/RustDesk-$ACTIVE_UID"
    as_uid "#$SECOND_UID" "setsid -f timeout 900 python3 -I $WORK_DIR/rd-fake-cm.py /tmp/RustDesk-$ACTIVE_UID/ipc /tmp/rdm-m4-fake.log >/dev/null 2>&1 </dev/null"
    vm "sudo systemctl start rustdesk; sudo sed -i 's/^AutomaticLoginEnable=.*/AutomaticLoginEnable=true/' /etc/gdm3/custom.conf; sudo systemctl restart gdm3"
    sleep "$SESSION_SETTLE_SECONDS"
    since="$(vm "date -u +'%Y-%m-%d %H:%M:%S'")"
    distinct="$(vm "for i in \$(seq 1 $((SQUAT_WATCH_SECONDS / 2))); do for p in \$(pgrep -u $ACTIVE_UID -x rustdesk); do tr '\\0' ' ' </proc/\$p/cmdline | grep -q -- '--server' && echo \$p; done; sleep 2; done | sort -u | wc -l")"
    say "  distinct --server pids of uid $ACTIVE_UID seen over $SQUAT_WATCH_SECONDS s (polled every 2 s): $distinct"
    say "  uid $ACTIVE_UID server logs since $since: 'start --server' lines $(count_since "$since" 'start --server'), 'unsafe ipc parent owner' lines $(count_since "$since" 'unsafe ipc parent owner'), 'failed to open ipc parent dir' lines $(count_since "$since" 'failed to open ipc parent dir')"
    vm "sudo find /home/ubuntu/.local/share/logs -name '*.log' -exec cat {} + | grep -i 'ipc' | cut -c1-210 | tail -n 4 | sed 's/^/    log: /'"
    say "  directory now: $(vm "sudo stat -c '%a %U %F' /tmp/RustDesk-$ACTIVE_UID")"
    say "  as root: rustdesk --option ostyr-m4 x, then the planted listener's log"
    vm "sudo /usr/bin/rustdesk --option ostyr-m4 x 2>&1 | head -3; sudo cat /tmp/rdm-m4-fake.log"
}

phase_m5() {
    local server_pid
    say "== m5: strace -f -e trace=execve,connect on the user --server during a session"
    vm 'command -v strace >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace >/dev/null; command -v strace'
    server_pid="$(vm "pgrep -u $ACTIVE_UID -f -- '--server' | head -n 1")"
    say "  server pid $server_pid"
    vm "sudo rm -f /tmp/rdm-strace.txt; sudo setsid -f timeout 120 strace -f -p $server_pid -e trace=execve,connect -o /tmp/rdm-strace.txt >/dev/null 2>&1; sleep 2; true"
    connect_viewer right
    say "  --cm execs: $(vm "sudo grep -c 'execve.*--cm' /tmp/rdm-strace.txt || true"), connects to ipc_cm: $(vm "sudo grep -c 'connect.*ipc_cm' /tmp/rdm-strace.txt || true"), of which succeeded: $(vm "sudo grep -c 'connect.*ipc_cm.*= 0' /tmp/rdm-strace.txt || true")"
    vm "sudo grep -E 'execve|connect' /tmp/rdm-strace.txt | grep -E 'ipc_cm|--cm' | sed -E 's/0x[0-9a-f]+/0x../g' | cut -c1-160 | sort | uniq -c | head -12"
}

try_login() {
    local label="$1" password="$2"
    expect_session=no
    [[ "$password" == right ]] && expect_session=yes
    connect_viewer "$password"
    say "  $label: bytes the device sent on its relay connection: $(relay_sent_bytes) (a session is above $AUTHORIZED_BYTES)"
    vm "cat /tmp/rdm-cm.log 2>/dev/null || true"
}

phase_m5c() {
    say "== m5c: control, no fake cm (the real --cm path), same oracle"
    vm "sudo rm -f /tmp/rdm-cm.log; sudo pkill -u $ACTIVE_UID -x python3; true"
    try_login "right password" right
    try_login "empty password" ""
    try_login "wrong password" "wrong-password-m5"
    try_login "right password again" right
}

phase_m5a() {
    say "== m5a: a fake cm (mode authorize) as uid $ACTIVE_UID holds ipc_cm before --server starts"
    vm "sudo systemctl stop rustdesk; sudo pkill -x rustdesk; sudo pkill -u $ACTIVE_UID -x python3; sleep 2; sudo rm -f /tmp/RustDesk-$ACTIVE_UID/ipc_cm; true"
    as_uid "#$ACTIVE_UID" "install -d -m 700 /tmp/RustDesk-$ACTIVE_UID"
    as_uid "#$ACTIVE_UID" "setsid -f timeout 900 python3 -I $WORK_DIR/rd-fake-cm.py /tmp/RustDesk-$ACTIVE_UID/ipc_cm /tmp/rdm-cm.log authorize >/dev/null 2>&1 </dev/null"
    vm "sudo systemctl start rustdesk; sleep 12; true"
    server_pids | sed 's/^/  proc: /'
    try_login "empty password" ""
    try_login "wrong password" "wrong-password-m5"
    try_login "right password" right
}

phase_m6() {
    say "== m6: process list and X clients during a session"
    connect_viewer right
    say "  relay bytes sent by the device: $(relay_sent_bytes) (a session is above $AUTHORIZED_BYTES)"
    server_pids | sed 's/^/  proc: /'
    vm "sudo -u ubuntu env DISPLAY=:0 XAUTHORITY=/run/user/$ACTIVE_UID/gdm/Xauthority xlsclients 2>&1 | head -20 | sed 's/^/  xclient: /'"
    vm "sudo -u ubuntu env DISPLAY=:0 XAUTHORITY=/run/user/$ACTIVE_UID/gdm/Xauthority xwininfo -root -tree | grep -i rustdesk | cut -c1-120 | sed 's/^/  window: /' || true"
}

for phase in $phases; do
    install_tools
    case "$phase" in
    m0 | m1 | m2 | m2b | m3 | clean | m4 | m5 | m5c | m5a | m6) "phase_$phase" ;;
    *) die "unknown phase $phase" ;;
    esac
done
