#!/usr/bin/env bash
# Usage: lab/tests/rd-linux-indicator.sh <task-id> [phase ...]       (host side, on a booted rustdesk-measure lab after rd-linux-session-signals.sh prep; the agent-linux example `desktop_watch` built for x86_64-unknown-linux-musl)
# RD5L live proof: the session watch of agent-linux (desktop_indicator.rs) against the real endpoint on the `device` VM. Phases: setup (endpoint unit `ostyr-rd-endpoint.service` running the stock binary through a bind
# mount at /opt/ostyr/rd-endpoint, as the production consts name them), normal (viewer closes), drop (viewer network drops without FIN), deadline (session held past max_seconds, then closed), forged (a process of another
# user holding its own socket to the relay port never starts the session). Each case prints the Notify calls the user's session bus received (title and body) and the watch's audit lines. Every FAIL makes the exit non-zero.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly SETTLE_SECONDS=14
readonly WATCH_WAIT_ATTEMPTS=60
readonly WATCH_POLL_SECONDS=5
readonly DEFAULT_PHASES="setup normal drop deadline forged"
readonly DEVICE_USER_NAME=ubuntu
readonly DEVICE_UID=1000
readonly NORMAL_MAX_SECONDS=600
readonly DEADLINE_MAX_SECONDS=60
readonly DEADLINE_HOLD_SECONDS=75
readonly FORGED_WAIT_SECONDS=8
readonly EXAMPLE="$REPO_DIR/target/x86_64-unknown-linux-musl/debug/examples/desktop_watch"
readonly BUS="DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$DEVICE_UID/bus"

task_id="${1:?usage: rd-linux-indicator.sh <task-id> [phase ...]}"
shift
phases="${*:-$DEFAULT_PHASES}"
lab_state="$(state_dir "$task_id")"
failures=0
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

say() { printf '%s\n' "$*"; }

read_vm() { awk -v name="$1" '$1 == name {print $3}' "$lab_state/vms.txt"; }

vm_on() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$(read_vm "$name")" "$@"
}

vm() { vm_on device "$@"; }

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

relay_connection_count() { vm "sudo ss -H -tn state established 'dport = :21117' | grep -c . || true"; }

restart_viewer() {
    vm_on viewer 'sudo iptables -F OUTPUT 2>/dev/null; sudo iptables -F INPUT 2>/dev/null; sudo pkill -x rustdesk; sleep 2; sudo systemctl restart rustdesk; sleep 3; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep 8; true'
}

connect_viewer() {
    local password
    password="$(cat "$lab_state/rd-probe-password")"
    vm_on viewer "sudo -b env DISPLAY=:99 rustdesk --connect $(vm 'rustdesk --get-id') --password $password >/tmp/rd-conn.log 2>&1 </dev/null"
}

start_watch() {
    local label="$1" max_seconds="$2"
    vm "sudo install -d -m 755 /var/lib/rd-watch; sudo rm -f /tmp/rd-notify-$label.log /var/lib/rd-watch/$label.audit /tmp/rd-watch-$label.out"
    vm "sudo -b timeout 900 sudo -u $DEVICE_USER_NAME env $BUS dbus-monitor \"interface='org.freedesktop.Notifications',member='Notify'\" >/tmp/rd-notify-$label.log 2>&1 </dev/null"
    vm "sudo -b timeout 900 /tmp/desktop_watch $DEVICE_UID lab-$label $max_seconds /var/lib/rd-watch/$label.audit >/tmp/rd-watch-$label.out 2>&1 </dev/null"
}

wait_watch_end() {
    local attempt
    for ((attempt = 0; attempt < WATCH_WAIT_ATTEMPTS; attempt++)); do
        [[ "$(vm 'pgrep -c -x desktop_watch || true')" == 0 ]] && return 0
        sleep "$WATCH_POLL_SECONDS"
    done
    return 1
}

show_case() {
    local label="$1"
    say "  Notify calls on the user's session bus (title, body):"
    vm "sudo grep -E 'member=Notify|^   string \"(A remote|The remote)' /tmp/rd-notify-$label.log | cut -c1-150" | sed 's/^/    /'
    say "  watch audit records (action, result):"
    vm "sudo grep -o '\"action\":\"[^\"]*\"\\|\"result\":\"[^\"]*\"' /var/lib/rd-watch/$label.audit | paste -sd' '" | sed 's/^/    /' || true
    say "  watch output:"
    vm "sudo cat /tmp/rd-watch-$label.out" | cut -c1-200 | sed 's/^/    /'
    vm 'sudo pkill dbus-monitor; true'
}

notice_count() { vm "sudo grep -E '^   string \"(A remote|The remote)' /tmp/rd-notify-$1.log | sort -u | wc -l"; }

has_notice() { vm "sudo grep -q -F -e '$2' /tmp/rd-notify-$1.log"; }

lacks_notice() { ! has_notice "$@"; }

phase_setup() {
    say "== setup: ostyr-rd-endpoint.service on the stock binary (bind mount at /opt/ostyr/rd-endpoint), rustdesk.service stopped"
    scp "${ssh_options[@]}" "$EXAMPLE" "ubuntu@$(read_vm device):/tmp/desktop_watch"
    vm 'sudo systemctl stop rustdesk; sudo pkill -x rustdesk; sudo mkdir -p /opt/ostyr/rd-endpoint; mountpoint -q /opt/ostyr/rd-endpoint || sudo mount --bind /usr/share/rustdesk /opt/ostyr/rd-endpoint; chmod +x /tmp/desktop_watch; true'
    vm "printf '[Unit]\nDescription=lab endpoint\nAfter=systemd-user-sessions.service\n[Service]\nExecStart=/opt/ostyr/rd-endpoint/rustdesk --service\nKillMode=control-group\nRestart=always\nUser=root\nLimitNOFILE=100000\n' | sudo tee /etc/systemd/system/ostyr-rd-endpoint.service >/dev/null; sudo systemctl daemon-reload; sudo systemctl restart ostyr-rd-endpoint; sleep 15"
    check "the user's --server runs in the unit's cgroup from the const path" vm "sudo grep -l -x '0::/system.slice/ostyr-rd-endpoint.service' /proc/*/cgroup | head -3 | grep -q ."
}

phase_normal() {
    say "== normal: the viewer closes"
    restart_viewer
    start_watch normal "$NORMAL_MAX_SECONDS"
    sleep 2
    connect_viewer
    sleep "$SETTLE_SECONDS"
    check "a relay connection is up" test "$(relay_connection_count)" -ge 1
    check "the start notice was shown" has_notice normal "is active on this screen"
    vm_on viewer 'sudo pkill -x rustdesk; true'
    wait_watch_end || say "  watch still running"
    show_case normal
    check "the end notice was shown" has_notice normal "has ended"
    check "one start and one end notice, nothing else of the session" test "$(notice_count normal)" = 2
}

phase_drop() {
    local relay_address
    say "== drop: the viewer's network drops without FIN (the end comes with the endpoint's own timeout)"
    restart_viewer
    start_watch drop "$NORMAL_MAX_SECONDS"
    sleep 2
    connect_viewer
    sleep "$SETTLE_SECONDS"
    check "the start notice was shown" has_notice drop "is active on this screen"
    relay_address="$(read_vm relay)"
    vm_on viewer "sudo iptables -I OUTPUT -d $relay_address -j DROP; sudo iptables -I INPUT -s $relay_address -j DROP"
    wait_watch_end || say "  watch still running"
    vm_on viewer 'sudo iptables -F INPUT; sudo iptables -F OUTPUT; true'
    show_case drop
    check "the end notice was shown after the drop" has_notice drop "has ended"
}

phase_deadline() {
    say "== deadline: the session is held past max_seconds=$DEADLINE_MAX_SECONDS (overrun notice and audit), then closed"
    restart_viewer
    start_watch deadline "$DEADLINE_MAX_SECONDS"
    sleep 2
    connect_viewer
    sleep "$DEADLINE_HOLD_SECONDS"
    check "the overrun notice was shown" has_notice deadline "past its time limit"
    vm_on viewer 'sudo pkill -x rustdesk; true'
    wait_watch_end || say "  watch still running"
    show_case deadline
    check "the end notice came after the overrun" has_notice deadline "has ended"
}

phase_forged() {
    say "== forged: another user's process holds its own socket to the relay port; the session is never reported started"
    restart_viewer
    start_watch forged "$NORMAL_MAX_SECONDS"
    vm "sudo -b -u nobody python3 -c 'import socket,time; s=socket.socket(); s.bind((\"0.0.0.0\",21117)); s.listen(1); c=socket.create_connection((\"127.0.0.1\",21117)); time.sleep(20)' >/dev/null 2>&1 </dev/null"
    sleep "$FORGED_WAIT_SECONDS"
    say "  relay-port connections on the device: $(relay_connection_count)"
    check "no start notice for a process that is not the endpoint" lacks_notice forged "is active on this screen"
    vm 'sudo pkill -x desktop_watch; sudo pkill dbus-monitor; true'
}

for phase in $phases; do
    case "$phase" in
    setup | normal | drop | deadline | forged) "phase_$phase" ;;
    *) die "unknown phase $phase" ;;
    esac
done

say "failures: $failures"
[[ "$failures" == 0 ]]
