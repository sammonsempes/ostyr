#!/usr/bin/env bash
# Usage: lab/tests/rd-linux-session-signals.sh <task-id> [phase ...]       (host side, on a booted rustdesk-measure lab: LAB_PROFILE=rustdesk-measure lab/up.sh <task-id>)
# RD5L0: measures what a root agent on the `device` VM (Ubuntu 24.04, GNOME on X11) can observe of a remote desktop session of the stock 1.5.3 `--server` with
# approve-mode=password (the process the S2b2 build shares): the start signal (q1), the end signals (q2a viewer closes, q2b viewer network drops without FIN, q2c endpoint
# killed), the notification at start and end (q3) and the persistent indicator candidates (q4). Phases: prep (installs through rd-linux-consent-probe.sh setup, restore, q4,
# which configure the endpoint), q1, q2a, q2b, q2c, q3, q4. Every FAIL line makes the exit status non-zero. RD_PROBE_MUTANT=any-port loosens the connection filter of q1 to
# any port: the idle assertion of q1 must then fail. The password is random per run (the consent probe's file) and never printed.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly POLL_DELAY_SECONDS=2
readonly SETTLE_SECONDS=14
readonly IDLE_ATTEMPTS=20
readonly RELAY_PORT=21117
readonly END_ATTEMPTS_CLOSE=30
readonly END_ATTEMPTS_DROP=200
readonly DROP_POLL_SECONDS=5
readonly END_ATTEMPTS_KILL=15
readonly CROP_GEOMETRY="500x140+262+40"
readonly NOTIFY_STAY_SECONDS=20
readonly BANNER_CLOSE_WAIT_SECONDS=8
readonly DEFAULT_PHASES="prep q1 q2a q2b q2c q3 q4"
readonly DEVICE_USER_NAME=ubuntu
readonly DEVICE_UID=1000
readonly DEVICE_X="env DISPLAY=:0 XAUTHORITY=/run/user/$DEVICE_UID/gdm/Xauthority"
readonly USER_MANAGER="/usr/bin/systemd-run --machine=$DEVICE_USER_NAME@.host --user --pipe --wait --quiet"

task_id="${1:?usage: rd-linux-session-signals.sh <task-id> [phase ...]}"
shift
phases="${*:-$DEFAULT_PHASES}"
lab_state="$(state_dir "$task_id")"
mutant="${RD_PROBE_MUTANT:-}"
port_clause="dport = :$RELAY_PORT"
[[ "$mutant" == any-port ]] && port_clause=""
failures=0
work="$(mktemp -d "$REPO_DIR/target/rd-linux-session.XXXXXX")"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$*"; }

read_vm() { awk -v name="$1" '$1 == name {print $3}' "$lab_state/vms.txt"; }

vm_on() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$(read_vm "$name")" "$@"
}

vm() { vm_on device "$@"; }

as_user() { vm "sudo -u $DEVICE_USER_NAME $DEVICE_X $*"; }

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

relay_connections() { vm "sudo ss -H -tnp state established '$port_clause'"; }

relay_connection_count() { relay_connections | grep -c . || true; }

rustdesk_processes() { vm 'for p in $(pgrep -x rustdesk); do printf "%s uid=%s %s\n" "$p" "$(stat -c %u /proc/$p)" "$(tr "\0" " " </proc/$p/cmdline)"; done'; }

server_log_shape() {
    vm "sudo cat /home/$DEVICE_USER_NAME/.local/share/logs/RustDesk/server/*.log" | grep -E 'Connection opened|Connection closed|Login|authorized' |
        sed -E 's/[0-9]{6,}/<id>/g; s/^\[[^]]*\]//' | cut -c1-90 | sort | uniq -c | head -8 || true
}

wait_idle() {
    local attempt
    for ((attempt = 0; attempt < IDLE_ATTEMPTS; attempt++)); do
        [[ "$(relay_connection_count)" == 0 ]] && return 0
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

restart_viewer() {
    vm_on viewer 'sudo iptables -F OUTPUT 2>/dev/null; sudo pkill -x rustdesk; sleep 2; sudo systemctl restart rustdesk; sleep 3; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep 8; true'
}

peer_id() { vm 'rustdesk --get-id'; }

connect_viewer() {
    local password
    password="$(cat "$lab_state/rd-probe-password")"
    vm_on viewer "sudo -b env DISPLAY=:99 rustdesk --connect $(peer_id) --password $password >/tmp/rd-conn.log 2>&1 </dev/null"
}

open_session() {
    restart_viewer
    wait_idle || say "  device not idle before the connection"
    connect_viewer
    sleep "$SETTLE_SECONDS"
}

seconds_until_idle() {
    local attempts="$1" step="$2" started attempt
    started="$(date +%s)"
    for ((attempt = 0; attempt < attempts; attempt++)); do
        [[ "$(relay_connection_count)" == 0 ]] && { say "$(($(date +%s) - started))"; return 0; }
        sleep "$step"
    done
    say "not-ended-after-$(($(date +%s) - started))"
}

phase_prep() {
    say "== prep: gdm3 and GNOME autologin (consent probe setup, restore) and the endpoint with approve-mode=password (its q4)"
    "$(dirname "${BASH_SOURCE[0]}")/rd-linux-consent-probe.sh" "$task_id" setup restore q4 | grep -E '^(ok|FAIL|failures)' || true
}

phase_q1() {
    say "== q1: session start, what root sees on the device (connection filter: ss -H -tnp state established '$port_clause')"
    restart_viewer
    wait_idle || true
    say "  before the viewer logs in: relay connections: $(relay_connection_count), rustdesk processes:"
    rustdesk_processes | sed 's/^/    /'
    check "no relay connection while idle" test "$(relay_connection_count)" = 0
    say "  server log lines before (shape, ids masked):"
    server_log_shape | sed 's/^/    /'
    connect_viewer
    sleep "$SETTLE_SECONDS"
    say "  after the viewer logged in with the right password:"
    relay_connections | sed -E 's/^/    ss: /'
    rustdesk_processes | sed 's/^/    proc: /'
    server_log_shape | sed 's/^/    log: /'
    check "one relay connection owned by a rustdesk process" test "$(relay_connections | grep -c '"rustdesk"')" = 1
    check "the owner is the user's --server" bash -c "$(declare -f rustdesk_processes vm vm_on read_vm); lab_state='$lab_state'; ssh_options=(${ssh_options[*]}); SSH_TIMEOUT=$SSH_TIMEOUT; rustdesk_processes | grep -q 'uid=$DEVICE_UID .*--server'"
}

phase_q2a() {
    local elapsed
    say "== q2a: the viewer closes (SIGTERM of the viewer's rustdesk, then its service stops)"
    open_session
    check "a session is open before the close" test "$(relay_connection_count)" -ge 1
    vm_on viewer 'sudo pkill -x rustdesk; true'
    elapsed="$(seconds_until_idle "$END_ATTEMPTS_CLOSE" 1)"
    say "  relay connection gone after: $elapsed s (poll step 1 s plus ssh latency)"
    check "the end is seen after a viewer close" test "$elapsed" -lt "$END_ATTEMPTS_CLOSE"
    say "  rustdesk processes after the end:"
    rustdesk_processes | sed 's/^/    /'
}

phase_q2b() {
    local relay_address elapsed
    say "== q2b: the viewer's network drops without FIN (iptables DROP of everything to and from the relay on the viewer)"
    open_session
    check "a session is open before the drop" test "$(relay_connection_count)" -ge 1
    relay_address="$(read_vm relay)"
    vm_on viewer "sudo iptables -I OUTPUT -d $relay_address -j DROP; sudo iptables -I INPUT -s $relay_address -j DROP"
    say "  device socket timers right after the drop:"
    vm "sudo ss -H -tinoe state established '$port_clause'" | cut -c1-240 | sed 's/^/    /'
    elapsed="$(seconds_until_idle "$END_ATTEMPTS_DROP" "$DROP_POLL_SECONDS")"
    say "  relay connection gone after: $elapsed s (poll step $DROP_POLL_SECONDS s, cap $((END_ATTEMPTS_DROP * DROP_POLL_SECONDS)) s)"
    vm_on viewer 'sudo iptables -F INPUT; sudo iptables -F OUTPUT; true'
}

phase_q2c() {
    local elapsed
    say "== q2c: the endpoint is killed (SIGKILL of the user's --server)"
    open_session
    check "a session is open before the kill" test "$(relay_connection_count)" -ge 1
    vm 'sudo kill -9 $(for p in $(pgrep -x rustdesk); do tr "\0" " " </proc/$p/cmdline | grep -q -- --server && echo $p; done)'
    elapsed="$(seconds_until_idle "$END_ATTEMPTS_KILL" 1)"
    say "  relay connection gone after: $elapsed s"
    check "the end is seen after an endpoint kill" test "$elapsed" -lt "$END_ATTEMPTS_KILL"
    sleep 10
    say "  rustdesk processes 10 s later (does the service restart the server?):"
    rustdesk_processes | sed 's/^/    /'
}

screen_crop() { as_user "import -window root -crop $CROP_GEOMETRY +repage $1"; }

pixel_difference() { as_user "compare -metric AE $1 $2 null: 2>&1" | tr -d '\n' || true; }

notify_case() {
    local label="$1"
    shift
    local difference_early difference_late
    as_user "xdotool mousemove 900 600"
    screen_crop /tmp/rd-base.png
    vm "sudo $USER_MANAGER /usr/bin/notify-send $* RDSESSION Remote-desktop-session-label >/dev/null"
    sleep 2
    screen_crop /tmp/rd-early.png
    sleep "$NOTIFY_STAY_SECONDS"
    screen_crop /tmp/rd-late.png
    difference_early="$(pixel_difference /tmp/rd-base.png /tmp/rd-early.png)"
    difference_late="$(pixel_difference /tmp/rd-base.png /tmp/rd-late.png)"
    say "  [$label] differing pixels in the banner area: 2 s after $difference_early, $((NOTIFY_STAY_SECONDS + 2)) s after $difference_late"
    notified_early="$difference_early"
    notified_late="$difference_late"
}

phase_q3() {
    local id
    say "== q3: notify-send through the user's bus (the S4M mechanism: systemd-run --machine=ubuntu@.host --user) at start and at end"
    as_user "xdotool key Escape"
    notify_case default
    check "the default notification reaches the screen" test "${notified_early:-0}" -gt 0
    say "  default expiry: banner still on screen after $((NOTIFY_STAY_SECONDS + 2)) s: $([[ "${notified_late:-0}" -gt 0 ]] && echo yes || echo no)"
    as_user "xdotool mousemove 900 600; sleep $BANNER_CLOSE_WAIT_SECONDS"
    notify_case expire-time-0 --expire-time=0
    say "  --expire-time=0: banner still on screen after $((NOTIFY_STAY_SECONDS + 2)) s: $([[ "${notified_late:-0}" -gt 0 ]] && echo yes || echo no)"
    notify_case urgency-critical --urgency=critical
    say "  --urgency=critical: banner still on screen after $((NOTIFY_STAY_SECONDS + 2)) s: $([[ "${notified_late:-0}" -gt 0 ]] && echo yes || echo no)"
    notify_case resident --hint=boolean:resident:true --urgency=critical
    say "  critical plus the resident hint: banner still on screen after $((NOTIFY_STAY_SECONDS + 2)) s: $([[ "${notified_late:-0}" -gt 0 ]] && echo yes || echo no)"
    say "  the user dismisses (CloseNotification on the user's own bus by the user):"
    id="$(vm "sudo $USER_MANAGER /usr/bin/notify-send --print-id --urgency=critical RDSESSION start")"
    say "    notification id $id"
    as_user "env XDG_RUNTIME_DIR=/run/user/$DEVICE_UID gdbus call --session --dest org.freedesktop.Notifications --object-path /org/freedesktop/Notifications --method org.freedesktop.Notifications.CloseNotification $id" |
        sed 's/^/    /'
    say "  replace the persistent notice by the end notice (notify-send --replace-id=$id):"
    vm "sudo $USER_MANAGER /usr/bin/notify-send --replace-id=$id --urgency=critical RDSESSION end" | sed 's/^/    /' || true
    say "  a second local user (uid 1001) sends or closes a notice on the session's bus:"
    vm 'id -u second >/dev/null 2>&1 || echo "second does not exist"'
    vm "sudo -u second env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$DEVICE_UID/bus notify-send SPOOF spoof 2>&1 | head -1" | sed 's/^/    notify-send: /'
    vm "sudo -u second gdbus call --address unix:path=/run/user/$DEVICE_UID/bus --dest org.freedesktop.Notifications --object-path /org/freedesktop/Notifications --method org.freedesktop.Notifications.CloseNotification 1 2>&1 | head -1" |
        sed 's/^/    close: /'
    say "  suppression by the user (Do Not Disturb, org.gnome.desktop.notifications show-banners=false):"
    vm "sudo $USER_MANAGER /usr/bin/gsettings set org.gnome.desktop.notifications show-banners false"
    notify_case do-not-disturb --urgency=critical
    check "with Do Not Disturb the critical banner is suppressed (a residual: the user can silence the notice)" test "${notified_early:-1}" = 0
    vm "sudo $USER_MANAGER /usr/bin/gsettings set org.gnome.desktop.notifications show-banners true"
}

phase_q4() {
    local candidate
    say "== q4: indicator candidates on stock Ubuntu 24.04 (no UI patch)"
    vm "sudo $USER_MANAGER /usr/bin/gnome-extensions list --enabled" | sed 's/^/  enabled extension: /' || true
    for candidate in gnome-shell-extension-appindicator gnome-shell-extension-ubuntu-dock gnome-shell-extension-desktop-icons-ng ubuntu-desktop-minimal; do
        say "  $candidate: $(vm "apt-cache policy $candidate | sed -n '1,3p' | tr '\n' ' '")"
    done
    say "  packages whose files are the notification mechanism (path as const, symlink or not):"
    vm 'for p in /usr/bin/notify-send /usr/bin/gnome-extensions /usr/bin/gsettings /usr/bin/systemd-run; do printf "    %s symlink=%s package=%s\n" "$p" "$([ -L $p ] && echo yes || echo no)" "$(dpkg -S $p 2>/dev/null | cut -d: -f1 | head -1)"; done'
    say "  rustdesk tray window while a session is open (the tray icon needs an AppIndicator host):"
    open_session
    as_user "xwininfo -root -tree" | grep -i -E 'rustdesk|tray' | sed -E 's/"[0-9]+ - RustDesk"/"<id> - RustDesk"/' | cut -c1-110 | sed 's/^/    /' || true
    say "  is the AppIndicator host loaded in the shell: $(vm "sudo $USER_MANAGER /usr/bin/busctl --user list" | grep -c -i -E 'StatusNotifierWatcher|appindicator' || true) bus names match"
}

for phase in $phases; do
    case "$phase" in
    prep | q1 | q2a | q2b | q2c | q3 | q4) "phase_$phase" ;;
    *) die "unknown phase $phase" ;;
    esac
done

if grep -q -F -- "$(cat "$lab_state/rd-probe-password" 2>/dev/null || echo __none__)" <<<"$*"; then
    failures=$((failures + 1))
fi
say "failures: $failures"
exit $((failures > 0))
