#!/usr/bin/env bash
# Usage: lab/tests/rd-linux-consent-probe.sh <task-id> [phase ...]       (host side, on a booted rustdesk-measure lab: LAB_PROFILE=rustdesk-measure lab/up.sh <task-id>)
# RD3B-S4M: measures on the `device` VM (Ubuntu 24.04, GNOME on X11 through gdm3) the two third-party behaviours S4B relies on: which uid owns the active local
# graphical session (answer 1), and how a root service shows a consent prompt to that user and who can answer it (answers 2 and 3). Phases: setup, q1, q2, q3,
# q1d (fast user switching, last because it leaves a second user active), restore. Every FAIL line makes the exit status non-zero. RD_PROBE_MUTANT=loosen-remote
# makes the session selection accept Remote=yes: the q1 assertion on the forged session must then fail. The passwords are random per run and never printed.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly INSTALL_TIMEOUT=1500
readonly GREETER_ATTEMPTS=30
readonly SESSION_ATTEMPTS=40
readonly POLL_DELAY_SECONDS=3
readonly DIALOG_SETTLE_SECONDS=5
readonly DIALOG_TIMEOUT_SECONDS=45
readonly DIALOG_TIMEOUT_STATUS=5
readonly GREETER_SETTLE_SECONDS=10
readonly LOGIN_SETTLE_SECONDS=30
readonly SSH_HOLD_SECONDS=900
readonly PACKAGES="gdm3 gnome-shell gnome-session gjs zenity libnotify-bin systemd-container dbus-user-session x11-utils xdotool wmctrl imagemagick"
readonly USERS="second third"
readonly ACCEPT_OFFSET="285 229"
readonly REFUSE_OFFSET="136 229"
readonly REMOTE_SHOT_BASE=/tmp/rd-probe-base.png
readonly REMOTE_SHOT_BANNER=/tmp/rd-probe-banner.png
readonly DEFAULT_PHASES="setup q1 q2 q2n q3 q4 q1d restore"
readonly AUTHORIZED_BYTES=2000
readonly CONNECT_SETTLE_SECONDS=14
readonly IDLE_ATTEMPTS=20
readonly BURST_ATTEMPTS=8
readonly BURST_SPACING_SECONDS=4
readonly RELAY_PORT=21117
readonly BANNER_EXPAND="700 58"
readonly BANNER_ACCEPT="387 154"
readonly BANNER_REFUSE="637 154"
readonly NOTIFY_WAIT_SECONDS=30
readonly QUIET_POINTER="900 600"

task_id="${1:?usage: rd-linux-consent-probe.sh <task-id> [phase ...]}"
shift
phases="${*:-$DEFAULT_PHASES}"
lab_state="$(state_dir "$task_id")"
mutant="${RD_PROBE_MUTANT:-}"
accept_remote=no
[[ "$mutant" == loosen-remote ]] && accept_remote=yes
failures=0
work="$(mktemp -d "$REPO_DIR/target/rd-linux-consent.XXXXXX")"
read -r _ device_user device_address < <(awk '$1 == "device"' "$lab_state/vms.txt")
[[ -n "${device_address:-}" ]] || die "vms.txt lacks the device VM"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
password_file="$lab_state/rd-probe-password"
[[ -s "$password_file" ]] || (umask 077 && head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$password_file")
login_password="$(cat "$password_file")"
held_pids=()

release_held() {
    local held
    for held in "${held_pids[@]}"; do
        kill "$held" 2>/dev/null || true
        wait "$held" 2>/dev/null || true
    done
}
trap 'release_held; rm -rf "$work"' EXIT

say() { printf '%s\n' "$*"; }

vm() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$device_user@$device_address" "$@"; }

vm_as() {
    local account="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$account@$device_address" "$@"
}

vm_stdin() { timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "$device_user@$device_address" "$@"; }

vm_script() { printf '%s\n' "$1" | timeout "$INSTALL_TIMEOUT" ssh "${ssh_options[@]}" "$device_user@$device_address" bash -s; }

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

readonly FORGE_SCRIPT='import os
import sys
import time

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib

uid = int(sys.argv[1])
hold = int(sys.argv[2])
conn = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
params = GLib.Variant(
    "(uusssssussbssa(sv))",
    (uid, os.getpid(), "rd-probe-remote", "x11", "user", "", "", 0, "", "", True, "", "198.51.100.7", []),
)
reply, fds = conn.call_with_unix_fd_list_sync(
    "org.freedesktop.login1",
    "/org/freedesktop/login1",
    "org.freedesktop.login1.Manager",
    "CreateSession",
    params,
    None,
    Gio.DBusCallFlags.NONE,
    -1,
    None,
    None,
)
print("session", reply.unpack()[0], flush=True)
time.sleep(hold)
'

readonly SELECT_SCRIPT='
for id in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do
    props="$(loginctl show-session "$id" -p User -p Type -p State -p Remote -p Class)"
    user="" type="" state="" remote="" class=""
    while IFS== read -r key value; do
        case "$key" in User) user="$value" ;; Type) type="$value" ;; State) state="$value" ;; Remote) remote="$value" ;; Class) class="$value" ;; esac
    done <<<"$props"
    [[ "$type" == x11 || "$type" == wayland ]] || continue
    [[ "$state" == active ]] || continue
    [[ "$remote" == no || "$ACCEPT_REMOTE" == yes ]] || continue
    [[ "$class" == user ]] || continue
    echo "$user"
done | sort -u | tr "\n" " " | sed "s/ $//"
'

selected_uids() { vm_script "ACCEPT_REMOTE=$accept_remote; $SELECT_SCRIPT"; }

show_sessions() {
    vm 'for s in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do echo "  session $s: $(loginctl show-session $s -p User -p Type -p State -p Remote -p Class -p Seat -p LockedHint | tr "\n" " ")"; done
        echo "  seat0 ActiveSession=$(loginctl show-seat seat0 -p ActiveSession --value)"'
}

wait_for() {
    local description="$1" attempts="$2"
    shift 2
    local attempt
    for ((attempt = 0; attempt < attempts; attempt++)); do
        "$@" && return 0
        sleep "$POLL_DELAY_SECONDS"
    done
    say "timeout waiting for $description"
    return 1
}

has_session() {
    local lines token
    lines="$(vm 'for s in $(loginctl list-sessions --no-legend | awk "{print \$1}"); do loginctl show-session $s -p Class -p State -p User -p Seat -p Type -p Remote | tr "\n" " "; echo; done')"
    for token in "$@"; do
        lines="$(grep -F -- "$token" <<<"$lines" || true)"
    done
    [[ -n "$lines" ]]
}

set_autologin() {
    vm "sudo sed -i 's/^AutomaticLoginEnable=.*/AutomaticLoginEnable=$1/' /etc/gdm3/custom.conf; sudo systemctl restart gdm3"
}

restart_graphical_session() {
    set_autologin true
    check "a user graphical session appears" wait_for user-session "$SESSION_ATTEMPTS" has_session 'Class=user ' 'Seat=seat0 ' 'State=active '
    sleep "$LOGIN_SETTLE_SECONDS"
}

assert_selection() {
    local label="$1" expected="$2" actual
    actual="$(selected_uids)"
    say "  selection rule (Type x11|wayland, State active, Remote no, Class user) -> uids '$actual'"
    check "$label: the rule selects exactly '$expected'" test "$actual" = "$expected"
}

phase_setup() {
    say "== setup: packages, gdm3 autologin on X11, users"
    vm_script "
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq $PACKAGES >/dev/null
for u in $USERS; do
    id \$u >/dev/null 2>&1 || sudo useradd -m -s /bin/bash \$u
    echo \"\$u:$login_password\" | sudo chpasswd
    sudo install -d -m 700 -o \$u -g \$u /home/\$u/.ssh
    sudo install -m 600 -o \$u -g \$u /home/ubuntu/.ssh/authorized_keys /home/\$u/.ssh/authorized_keys
done
printf '[daemon]\nWaylandEnable=false\nAutomaticLoginEnable=true\nAutomaticLogin=ubuntu\n' | sudo tee /etc/gdm3/custom.conf >/dev/null
sudo systemctl set-default graphical.target >/dev/null 2>&1
true"
    vm "dpkg-query -W $PACKAGES" | sed 's/^/  /'
}

phase_q1() {
    say "== q1 (c): no graphical login, greeter only"
    set_autologin false
    check "a greeter session appears" wait_for greeter "$GREETER_ATTEMPTS" has_session 'Class=greeter '
    show_sessions
    assert_selection "(c) greeter only" ""

    say "== q1 (a): one GNOME on X11 login on the console (gdm3 autologin of ubuntu)"
    set_autologin true
    check "a user graphical session appears" wait_for user-session "$SESSION_ATTEMPTS" has_session 'Class=user ' 'Seat=seat0 ' 'State=active '
    sleep "$GREETER_SETTLE_SECONDS"
    show_sessions
    say "  raw: ActiveSession then show-session -p User -p Type -p State -p Remote -p Class --value (systemd's property order, not the -p order):"
    vm 'id=$(loginctl show-seat seat0 -p ActiveSession --value); echo "  $id"; loginctl show-session "$id" -p User -p Type -p State -p Remote -p Class --value | sed "s/^/  /"'
    assert_selection "(a) one X11 login" 1000

    say "== q1 (b): the same plus an ssh login of another user (Type tty, Remote yes)"
    timeout "$SSH_HOLD_SECONDS" ssh -n "${ssh_options[@]}" third@"$device_address" 'sleep 900' &
    held_pids+=("$!")
    check "the ssh session of third appears" wait_for ssh-third "$SESSION_ATTEMPTS" has_session 'User=1002 ' 'State=active '
    show_sessions
    assert_selection "(b) X11 login plus ssh login" 1000

    say "== q1 (b2): a remote graphical session (what xrdp or a remote desktop service creates: logind CreateSession type x11, remote, no seat) of second"
    printf '%s\n' "$FORGE_SCRIPT" | vm_stdin "cat >/tmp/rd-forge.py; sudo systemctl stop rd-forge 2>/dev/null; sudo systemd-run --unit=rd-forge --collect -p RuntimeMaxSec=$SSH_HOLD_SECONDS /usr/bin/python3 -I /tmp/rd-forge.py 1001 $SSH_HOLD_SECONDS >/dev/null 2>&1"
    check "the remote graphical session of second appears" wait_for remote-second "$SESSION_ATTEMPTS" has_session 'User=1001 ' 'Type=x11 ' 'Remote=yes ' 'State=active '
    show_sessions
    assert_selection "(b2) remote x11 session of another user" 1000
}

dialog_case() {
    local label="$1" expected="$2" action="$3"
    shift 3
    local status=0
    vm "sudo systemd-run --pipe --wait --quiet --collect $* >/dev/null 2>&1" &
    local pid=$!
    wait_for "the prompt window" "$GREETER_ATTEMPTS" prompt_mapped || true
    sleep "$DIALOG_SETTLE_SECONDS"
    say "  [$label] RDCONSENT windows on the user's screen: $(as_ubuntu xwininfo -root -tree | grep -c RDCONSENT), upper-left corner: $(prompt_origin)"
    $action
    wait "$pid" || status=$?
    say "  [$label] exit status $status"
    check "[$label] exit status is $expected" test "$status" = "$expected"
}

as_ubuntu() {
    vm "sudo -u ubuntu env DISPLAY=:0 XAUTHORITY=/run/user/1000/gdm/Xauthority $*"
}

prompt_mapped() { as_ubuntu xwininfo -root -tree | grep -q RDCONSENT; }

prompt_origin() { as_ubuntu xwininfo -name RDCONSENT | awk '/Absolute upper-left X/ {x = $NF} /Absolute upper-left Y/ {y = $NF} END {print x, y}'; }

click_in_prompt() {
    local origin_x origin_y offset_x offset_y
    read -r origin_x origin_y <<<"$(prompt_origin)"
    read -r offset_x offset_y <<<"$1"
    as_ubuntu xdotool mousemove $((origin_x + offset_x)) $((origin_y + offset_y))
    sleep 1
    as_ubuntu xdotool click 1
}

click_accept() { click_in_prompt "$ACCEPT_OFFSET"; }
click_refuse() { click_in_prompt "$REFUSE_OFFSET"; }
close_window() { as_ubuntu wmctrl -c RDCONSENT; }
let_expire() { sleep $((DIALOG_TIMEOUT_SECONDS + DIALOG_SETTLE_SECONDS)); }

phase_q2() {
    local zenity="/usr/bin/zenity --question --title=RDCONSENT --text=Allow-remote-desktop? --ok-label=Accept --cancel-label=Refuse --timeout=$DIALOG_TIMEOUT_SECONDS"
    local machine="/usr/bin/systemd-run --machine=ubuntu@.host --user --pipe --wait --quiet"
    local gsettings="/usr/bin/systemd-run --machine=ubuntu@.host --user --pipe --wait --quiet /usr/bin/gsettings"
    vm "sudo loginctl unlock-sessions; sudo $gsettings set org.gnome.desktop.screensaver lock-enabled false; sudo $gsettings set org.gnome.desktop.session idle-delay 0"
    vm "sudo loginctl unlock-sessions; sleep 3"
    say "  a fresh GNOME session opens on the Activities overview, which takes the first click: Escape closes it first"
    as_ubuntu xdotool key Escape
    sleep "$DIALOG_SETTLE_SECONDS"
    say "== q2 candidate A: root service -> $machine zenity (the user manager supplies DISPLAY, XAUTHORITY and the bus)"
    vm "sudo systemctl --user --machine=ubuntu@.host show-environment | grep -E '^(DISPLAY|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS|XDG_RUNTIME_DIR)='" | sed 's/^/  /'
    dialog_case A-accept 0 click_accept "$machine $zenity"
    dialog_case A-refuse 1 click_refuse "$machine $zenity"
    dialog_case A-window-closed 1 close_window "$machine $zenity"
    dialog_case A-timeout "$DIALOG_TIMEOUT_STATUS" let_expire "$machine $zenity"
    say "== q2 candidate B: root service -> runuser with an explicit environment (DISPLAY :0 and the gdm Xauthority path hard-coded)"
    local runuser="/usr/sbin/runuser -u ubuntu -- /usr/bin/env XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus DISPLAY=:0 XAUTHORITY=/run/user/1000/gdm/Xauthority"
    dialog_case B-accept 0 click_accept "$runuser $zenity"
    dialog_case B-refuse 1 click_refuse "$runuser $zenity"
    dialog_case B-timeout "$DIALOG_TIMEOUT_STATUS" let_expire "$runuser $zenity"
    say "== q2 locked screen: the user's session is locked (loginctl lock-session), the prompt is shown, a click lands on the lock screen"
    local graphical_session
    graphical_session="$(vm 'loginctl show-seat seat0 -p ActiveSession --value')"
    vm "sudo loginctl lock-session $graphical_session; sleep 4; loginctl show-session $graphical_session -p LockedHint"
    dialog_case locked-screen-click "$DIALOG_TIMEOUT_STATUS" click_accept "$machine $zenity"
    vm "sudo loginctl unlock-session $graphical_session; sleep 3; loginctl show-session $graphical_session -p LockedHint"
    say "== q2 spoof: other local users against the consent prompt"
    vm "sudo -u ubuntu env XDG_RUNTIME_DIR=/run/user/1000 gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId" |
        sed 's/^/  positive control, ubuntu on its own bus: /'
    vm "sudo ls -ld /run/user/1000 /run/user/1000/bus" | sed 's/^/  /'
    local spoof
    spoof="$(vm_as second 'ls /run/user/1000 2>&1 | head -1; echo "gdbus: $(gdbus call --address unix:path=/run/user/1000/bus --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId 2>&1 | head -1)"; echo "x11: $(DISPLAY=:0 xdotool getdisplaygeometry 2>&1 | head -1)"; echo "x11 cookie file: $(cat /run/user/1000/gdm/Xauthority 2>&1 | head -1)"; echo "systemd-run: $(systemd-run --machine=ubuntu@.host --user --pipe --wait --quiet true 2>&1 | head -1)"; echo "loginctl: $(loginctl show-session $(loginctl show-seat seat0 -p ActiveSession --value) -p Class --value 2>&1 | head -1)"')"
    say "  as second (uid 1001), over ssh:"
    printf '%s\n' "$spoof" | sed 's/^/    /'
    check "second cannot list the user runtime directory" grep -q -E 'Permission denied' <<<"$spoof"
    check "second cannot reach the session bus" grep -q -E '^gdbus: .*(Permission denied|Could not connect|Failed)' <<<"$spoof"
    check "second cannot open the user's X display without the cookie" grep -q -E '^x11: .*(Authorization required|Can.t open display|Invalid MIT-MAGIC-COOKIE|Failed|Error)' <<<"$spoof"
    check "second cannot start a unit in the user manager" grep -q -E '^systemd-run: .*(Access denied|Interactive authentication required|Failed|denied)' <<<"$spoof"
    say "  xhost access list as the user:"
    as_ubuntu xhost | sed 's/^/    /'
}

notify_case() {
    local label="$1" expected="$2" click_x_y="$3" output differing status=0
    as_ubuntu xdotool mousemove "$QUIET_POINTER"
    sleep 1
    as_ubuntu import -window root "$REMOTE_SHOT_BASE"
    timeout $((NOTIFY_WAIT_SECONDS + DIALOG_SETTLE_SECONDS)) ssh -n "${ssh_options[@]}" "$device_user@$device_address" "sudo timeout -s KILL $NOTIFY_WAIT_SECONDS /usr/bin/systemd-run --machine=ubuntu@.host --user --pipe --wait --quiet /usr/bin/notify-send --wait --expire-time=0 --action=accept=Accept --action=refuse=Refuse RDCONSENT Allow-remote-desktop?" >"$work/notify.out" 2>&1 &
    local pid=$!
    sleep 2
    as_ubuntu import -window root "$REMOTE_SHOT_BANNER"
    differing="$(as_ubuntu compare -metric AE "$REMOTE_SHOT_BASE" "$REMOTE_SHOT_BANNER" null: 2>&1 || true)"
    say "  [$label] pixels that differ between the screen before and 2 s after the notification: $(printf %s "$differing" | tr -d '\n')"
    check "[$label] the notification reaches the screen" test "$(printf %s "$differing" | tr -d '\n')" -gt 0
    if [[ -n "$click_x_y" ]]; then
        as_ubuntu xdotool mousemove "$BANNER_EXPAND"
        sleep 1
        as_ubuntu xdotool click 1
        sleep 1
        as_ubuntu xdotool mousemove "$click_x_y" click 1
    fi
    wait "$pid" || status=$?
    output="$(tr -d '\n' <"$work/notify.out")"
    say "  [$label] notify-send --wait exit $status, printed '$output'"
    check "[$label] prints '$expected'" test "$output" = "$expected"
}

phase_q2n() {
    say "== q2 candidate C / q5 indicator: a notification of the user bus (org.freedesktop.Notifications, served by gnome-shell through the gjs helper)"
    vm "sudo loginctl unlock-sessions; sudo systemd-run --machine=ubuntu@.host --user --pipe --wait --quiet /usr/bin/busctl --user call org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications GetCapabilities" |
        sed 's/^/  capabilities: /'
    restart_graphical_session
    notify_case C-accept accept "$BANNER_ACCEPT"
    notify_case C-refuse refuse "$BANNER_REFUSE"
    notify_case C-no-interaction "" ""
    restart_graphical_session
}

phase_q3() {
    say "== q3: packages and program paths (Ubuntu 24.04)"
    vm 'for p in /usr/bin/zenity /usr/bin/notify-send /usr/bin/systemd-run /usr/bin/gdbus /usr/bin/loginctl /usr/bin/busctl /usr/sbin/runuser /usr/bin/xdotool /usr/bin/wmctrl; do
        printf "  %s -> %s (symlink: %s) owned by %s\n" "$p" "$(readlink -f $p)" "$([ -L $p ] && echo yes || echo no)" "$(dpkg -S $p 2>/dev/null | cut -d: -f1 | head -1)"; done
        ls -ld /sbin /bin | sed "s/^/  /"'
    vm 'for pkg in zenity libnotify-bin systemd-container gjs systemd util-linux libglib2.0-bin; do printf "  %s %s\n" "$pkg" "$(dpkg-query -W $pkg 2>/dev/null | cut -f2)"; done'
    say "  which meta packages of the desktop name them (apt-cache depends, Depends and Recommends of the desktop metas):"
    vm 'for meta in ubuntu-desktop-minimal ubuntu-desktop ubuntu-desktop-minimal; do for pkg in zenity libnotify-bin systemd-container gjs libglib2.0-bin; do
        apt-cache depends --recurse --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances --no-pre-depends $meta 2>/dev/null | grep -q "^$pkg$" && echo "  $meta pulls $pkg"; done; done | sort -u'
}

read_vm() {
    local name="$1" column
    column="$(awk -v name="$name" '$1 == name {print $3}' "$lab_state/vms.txt")"
    printf '%s' "$column"
}

vm_on() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$device_user@$(read_vm "$name")" "$@"
}

relay_sent_bytes() { vm_on device "ss -H -tin state established 'dport = :$RELAY_PORT' | grep -o 'bytes_sent:[0-9]*' | head -n 1 | cut -d: -f2" || true; }

restart_viewer() {
    vm_on viewer 'sudo pkill -x rustdesk; sleep 2; sudo systemctl restart rustdesk; sleep 3; sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null; sleep 8; true'
}

opened_connections() { vm 'sudo cat /home/ubuntu/.local/share/logs/RustDesk/server/*.log | grep -c "Connection opened" || true'; }

device_idle() { [[ "$(vm_on device "ss -H -tn state established 'dport = :$RELAY_PORT' | wc -l")" == 0 ]]; }

connect_viewer() { vm_on viewer "sudo -b env DISPLAY=:99 rustdesk --connect $peer_id --password $1 >/tmp/rd-conn.log 2>&1 </dev/null"; }

attempt() {
    local label="$1" password="$2" bytes
    restart_viewer
    wait_for "the device to drop the previous session" "$IDLE_ATTEMPTS" device_idle || true
    connect_viewer "$password"
    sleep "$CONNECT_SETTLE_SECONDS"
    bytes="$(relay_sent_bytes)"
    say "  [$label] bytes the device sent on its relay connection after $CONNECT_SETTLE_SECONDS s: ${bytes:-none}"
    attempt_bytes="${bytes:-0}"
}

phase_q4() {
    local binary="${RD_ENDPOINT_BINARY:-}" relay_key address name target i after_burst opened_before opened_after
    say "== q4: --server with approve-mode=password and no consent hook (device binary: ${binary:-stock 1.5.3 deb})"
    for name in device viewer; do
        address="$(read_vm "$name")"
        timeout "$INSTALL_TIMEOUT" ssh "${ssh_options[@]}" "$device_user@$address" 'cat >/tmp/rustdesk-client-fetch.sh; sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E "^rustdesk deb sha256"' \
            <"$LAB_DIR/rustdesk-client-fetch.sh" | sed "s/^/  $name: /"
    done
    vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libvpx9 libopus0 libaom3 libyuv0 libxdo3 libpulse0 >/dev/null; ldd /usr/share/rustdesk/rustdesk | grep -c "not found" || true' | sed 's/^/  device ldd not-found count: /'
    relay_key="$(vm_on relay 'sudo cat /var/lib/rustdesk/id_ed25519.pub')"
    vm_on relay "sudo mkdir -p /tmp/m; sudo chmod 1777 /tmp/m; sudo systemctl stop rustdesk-hbbr; P=\$(sudo ss -H -tlpn 'sport = :$RELAY_PORT' | sed -E 's/.*pid=([0-9]+).*/\\1/'); [ -z \"\$P\" ] || sudo kill \$P; sleep 1; cd /tmp/m && sudo -b timeout 7200 /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1; true"
    if [[ -n "$binary" ]]; then
        target="$(vm 'readlink -f /usr/bin/rustdesk')"
        vm 'sudo systemctl stop rustdesk; sudo pkill -x rustdesk; true'
        timeout "$INSTALL_TIMEOUT" ssh "${ssh_options[@]}" "$device_user@$device_address" "sudo tee $target >/dev/null" <"$binary"
        say "  device binary sha256 $(vm "sha256sum $target" | cut -d' ' -f1)"
    fi
    for name in device viewer; do
        vm_on "$name" "sudo rustdesk --option custom-rendezvous-server $(read_vm relay); sudo rustdesk --option relay-server $(read_vm relay); sudo rustdesk --option key '$relay_key'; \
            sudo rustdesk --option approve-mode password; sudo rustdesk --option allow-always-relay Y"
    done
    vm 'grep -q " $(hostname)$" /etc/hosts || echo "127.0.1.1 $(hostname)" | sudo tee -a /etc/hosts >/dev/null; sudo systemctl restart rustdesk; sleep 10; true'
    vm "sudo timeout 30 rustdesk --password $login_password >/dev/null 2>&1; true"
    peer_id="$(vm 'rustdesk --get-id')"
    vm_on viewer 'pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null; sleep 1; true'
    say "== q4 (1) right password"
    attempt right "$login_password"
    check "the right password opens a session (the device streams over the relay)" test "$attempt_bytes" -gt "$AUTHORIZED_BYTES"
    say "== q5: what the device shows on the user's screen during that session"
    vm 'pgrep -a -x rustdesk | sed -E "s/^[0-9]+ //" | sed "s/^/  process: /"'
    vm "sudo -u ubuntu env DISPLAY=:0 XAUTHORITY=/run/user/1000/gdm/Xauthority xwininfo -root -tree | grep -i rustdesk | sed -E 's/^ *0x[0-9a-f]+ \"[0-9]+ - RustDesk\"/  window: \"<peer id> - RustDesk\"/; s/^ *0x[0-9a-f]+ /  window: /' | cut -c1-110"
    say "== q4 (2) one wrong password"
    attempt wrong-1 wrong-password-1
    check "a wrong password opens no session" test "$attempt_bytes" -lt "$AUTHORIZED_BYTES"
    say "== q4 (3) $BURST_ATTEMPTS wrong passwords in a row (a fresh viewer process each, so none is merged into a running window), then the right one"
    restart_viewer
    opened_before="$(opened_connections)"
    for ((i = 0; i < BURST_ATTEMPTS; i++)); do
        vm_on viewer 'sudo pkill -x rustdesk; sleep 1; sudo systemctl start rustdesk; sleep 1; true'
        connect_viewer "wrong-password-burst-$i"
        sleep "$BURST_SPACING_SECONDS"
    done
    opened_after="$(opened_connections)"
    say "  connections the device opened for the burst: $((opened_after - opened_before))"
    check "the burst reached the device $BURST_ATTEMPTS times" test "$((opened_after - opened_before))" -ge "$BURST_ATTEMPTS"
    restart_viewer
    wait_for "the device to drop the burst" "$IDLE_ATTEMPTS" device_idle || true
    connect_viewer "$login_password"
    sleep "$CONNECT_SETTLE_SECONDS"
    after_burst="$(relay_sent_bytes)"
    say "  [right after the burst] bytes sent: ${after_burst:-none}"
    if [[ "${after_burst:-0}" -gt "$AUTHORIZED_BYTES" ]]; then
        say "  measured: the right password was still accepted after $BURST_ATTEMPTS wrong ones (no lock by RustDesk's own counter)"
    else
        say "  measured: the right password was refused after $BURST_ATTEMPTS wrong ones (locked by RustDesk's own counter)"
    fi
}

phase_q1d() {
    say "== q1 (d): fast user switching, ubuntu switched away and second active on a new greeter login"
    vm "echo second:$login_password | sudo chpasswd; for u in ubuntu third; do printf '[User]\\nSystemAccount=true\\n' | sudo tee /var/lib/AccountsService/users/\$u >/dev/null; done; sudo systemctl restart accounts-daemon; sleep 2"
    restart_graphical_session
    vm 'sudo busctl call org.gnome.DisplayManager /org/gnome/DisplayManager/LocalDisplayFactory org.gnome.DisplayManager.LocalDisplayFactory CreateTransientDisplay >/dev/null'
    sleep "$LOGIN_SETTLE_SECONDS"
    local gdm_uid
    gdm_uid="$(vm 'id -u gdm')"
    local greeter_display
    check "a greeter X display appears" wait_for greeter-display "$GREETER_ATTEMPTS" has_session 'Class=greeter '
    sleep "$GREETER_SETTLE_SECONDS"
    greeter_display="$(vm "for d in 0 1 2 3 4 5; do sudo -u gdm env DISPLAY=:\$d XAUTHORITY=/run/user/$gdm_uid/gdm/Xauthority xdotool getdisplaygeometry >/dev/null 2>&1 && echo :\$d; done | tail -n 1")"
    local greeter="sudo -u gdm env DISPLAY=$greeter_display XAUTHORITY=/run/user/$gdm_uid/gdm/Xauthority xdotool"
    vm "$greeter key Return"
    sleep "$GREETER_SETTLE_SECONDS"
    vm "$greeter type --delay 100 $login_password"
    vm "$greeter key Return"
    check "second gets a graphical session on seat0" wait_for second-session "$SESSION_ATTEMPTS" has_session 'User=1001 ' 'Class=user ' 'Seat=seat0 ' 'State=active '
    sleep "$GREETER_SETTLE_SECONDS"
    show_sessions
    assert_selection "(d) ubuntu switched away, second active" 1001
}

phase_restore() {
    say "== restore: back to the ubuntu autologin"
    release_held
    vm 'sudo systemctl stop rd-forge 2>/dev/null; true'
    restart_graphical_session
}

for phase in $phases; do
    case "$phase" in
    setup | q1 | q2 | q2n | q3 | q4 | q1d | restore) "phase_$phase" ;;
    *) die "unknown phase $phase" ;;
    esac
done

if grep -q -F -- "$login_password" <<<"$*"; then
    failures=$((failures + 1))
fi
say "failures: $failures"
exit $((failures > 0))
