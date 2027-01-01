#!/usr/bin/env bash
# Usage: lab/tests/rd-win-consent-probe.sh <task-id> [phase ...]   (host side, on a booted windows-single lab: lab/up.sh <task-id>, the id has no dash)
# RD5W0: measures how a SYSTEM service shows a consent prompt to the interactive user and who can answer it (session 0 isolation). The VM `ws` is driven by
# ssh (probe verbs of rd-win-consent-probe.ps1, run as SYSTEM or as a user through scheduled tasks), by the QEMU console (virsh send-key, HMP mouse_button after a
# SetCursorPos by the user's own process, virsh screenshot read by rd-win-png-diff.py). Phases: setup, q1b (logon screen), login, q1a, q2, q3, q4, q5, q1c (locked),
# q1d (fast user switching, last because it leaves the first user disconnected), q1m (the selection after q1d). Every FAIL line makes the exit status non-zero. RD_PROBE_MUTANT=accept-disconnected or
# accept-locked makes the session selection accept what it must refuse: the q1 assertions must then fail. The passwords are random per run and never printed.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly COPY_TIMEOUT=120
readonly SSH_ATTEMPTS=40
readonly SSH_RETRY_SECONDS=4
readonly AWAIT_ATTEMPTS=60
readonly AWAIT_DELAY_SECONDS=2
readonly STYLE_YESNO_WARNING_TOPMOST=327732
readonly SESSION_CONSOLE=1
readonly WAKE_SECONDS=3
readonly KEY_DELAY_SECONDS=0.7
readonly LOGON_SETTLE_SECONDS=45
readonly BOX_SETTLE_SECONDS=6
readonly HELPER_SETTLE_SECONDS=16
readonly CLICK_HOLD_SECONDS=0.3
readonly BOX_RECT="277 228 541 382"
readonly BOX_YES="405 358"
readonly BOX_NO="488 358"
readonly BOX_CLOSE="526 243"
readonly DEFAULT_PHASES="setup q1b login q1a q2 q3 q4 q5 q1c q1d"
readonly PROBE_DIR='C:\ostyr-rd'

task_id="${1:?usage: rd-win-consent-probe.sh <task-id> [phase ...]}"
shift
phases="${*:-$DEFAULT_PHASES}"
lab_state="$(state_dir "$task_id")"
mutant="${RD_PROBE_MUTANT:-}"
here="$(dirname "${BASH_SOURCE[0]}")"
failures=0
work="$(mktemp -d "$REPO_DIR/target/rd-win-consent.XXXXXX")"
domain="ostyr-$task_id-ws"
read -r _ ws_user ws_address < <(awk '$1 == "ws"' "$lab_state/vms.txt")
[[ -n "${ws_address:-}" ]] || die "vms.txt lacks the ws VM"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)
for account in labuser labtwo; do
    password_file="$lab_state/pw-$account"
    [[ -s "$password_file" ]] || (umask 077 && head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$password_file")
done
labuser_password="$(cat "$lab_state/pw-labuser")"
labtwo_password="$(cat "$lab_state/pw-labtwo")"

fail() {
    printf 'rd-win-consent-probe: FAIL %s\n' "$*" >&2
    failures=$((failures + 1))
}

pass() {
    printf 'rd-win-consent-probe: ok %s\n' "$*"
}

expect() {
    local label="$1" pattern="$2" actual="$3"
    if [[ "$actual" =~ $pattern ]]; then pass "$label: $actual"; else fail "$label: expected /$pattern/ got: $actual"; fi
}

vm_ssh() {
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$ws_user@$ws_address" "$@" | tr -d '\r'
}

vm_copy() {
    timeout "$COPY_TIMEOUT" scp "${ssh_options[@]}" "$1" "$ws_user@$ws_address:$2" >/dev/null
}

probe() {
    vm_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File $PROBE_DIR\\probe.ps1 $*"
}

shot() {
    virsh_lab screenshot "$domain" "$work/$1.png" >/dev/null
}

diff_pixels() {
    python3 -I "$here/rd-win-png-diff.py" "$work/$1.png" "$work/$2.png" "${@:3}"
}

key() {
    local name
    for name in "$@"; do
        virsh_lab send-key "$domain" "$name" >/dev/null
        sleep "$KEY_DELAY_SECONDS"
    done
}

chord() {
    virsh_lab send-key "$domain" "$@" >/dev/null
}

unlock_console() {
    local password="$1"
    key KEY_ESC KEY_N KEY_N
    key KEY_SPACE
    sleep "$WAKE_SECONDS"
    type_password "$password"
    key KEY_ENTER
    sleep "$LOGON_SETTLE_SECONDS"
}

prompt_screen_check() {
    local tag="$1" out
    msg_launch "$tag-msg" "$SESSION_CONSOLE" 20 short
    shot "$tag-msg"
    printf '%s (i) WTSSendMessage: %s\n' "$tag" "$(diff_pixels "$tag-base" "$tag-msg")"
    out="$(await_result "$tag-msg")"
    printf '%s (i) result: %s\n' "$tag" "$out"
    helper_launch "$tag-hs" "$SESSION_CONSOLE" system 20
    shot "$tag-hs"
    printf '%s (ii) helper with the SYSTEM token: %s\n' "$tag" "$(diff_pixels "$tag-base" "$tag-hs")"
    out="$(await_result "$tag-hs")"
    printf '%s (ii) result: %s\n' "$tag" "$out"
    probe taskargs SYSTEM "$tag-ex" msgexe "$SESSION_CONSOLE" 20 short >/dev/null
    sleep "$BOX_SETTLE_SECONDS"
    shot "$tag-ex"
    printf '%s (iii) msg.exe: %s\n' "$tag" "$(diff_pixels "$tag-base" "$tag-ex")"
    printf '%s (iii) result: %s\n' "$tag" "$(await_result "$tag-ex")"
}

phase_q1c() {
    local facts picked
    key KEY_ESC KEY_N KEY_N
    probe task labuser 1 lockit lock >/dev/null
    sleep "$WAKE_SECONDS"
    shot q1c-base
    facts="$(system_probe facts)"
    printf '%s\n' "$facts"
    expect "q1c locked console: the session is still active and its user known" 'SESSION id=1 station=Console state=0/Active user=WS.labuser protocol=0 lockflag=[0-9] locked=True' "$facts"
    picked="$(system_probe select x "${mutant:-none}")"
    expect "q1c locked console selects nobody" '^SELECT none' "$picked"
    prompt_screen_check q1c
    chord KEY_LEFTCTRL KEY_LEFTALT KEY_DELETE
    sleep "$WAKE_SECONDS"
    shot q1c-sas-base
    facts="$(system_probe facts)"
    printf 'q1c secure attention screen: %s\n' "$(printf '%s' "$facts" | grep 'id=1 ')"
    prompt_screen_check q1c-sas
    unlock_console "$labuser_password"
    facts="$(system_probe facts)"
    expect "q1c after the unlock labuser is selected again" 'SESSION id=1 station=Console state=0/Active user=WS.labuser protocol=0 lockflag=[0-9] locked=False' "$facts"
}

mouse() {
    virsh_lab qemu-monitor-command "$domain" --hmp "$1" >/dev/null
}

click() {
    probe task labuser 1 "cur$RANDOM" cursor "$1" "$2" >/dev/null
    mouse "mouse_button 1"
    sleep "$CLICK_HOLD_SECONDS"
    mouse "mouse_button 0"
}

type_password() {
    local password="$1" index character
    for ((index = 0; index < ${#password}; index++)); do
        character="${password:index:1}"
        key "KEY_${character^^}"
    done
}

await_result() {
    local label="$1" out="" attempt
    for ((attempt = 0; attempt < AWAIT_ATTEMPTS; attempt++)); do
        out="$(vm_ssh "type $PROBE_DIR\\out\\$label.txt" 2>/dev/null | tr '\n' ' ')" || out=""
        [[ "$out" == *response=* || "$out" == *exit=* || "$out" == *ENDED* ]] && break
        sleep "$AWAIT_DELAY_SECONDS"
    done
    printf '%s' "$out"
}

msg_launch() {
    local label="$1" session="$2" timeout_seconds="$3" text="$4"
    probe taskargs SYSTEM "$label" msg "$session" "$STYLE_YESNO_WARNING_TOPMOST" "$timeout_seconds" 1 "$text" >/dev/null
    sleep "$BOX_SETTLE_SECONDS"
}

helper_launch() {
    local label="$1" session="$2" mode="$3" seconds="$4" style="${5:-}"
    probe taskargs SYSTEM "$label" launch "$session" "$mode" $((seconds * 1000 + 10000)) short "$seconds" "$style" >/dev/null
    sleep "$HELPER_SETTLE_SECONDS"
}

wait_ssh() {
    local attempt
    for ((attempt = 0; attempt < SSH_ATTEMPTS; attempt++)); do
        timeout 8 ssh -n "${ssh_options[@]}" "$ws_user@$ws_address" exit 0 2>/dev/null && return 0
        sleep "$SSH_RETRY_SECONDS"
    done
    die "ws never answered ssh"
}

system_probe() {
    probe task SYSTEM 1 "sys$RANDOM" "$@"
}

phase_setup() {
    virsh_lab domstate "$domain" | grep -q running || virsh_lab start "$domain"
    wait_ssh
    vm_ssh "mkdir $PROBE_DIR" >/dev/null 2>&1 || true
    vm_copy "$here/rd-win-consent-probe.ps1" "C:/ostyr-rd/probe.ps1"
    vm_copy "$here/rd-win-consent-helper.ps1" "C:/ostyr-rd/helper.ps1"
    probe user-add labuser "$labuser_password" user >/dev/null
    probe user-add labtwo "$labtwo_password" admin >/dev/null
    probe rdp-enable labuser
    probe ui-prepare
    pass "setup: users labuser (standard) and labtwo (administrator) created, RDP enabled"
}

wake_logon_screen() {
    key KEY_SPACE
    sleep "$WAKE_SECONDS"
}

phase_q1b() {
    local facts picked
    wake_logon_screen
    facts="$(system_probe facts)"
    printf '%s\n' "$facts"
    expect "q1b facts: console session without user" 'SESSION id=1 station=Console state=1/Connected user=\\ ' "$facts"
    picked="$(system_probe select x "${mutant:-none}")"
    expect "q1b logon screen selects nobody" '^SELECT none' "$picked"
    msg_launch q1b-msg "$SESSION_CONSOLE" 20 multiline
    shot q1b-up
    key KEY_Y
    sleep "$WAKE_SECONDS"
    shot q1b-after-key
    printf 'q1b: box on the logon screen, pixels changed in the box rectangle after pressing Y: %s\n' "$(diff_pixels q1b-up q1b-after-key 277 250 541 402)"
    printf 'q1b: result after the 20 s timeout: %s\n' "$(await_result q1b-msg)"
}

phase_login() {
    local step
    wake_logon_screen
    key KEY_TAB KEY_TAB
    for ((step = 0; step < ${LOGIN_DOWN_STEPS:-2}; step++)); do key KEY_DOWN; done
    key KEY_ENTER
    sleep "$WAKE_SECONDS"
    type_password "$labuser_password"
    key KEY_ENTER
    sleep "$LOGON_SETTLE_SECONDS"
    shot login
}

phase_q1a() {
    local facts picked
    facts="$(system_probe facts)"
    printf '%s\n' "$facts"
    expect "q1a one console logon: labuser active, token SID and explorer owner agree" 'SESSION id=1 station=Console state=0/Active user=WS.labuser protocol=0 .*tokensid=S-1-5-21-[0-9-]+ explorer=WS.labuser' "$facts"
    picked="$(system_probe select x "${mutant:-none}")"
    expect "q1a selects labuser" '^SELECT session=1 user=labuser sid=S-1-5-21-' "$picked"
}

phase_q2() {
    local out
    key KEY_ESC
    msg_launch q2-yes "$SESSION_CONSOLE" 60 short
    shot q2-yes-up
    click $BOX_YES
    out="$(await_result q2-yes)"
    expect "q2 (i) real click on Yes" 'response=6 ' "$out"
    msg_launch q2-no "$SESSION_CONSOLE" 60 short
    click $BOX_NO
    out="$(await_result q2-no)"
    expect "q2 (i) real click on No" 'response=7 ' "$out"
    msg_launch q2-x "$SESSION_CONSOLE" 25 short
    click $BOX_CLOSE
    sleep "$WAKE_SECONDS"
    shot q2-x-after
    printf 'q2 (i) window closed with its X: pixels changed in the box rectangle %s\n' "$(diff_pixels q2-yes-up q2-x-after $BOX_RECT)"
    out="$(await_result q2-x)"
    expect "q2 (i) closed window answers only at the timeout" 'response=32000 .*seconds=2[0-9]' "$out"
    msg_launch q2-key "$SESSION_CONSOLE" 20 short
    key KEY_Y
    sleep "$WAKE_SECONDS"
    out="$(await_result q2-key)"
    expect "q2 (i) a physical Y key does not answer (no focus in the box)" 'response=32000 ' "$out"
}

login_second_user() {
    local count="$1" password="$2"
    key KEY_SPACE
    sleep "$WAKE_SECONDS"
    key KEY_TAB KEY_TAB
    local step
    for ((step = 0; step < count; step++)); do key KEY_DOWN; done
    key KEY_ENTER
    sleep "$WAKE_SECONDS"
    type_password "$password"
    key KEY_ENTER
    sleep "$LOGON_SETTLE_SECONDS"
}

phase_q1d() {
    local facts picked out
    key KEY_ESC
    system_probe disconnect "$SESSION_CONSOLE" >/dev/null
    sleep "$WAKE_SECONDS"
    shot q1d-logon
    login_second_user "${LABTWO_LIST_STEPS:-2}" "$labtwo_password"
    shot q1d-two
    facts="$(system_probe facts)"
    printf '%s\n' "$facts"
    expect "q1d fast user switching: the first user is disconnected" 'SESSION id=1 station=[^ ]+ state=4/Disconnected user=WS.labuser ' "$facts"
    expect "q1d fast user switching: the second user is active on the console" 'SESSION id=2 station=Console state=0/Active user=WS.labtwo protocol=0 ' "$facts"
    picked="$(system_probe select x "${mutant:-none}")"
    expect "q1d selects exactly the active user" '^SELECT session=2 user=labtwo sid=S-1-5-21-' "$picked"
    shot q1d-base
    msg_launch q1d-disc 1 20 short
    shot q1d-disc
    printf 'q1d (i) message to the disconnected session 1: %s\n' "$(diff_pixels q1d-base q1d-disc)"
    printf 'q1d (i) result: %s\n' "$(await_result q1d-disc)"
    msg_launch q1d-act 2 20 short
    shot q1d-act
    printf 'q1d (i) message to the active session 2: %s\n' "$(diff_pixels q1d-base q1d-act)"
    printf 'q1d (i) result: %s\n' "$(await_result q1d-act)"
    helper_launch q1d-hd 1 system 20
    printf 'q1d (ii) helper with the SYSTEM token in the disconnected session: %s\n' "$(await_result q1d-hd)"
}

attack_once() {
    local label="$1" step="$2" extra="${3:-}"
    probe task labuser 1 "atk-$label" attack "title=${ATTACK_TITLE:-msg}" "only=$step" "$extra" | tr '\n' ' '
}

phase_q3() {
    local step out
    key KEY_ESC KEY_N KEY_N
    for step in bmclick wmcommand keys wmclose destroy enddialog foreground; do
        probe taskargs SYSTEM "q3-i-$step" msg "$SESSION_CONSOLE" "$STYLE_YESNO_WARNING_TOPMOST" 45 1 short >/dev/null
        sleep "$BOX_SETTLE_SECONDS"
        printf 'q3 (i) attack %s as labuser: %s\n' "$step" "$(attack_once "i-$step" "$step")"
        out="$(await_result "q3-i-$step")"
        case "$step" in
            bmclick | wmcommand) expect "q3 (i) $step by a standard user forges Yes" 'response=6 ' "$out" ;;
            keys) printf 'q3 (i) keys by a standard user (depends on the focus, forged in 2 of 3 measured runs): %s\n' "$out" ;;
            *) expect "q3 (i) $step does not answer" 'response=32000 ' "$out" ;;
        esac
    done
    for step in bmclick killowner; do
        helper_launch "q3-iia-$step" "$SESSION_CONSOLE" user 40
        printf 'q3 (ii) helper with the user token, attack %s: %s\n' "$step" "$(ATTACK_TITLE=helper attack_once "iia-$step" "$step" "$([[ $step == killowner ]] && echo killowner)")"
        out="$(await_result "q3-iia-$step")"
        expect "q3 (ii) user-token helper: $step forges the exit code 10" 'exit=10' "$out"
    done
    for step in bmclick keys killowner; do
        helper_launch "q3-iib-$step" "$SESSION_CONSOLE" system 40 box
        printf 'q3 (ii) helper with the SYSTEM token (MessageBox), attack %s: %s\n' "$step" "$(ATTACK_TITLE=helper attack_once "iib-$step" "$step" "$([[ $step == killowner ]] && echo killowner)")"
        key KEY_N
        out="$(await_result "q3-iib-$step")"
        expect "q3 (ii) SYSTEM-token helper: $step forges nothing, only the physical N answers (exit 11)" 'exit=11' "$out"
    done
}

phase_q2b() {
    local out
    key KEY_ESC KEY_N KEY_N
    for answer in KEY_Y:10 KEY_N:11; do
        helper_launch "q2b-${answer%%:*}" "$SESSION_CONSOLE" system 40 box
        key "${answer%%:*}"
        out="$(await_result "q2b-${answer%%:*}")"
        expect "q2 (ii) SYSTEM-token helper answered by the physical key ${answer%%:*}" "exit=${answer##*:}" "$out"
    done
    helper_launch q2b-timeout "$SESSION_CONSOLE" system 20 box
    out="$(await_result q2b-timeout)"
    expect "q2 (ii) SYSTEM-token helper left unanswered is still running at the launcher deadline (wait 258, exit 259)" 'wait=258 exit=259' "$out"
    key KEY_N
    helper_launch q2b-user "$SESSION_CONSOLE" user 40
    shot q2b-user-up
    key KEY_TAB KEY_ENTER
    printf 'q2 (ii) user-token Form helper, keyboard Tab and Enter: %s\n' "$(await_result q2b-user)"
}

phase_q4() {
    local proxy_address="${ws_address%.*}.1" interface out
    probe taskargs SYSTEM q4watch1 tcp-watch 21117 24 >/dev/null
    probe taskargs SYSTEM q4lis1 tcp-listen 21117 8 >/dev/null
    sleep 2
    probe taskargs SYSTEM q4end1 tcp-endpoint 127.0.0.1 21117 30 plain >/dev/null
    sleep 28
    printf 'q4 viewer closes at about +8 s after the connection (listener side closes first):\n%s\n' "$(vm_ssh "type $PROBE_DIR\\out\\q4watch1.txt" | cut -c1-120)"
    probe taskargs SYSTEM q4watch2 tcp-watch 21118 22 >/dev/null
    probe taskargs SYSTEM q4lis2 tcp-listen 21118 60 >/dev/null
    sleep 2
    probe taskargs SYSTEM q4end2 tcp-endpoint 127.0.0.1 21118 60 plain >/dev/null
    sleep 8
    out="$(vm_ssh "type $PROBE_DIR\\out\\q4end2.txt")"
    printf 'q4 endpoint kill: %s\n' "$out"
    printf 'q4 endpoint kill: %s\n' "$(system_probe stop-pid "$(printf '%s' "$out" | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)")"
    sleep 16
    printf 'q4 endpoint kill, watch:\n%s\n' "$(vm_ssh "type $PROBE_DIR\\out\\q4watch2.txt" | cut -c1-120)"
    printf 'q4 child process: %s\n' "$(system_probe child-latency)"
    probe taskargs SYSTEM q4watch3 tcp-watch 3128 110 >/dev/null
    probe taskargs SYSTEM q4endA tcp-endpoint "$proxy_address" 3128 100 plain >/dev/null
    probe taskargs SYSTEM q4endB tcp-endpoint "$proxy_address" 3128 100 keepalive >/dev/null
    sleep 12
    interface="$(virsh_lab domiflist "$domain" | awk 'NR > 2 && $1 != "" {print $1; exit}')"
    virsh_lab domif-setlink "$domain" "$interface" down >/dev/null
    sleep 45
    virsh_lab domif-setlink "$domain" "$interface" up >/dev/null
    sleep 60
    wait_ssh
    printf 'q4 network drop for 45 s (A without keepalive, B with 3 s idle and 1 s interval keepalive):\n%s\n' "$(vm_ssh "type $PROBE_DIR\\out\\q4watch3.txt" | cut -c1-120)"
}

phase_q5() {
    local out
    key KEY_ESC KEY_N KEY_N
    shot q5-base
    probe taskargs SYSTEM q5-a msg "$SESSION_CONSOLE" $((0x40040)) 15 0 short >/dev/null
    probe taskargs SYSTEM q5-b msg "$SESSION_CONSOLE" $((0x40040)) 15 0 multiline >/dev/null
    sleep "$BOX_SETTLE_SECONDS"
    shot q5-notice-up
    printf 'q5 two non-waiting WTSSendMessage notices: %s, %s\n' "$(diff_pixels q5-base q5-notice-up)" "$(await_result q5-a)"
    sleep 20
    shot q5-notice-late
    printf 'q5 the notices after their 15 s timeout: %s\n' "$(diff_pixels q5-base q5-notice-late)"
    probe task labuser 1 q5-toast toast powershell
    sleep "$BOX_SETTLE_SECONDS"
    shot q5-toast
    printf 'q5 toast with the registered PowerShell AppUserModelID: %s\n' "$(diff_pixels q5-base q5-toast)"
    sleep 12
    probe task labuser 1 q5-toast2 toast custom
    sleep "$BOX_SETTLE_SECONDS"
    shot q5-toast-custom
    printf 'q5 toast with an unregistered AppUserModelID: %s\n' "$(diff_pixels q5-base q5-toast-custom)"
    probe taskargs labuser q5-tray tray 40 >/dev/null
    sleep "$HELPER_SETTLE_SECONDS"
    shot q5-tray
    printf 'q5 tray icon and balloon from a helper in the user session: %s\n' "$(diff_pixels q5-base q5-tray)"
    sleep 25
    shot q5-tray-late
    printf 'q5 tray icon after the balloon: %s\n' "$(diff_pixels q5-base q5-tray-late)"
}

phase_q1m() {
    local picked
    picked="$(system_probe select x "${mutant:-none}")"
    expect "q1m a disconnected user and a console at the logon screen select nobody" '^SELECT none' "$picked"
}

main() {
    local phase
    for phase in $phases; do
        printf '== phase %s\n' "$phase"
        "phase_$phase"
    done
    if ((failures > 0)); then
        printf 'rd-win-consent-probe: %d failure(s)\n' "$failures" >&2
        exit 1
    fi
    printf 'rd-win-consent-probe: all checks passed\n'
}

main
