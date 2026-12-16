#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/net-service-readonly.sh <task-id> <binary> <leak|nopush|closed> <phase ...>
# (host side, on a booted rustdesk-measure lab whose device already ran the consent probe `setup restore q4`, so the stock deb, the relay options and a plain hbbr are in place;
# the lab user `second` (uid 1001) comes from that probe.) RD3B-S2e-B: proves what 0023-service-read-only and 0024-no-config-push cut, by installing <binary> over the device's
# endpoint and driving lab/tests/rd-ipc-measure.sh. Modes: leak = the series through 0022 or the drop-0023 build (a push from uid 1000 reaches root and, after a fast user switch,
# uid 1001), nopush = 0023 without 0024 (the push is refused at root and the user server keeps sending it, so the refusal line rises), closed = the full series (nothing reaches
# root, root's refusal line never appears in normal operation). Phases: install, provision (root's relay options again after a leak run), attack (shim: marker and 1 MB value, then the fast user switch to uid 1001 and its pull),
# quiet (120 s: registrations, no refusal line, a right-password session opens), option (the user writes an option and an id over its own IPC, 120 s), restore. Each check prints ok or FAIL.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: net-service-readonly.sh <task-id> <binary> <leak|nopush|closed> <install|provision|attack|quiet|option|restore ...>"
readonly SSH_TIMEOUT=300
readonly POLL_DELAY_SECONDS=3
readonly POLL_ATTEMPTS=40
readonly QUIET_SECONDS=120
readonly AUTHORIZED_BYTES=2000
readonly BIG_BYTES=1000000
readonly REFUSAL_LINE='refused a write on the _service channel'
readonly MARKER_KEY='ostyr-measure-marker'
readonly ROOT_TOML=/root/.config/rustdesk/RustDesk2.toml
readonly SECOND_TOML=/home/second/.config/rustdesk/RustDesk2.toml

task_id="${1:?$USAGE}"
binary="${2:?$USAGE}"
mode="${3:?$USAGE}"
shift 3
[[ "$mode" =~ ^(leak|nopush|closed)$ && -f "$binary" ]] || die "$USAGE"
phases="${*:?$USAGE}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
measure="$here/../../../lab/tests/rd-ipc-measure.sh"
probe="$here/../../../lab/tests/rd-linux-consent-probe.sh"
lab_state="$(state_dir "$task_id")"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
failures=0

say() { printf '%s\n' "$*"; }

read_vm() { awk -v name="$1" '$1 == name {print $3}' "$lab_state/vms.txt"; }

vm() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$(read_vm device)" "$@"; }

check() {
    local description="$1"
    shift
    if "$@"; then say "ok   $description"; else say "FAIL $description"; failures=$((failures + 1)); fi
}

root_lines() {
    vm "sudo find /root/.local/share/logs -name '*.log' -exec cat {} + 2>/dev/null | grep -c -F -- '$1' || true"
}

root_marker_lines() { vm "sudo grep -c -F -- '$MARKER_KEY' $ROOT_TOML || true"; }

root_size() { vm "sudo stat -c %s $ROOT_TOML"; }

second_marker_lines() { vm "sudo grep -c -F -- '$MARKER_KEY' $SECOND_TOML 2>/dev/null || true"; }

relay_bytes() { vm "ss -H -tin state established 'dport = :21117' | grep -o 'bytes_sent:[0-9]*' | cut -d: -f2 | sort -n | tail -n 1" || true; }

zero() { [[ "$1" == 0 ]]; }

atleast_one() { [[ "$1" -ge 1 ]]; }

phase_install() {
    local target
    target="$(vm 'readlink -f /usr/bin/rustdesk')"
    vm 'sudo systemctl stop rustdesk; sudo pkill -x rustdesk; true'
    timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "ubuntu@$(read_vm device)" "sudo tee $target >/dev/null" <"$binary"
    "$measure" "$task_id" clean | tail -n 2
    say "== install ($mode): device binary sha256 $(vm "sha256sum $target" | cut -d' ' -f1)"
}

shim_push() {
    vm "sudo -u '#1000' env RD_PUSH_SOCKET=/tmp/RustDesk-service/ipc_service RD_PUSH_MODE=$1 LD_PRELOAD=/tmp/rdm/rd-service-push.so /usr/share/rustdesk/rustdesk --version" 2>&1 | sed 's/^/    /'
}

phase_provision() {
    local relay key
    relay="$(read_vm relay)"
    key="$(timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$relay" 'sudo cat /var/lib/rustdesk/id_ed25519.pub')"
    vm "sudo rustdesk --option custom-rendezvous-server $relay; sudo rustdesk --option relay-server $relay; sudo rustdesk --option key '$key'; \\
        sudo rustdesk --option approve-mode password; sudo rustdesk --option allow-always-relay Y"
    vm 'sudo systemctl restart rustdesk; sleep 10; true' || true
    say "== provision: root options reset (custom-rendezvous-server $relay)"
}

phase_attack() {
    local before_lines after_lines size
    before_lines="$(root_lines "$REFUSAL_LINE")"
    say "== attack ($mode): the shim as uid 1000 pushes SyncConfig(Some) to the root service (marker, then 1 MB), root refusal lines before: $before_lines"
    "$measure" "$task_id" m3 | sed 's/^/  /' | cut -c1-220
    after_lines="$(root_lines "$REFUSAL_LINE")"
    size="$(root_size)"
    say "  root marker lines $(root_marker_lines), root RustDesk2.toml size $size, refusal lines after $after_lines"
    if [[ "$mode" == leak ]]; then
        check "the marker reaches root's toml" atleast_one "$(root_marker_lines)"
        check "the 1 MB value reaches root's toml" test "$size" -gt "$BIG_BYTES"
    else
        check "no marker reaches root's toml" zero "$(root_marker_lines)"
        check "root's toml stays small after the 1 MB push" test "$size" -lt "$BIG_BYTES"
        check "root logged the refusal line" atleast_one "$((after_lines - before_lines))"
    fi
    "$measure" "$task_id" clean | tail -n 1
    say "== attack ($mode): a small marker again, then the fast user switch to uid 1001 (its --server pulls what root holds)"
    shim_push marker
    say "  root marker lines $(root_marker_lines)"
    "$probe" "$task_id" q1d | grep -E 'FAIL|ok ' | sed 's/^/  /' | head -n 6 || true
    sleep "$((POLL_DELAY_SECONDS * 10))"
    say "  uid 1001 toml marker lines $(second_marker_lines), root toml size now $(root_size)"
    if [[ "$mode" == leak ]]; then
        check "the marker reaches uid 1001's config" atleast_one "$(second_marker_lines)"
    else
        check "no marker reaches uid 1001's config" zero "$(second_marker_lines)"
        check "control: uid 1001's server did pull root's options (approve-mode is there)" atleast_one "$(vm "sudo grep -c -F -- 'approve-mode' $SECOND_TOML || true")"
    fi
}

phase_quiet() {
    local before after bytes
    before="$(root_lines "$REFUSAL_LINE")"
    say "== quiet ($mode): $QUIET_SECONDS s of normal operation, root refusal lines before: $before"
    sleep "$QUIET_SECONDS"
    after="$(root_lines "$REFUSAL_LINE")"
    say "  root refusal lines after: $after"
    check "no refusal line in normal operation" zero "$((after - before))"
    "$measure" "$task_id" m6 | grep -E 'relay bytes' | sed 's/^/  /'
    bytes="$(relay_bytes)"
    check "a right-password viewer reaches the device by its id and opens a session (registered at hbbs; bytes $bytes)" test "${bytes:-0}" -gt "$AUTHORIZED_BYTES"
}

phase_option() {
    local before after
    before="$(root_lines "$REFUSAL_LINE")"
    say "== option ($mode): uid 1000 writes an option and an id over its own IPC, then $((POLL_DELAY_SECONDS * POLL_ATTEMPTS)) s"
    "$measure" "$task_id" m2 | sed 's/^/  /' | cut -c1-220
    after="$(root_lines "$REFUSAL_LINE")"
    say "  root refusal lines delta $((after - before)), root marker lines $(root_marker_lines)"
    check "the user's option does not reach root's toml" zero "$(vm "sudo grep -c -F -- 'ostyr-m2' $ROOT_TOML || true")"
    if [[ "$mode" == nopush ]]; then
        check "the user server keeps pushing and root refuses (the line rises)" atleast_one "$((after - before))"
    else
        check "root's refusal line count stays 0 (the user server never pushes)" zero "$((after - before))"
    fi
}

phase_restore() { "$probe" "$task_id" restore | tail -n 1; }

for phase in $phases; do
    case "$phase" in
    install | provision | attack | quiet | option | restore) "phase_$phase" ;;
    *) die "$USAGE" ;;
    esac
done
say "failures: $failures"
exit $((failures > 0))
