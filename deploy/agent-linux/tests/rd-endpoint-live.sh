#!/usr/bin/env bash
# Usage: deploy/agent-linux/tests/rd-endpoint-live.sh <task-id> <endpoint binary> <phase> [arguments]      (host side, on a booted rustdesk-measure lab whose device ran
# lab/tests/rd-linux-consent-probe.sh <task-id> setup). Copies install.sh, the pinned endpoint binary and the relay's hbbs public key to the device VM and runs
# rd-endpoint-live-device.sh <phase> there as root; phase relay-log prints the hbbs lines of the relay VM. The binary must be the pinned build (its SHA-256 is in install.sh);
# RD_LIVE_DIGEST=<sha256> replaces that constant in the copy sent to the VM, for a dry run with another build (never the proof).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: rd-endpoint-live.sh <task-id> <binary> <phase> [arguments]"
readonly SSH_TIMEOUT=900
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly RELAY_KEY_FILE=/var/lib/rustdesk/id_ed25519.pub
readonly RENDEZVOUS_PORT=21116
readonly RELAY_PORT=21117

task_id="${1:?$USAGE}"
binary="${2:?$USAGE}"
phase="${3:?$USAGE}"
shift 3
lab_state="$(state_dir "$task_id")"
read -r _ user device_address < <(awk '$1 == "device"' "$lab_state/vms.txt")
read -r _ _ relay_address < <(awk '$1 == "relay"' "$lab_state/vms.txt")
[[ -n "${device_address:-}" && -n "${relay_address:-}" && -f "$binary" ]] || die "$USAGE"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

on_vm() {
    local address="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "$user@$address" "$@"
}

stage_inputs() {
    local scratch
    scratch="$(mktemp -d "$REPO_DIR/target/rd-live.XXXXXX")"
    on_vm "$relay_address" "sudo cat $RELAY_KEY_FILE" >"$scratch/hbbs.pub"
    cp "$HERE/../install.sh" "$scratch/install.sh"
    if [[ -n "${RD_LIVE_DIGEST:-}" ]]; then
        [[ "$RD_LIVE_DIGEST" =~ ^[0-9a-f]{64}$ ]] || die "RD_LIVE_DIGEST is not a SHA-256"
        sed -i "s/^readonly RD_BINARY_SHA256=.*/readonly RD_BINARY_SHA256=$RD_LIVE_DIGEST/" "$scratch/install.sh"
    fi
    cp "$binary" "$scratch/rustdesk"
    cp "$HERE/rd-endpoint-live-device.sh" "$scratch/device.sh"
    on_vm "$device_address" "rm -rf ~/rdlive; mkdir ~/rdlive"
    scp "${ssh_options[@]}" "$scratch/hbbs.pub" "$scratch/install.sh" "$scratch/rustdesk" "$scratch/device.sh" "$user@$device_address:rdlive/"
    on_vm "$device_address" "sudo rm -rf /srv/rd-input; sudo install -d -m 0755 -o root -g root /srv/rd-input; sudo cp ~/rdlive/hbbs.pub ~/rdlive/install.sh ~/rdlive/rustdesk /srv/rd-input/; \
        sudo install -m 0755 -o root -g root ~/rdlive/device.sh /srv/rd-device.sh"
    rm -rf "$scratch"
}

run_device() {
    local quoted=""
    local argument
    for argument in "$@"; do quoted+=" $(printf '%q' "$argument")"; done
    on_vm "$device_address" "sudo /srv/rd-device.sh$quoted"
}

pk_check() {
    local peer device_pk hbbs_pk
    peer="$(on_vm "$device_address" "cat /etc/ostyr/rd-peer-id" | tail -n 1)"
    device_pk="$(run_device pk_hex | tail -n 1)"
    hbbs_pk="$(on_vm "$relay_address" "sudo journalctl -u rustdesk-hbbs --no-pager -o cat | grep -F 'update_pk $peer ' | tail -n 1" |
        python3 -I -c 'import ast, re, sys
line = sys.stdin.read()
literals = re.findall(r"b\"(?:[^\"\\]|\\.)*\"", line)
print(ast.literal_eval(literals[-1]).hex())')"
    printf 'peer %s\ndevice key pair public half %s\nhbbs update_pk public key  %s\n' "$peer" "$device_pk" "$hbbs_pk"
    [[ "$device_pk" =~ ^[0-9a-f]{64}$ && "$device_pk" == "$hbbs_pk" ]] && echo "ok   the public key hbbs holds is the installed one" || { echo "FAIL the public keys differ"; return 1; }
}

case "$phase" in
pk-check) pk_check ;;
stage) stage_inputs ;;
prep) run_device prep ;;
install) run_device install "$relay_address:$RENDEZVOUS_PORT" "$relay_address:$RELAY_PORT" "$@" ;;
relay-log) on_vm "$relay_address" "sudo journalctl -u rustdesk-hbbs --no-pager | tail -n 40 | cut -c1-240" ;;
show | probe | squat | uninstall | undrop) run_device "$phase" ;;
drop) run_device drop "$@" ;;
raw) on_vm "$device_address" "$*" ;;
*) die "$USAGE (phases: pk-check stage prep install show probe squat uninstall drop undrop relay-log raw)" ;;
esac
