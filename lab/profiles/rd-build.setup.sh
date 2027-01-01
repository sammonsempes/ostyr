#!/usr/bin/env bash
# Usage: lab/profiles/rd-build.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once the VM answers SSH: fetches the pinned source archive and Rust tarball on the host (lab/rd-build-fetch.sh), copies them and
# lab/rd-build-vm.sh with the pins into the VM by scp, and runs the VM script (packages, Rust, clone, tree comparison, hbb_common, cargo fetch).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly USAGE="usage: rd-build.setup.sh <lab-state-dir> <lab-prefix>"
readonly SCP_TIMEOUT_SECONDS=900
readonly SETUP_TIMEOUT_SECONDS=5400
readonly FETCH_TIMEOUT_SECONDS=2400
readonly REMOTE_DIR="/tmp/rd-build"

lab_state="${1:?$USAGE}"
: "${2:?$USAGE}"
read -r _ user address < <(awk '$1 == "build"' "$lab_state/vms.txt")
[[ -n "${address:-}" ]] || die "vms.txt lacks the build VM"

mapfile -t artefacts < <(timeout "$FETCH_TIMEOUT_SECONDS" "$LAB_DIR/rd-build-fetch.sh" "$lab_state/rd-build-cache")
[[ "${#artefacts[@]}" -eq 3 ]] || die "rd-build-fetch.sh printed ${#artefacts[@]} paths, expected 3"
pins="${RD_BUILD_PINS:-$LAB_DIR/rd-build-pins.env}"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
timeout "$SCP_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" "rm -rf $REMOTE_DIR && mkdir -p $REMOTE_DIR"
timeout "$SCP_TIMEOUT_SECONDS" scp "${ssh_options[@]}" -q -r "${artefacts[@]}" "$LAB_DIR/rd-build-vm.sh" "$pins" "$user@$address:$REMOTE_DIR/"
remote_command="cd $REMOTE_DIR && RD_BUILD_PINS=$REMOTE_DIR/$(basename "$pins") bash rd-build-vm.sh"
remote_command+=" $REMOTE_DIR/$(basename "${artefacts[0]}") $REMOTE_DIR/$(basename "${artefacts[1]}") $REMOTE_DIR/work $REMOTE_DIR/$(basename "${artefacts[2]}")"
timeout "$SETUP_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" "$remote_command" | tee "$lab_state/rd-build-setup.txt"
grep -q '^rd-build: ready' "$lab_state/rd-build-setup.txt" || die "the VM script did not report ready"
log "rd-build ready on $address: source tree ~/rustdesk, Rust 1.75 at /opt/rust/bin"
