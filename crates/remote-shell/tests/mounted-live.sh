#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/mounted-live.sh <lab-state-dir>
# Live proof of recordings_mounted on an ubuntu-docker lab, from a container like the platform's (uid 65532, read-only root, no capability):
# volume, host folder, image directory, inner folder, tmpfs, lazy umount, mount over, links, mode 0 and 1 000 calls. Needs the musl release example shell_mounted.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: mounted-live.sh <lab-state-dir>}"
read -r _ user address < <(awk '$1 ~ /ubuntu$/' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
work="/home/$user/mounted-proof-$$"
ssh -n "${ssh_options[@]}" "$user@$address" "mkdir -m 700 $work"
scp "${ssh_options[@]}" "$here/target/x86_64-unknown-linux-musl/release/examples/shell_mounted" "$here/crates/remote-shell/tests/mounted-live-remote.py" "$user@$address:$work/"
ssh -n "${ssh_options[@]}" "$user@$address" "sudo python3 $work/mounted-live-remote.py $work/shell_mounted"
