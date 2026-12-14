#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/command-live.sh <lab-state-dir>
# Live proof of the command request on a datastore-pair lab: a scratch database, the rshell_command example, concurrent consumes, caps and plans.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: command-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_command_$$"
work="/tmp/rshell-command-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true' EXIT
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "mkdir -p $work"
scp "${ssh_options[@]}" "$musl/rshell_command" "$client_user@$client_address:$work/rshell_command"
scp "${ssh_options[@]}" "$musl/rshell_request" "$client_user@$client_address:$work/rshell_request"
scp "${ssh_options[@]}" "$here/crates/remote-shell/tests/command-live-remote.sh" "$client_user@$client_address:$work/command-live-remote.sh"
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "WORK=$work DATABASE=$database bash $work/command-live-remote.sh"
