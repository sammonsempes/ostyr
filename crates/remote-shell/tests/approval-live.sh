#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/approval-live.sh <lab-state-dir>
# Live proof of the approval store on a datastore-pair lab: a scratch database, the approval and request examples, concurrent approvals, the cap, the purge and plans.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: approval-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_approval_$$"
work="/tmp/rshell-approval-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true' EXIT
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "mkdir -p $work"
for binary in rshell_request rshell_approval; do
    scp "${ssh_options[@]}" "$musl/$binary" "$client_user@$client_address:$work/$binary"
done
scp "${ssh_options[@]}" "$here/crates/remote-shell/tests/approval-live-remote.sh" "$client_user@$client_address:$work/approval-live-remote.sh"
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "WORK=$work DATABASE=$database bash $work/approval-live-remote.sh"
