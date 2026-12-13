#!/usr/bin/env bash
# Usage: crates/remote-desktop/tests/claim-live.sh <lab-state-dir>
# Live proof of the claim compare-and-set on a datastore-pair lab (real PostgreSQL): build the musl examples first (rdesk_register, rdesk_claim).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: claim-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rdesk_claim_$$"
work="/tmp/rdesk-claim-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "mkdir -p $work"
for file in "$musl/rdesk_register" "$musl/rdesk_claim" "$here/crates/remote-desktop/tests/claim-live-remote.sh"; do
    scp "${ssh_options[@]}" "$file" "$client_user@$client_address:$work/"
done
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "WORK=$work DATABASE=$database bash $work/claim-live-remote.sh"
