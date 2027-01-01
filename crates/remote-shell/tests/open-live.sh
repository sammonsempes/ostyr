#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/open-live.sh <lab-state-dir>
# Live proof of POST /remote-shell/sessions on an e2e-linux or datastore-pair lab: real PostgreSQL (scratch database), a real command-issue issuer
# with a shell key, the musl example rshell_open on the client VM, then the agent-command verifier (command_tool) accepts the signed order.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: open-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_open_$$"
work="/home/$client_user/rshell-open-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
client_ssh "mkdir -m 700 $work"
scp "${ssh_options[@]}" "$musl/rshell_open" "$musl/command_tool" "$here/crates/remote-shell/tests/open-live-remote.sh" "$client_user@$client_address:$work/"
client_ssh "WORK=$work DATABASE=$database bash $work/open-live-remote.sh"
