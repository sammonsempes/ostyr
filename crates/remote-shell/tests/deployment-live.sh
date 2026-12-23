#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/deployment-live.sh <lab-state-dir>
# Live proof of the deployment request on a datastore-pair lab (e2e-linux): the migration on a populated table, two rshell_api instances (tenants a and b), curl and psql attacks, caps and plans.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: deployment-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_deployment_$$"
work="/tmp/rshell-deployment-$$"
port_base=$((20000 + $$ % 20000))
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
client_phase() {
    echo "=== phase $1"
    client_ssh "WORK=$work DATABASE=$database PORT_BASE=$port_base bash $work/deployment-live-remote.sh $1" || failed=1
}

failed=0
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
client_ssh "mkdir -p -m 700 $work && chmod 700 $work"
for binary in rshell_api rshell_request rshell_command rshell_approval rshell_deployment; do scp "${ssh_options[@]}" "$musl/$binary" "$client_user@$client_address:$work/$binary"; done
scp "${ssh_options[@]}" "$musl/../ostyr-auth" "$client_user@$client_address:$work/ostyr-auth"
scp "${ssh_options[@]}" "$here/crates/remote-shell/tests/deployment-live-remote.sh" "$client_user@$client_address:$work/deployment-live-remote.sh"
for phase in setup migration serve routes attacks caps store plans; do client_phase "$phase"; done
echo "live proof failed=$failed"
exit "$failed"
