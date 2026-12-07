#!/usr/bin/env bash
# Usage: crates/siem-ingest/tests/live-heartbeat-t1179/live-heartbeat.sh <lab-state-dir>   (lab: LAB_PROFILE=e2e-linux lab/up.sh <task>)
# Live proof (T1179) on the datastore VM of an e2e-linux lab: the musl ostyr-siem-ingest with a heartbeat file, read back by ostyr-healthcheck file-age.
# Needs target/x86_64-unknown-linux-musl/release/{ostyr-siem-ingest,ostyr-healthcheck}. Every line of the remote script is a check; it exits 1 on any FAIL.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
lab_state="${1:?usage: live-heartbeat.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
for binary in ostyr-siem-ingest ostyr-healthcheck; do
    [[ -x "$release/$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p siem-ingest -p healthcheck" >&2; exit 2; }
done

ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "mkdir -p /tmp/t1179"
scp "${ssh_options[@]}" "$release/ostyr-siem-ingest" "$release/ostyr-healthcheck" "$here/crates/siem-ingest/tests/live-heartbeat-t1179/live-heartbeat.remote.sh" \
    "$datastore_user@$datastore_address:/tmp/t1179/"
ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo bash /tmp/t1179/live-heartbeat.remote.sh ${2:-all}"
