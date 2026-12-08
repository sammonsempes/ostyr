#!/usr/bin/env bash
# Usage: crates/cloud-cost/tests/live-heartbeat.sh <task-id> [bin-dir]
# Live proof (T1198) on a datastore-pair lab: the ostyr-cost heartbeat read by ostyr-healthcheck file-age on the client VM.
# It first runs live-service.sh setup (the service files and the state), then: a bad gzip object leaves the heartbeat fresh, a bad S3 key leaves it
# missing, PostgreSQL stopped on the datastore VM makes it stale, PostgreSQL started makes it fresh again.
# bin-dir holds the musl ostyr-cost, ostyr-healthcheck and examples/cost_read (default target/x86_64-unknown-linux-musl/debug).
set -euo pipefail

readonly SSH_CONNECT_TIMEOUT_SECONDS=10
readonly SSH_ALIVE_INTERVAL_SECONDS=5
readonly SSH_ALIVE_COUNT_MAX=3
readonly REMOTE_STEP_TIMEOUT_SECONDS=120
readonly REMOTE_STAGE_TIMEOUT_SECONDS=900

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

task_id="${1:?usage: live-heartbeat.sh <task-id> [bin-dir]}"
bin_dir="${2:-$REPO_DIR/target/x86_64-unknown-linux-musl/debug}"
here="$(dirname "${BASH_SOURCE[0]}")"
lab_state="$(state_dir "$task_id")"
read -r _ client_user client_address < <(grep '^client ' "$lab_state/vms.txt")
read -r _ datastore_user datastore_address < <(grep '^datastore ' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ConnectTimeout="$SSH_CONNECT_TIMEOUT_SECONDS" -o ServerAliveInterval="$SSH_ALIVE_INTERVAL_SECONDS" -o ServerAliveCountMax="$SSH_ALIVE_COUNT_MAX")

client() {
    timeout "$REMOTE_STAGE_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"
}
datastore() {
    timeout "$REMOTE_STEP_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"
}

client "pkill -x ostyr-cost || true"
STAGES=setup bash "$here/live-service.sh" "$task_id" "$bin_dir"
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" scp "${ssh_options[@]}" "$bin_dir/ostyr-cost" "$bin_dir/ostyr-healthcheck" "$here/live-heartbeat.remote.sh" \
    "$client_user@$client_address:/tmp/t989b/"
for stage in prep good badkey inside symca flink svclink leaflink credlink credreload pg-start; do
    printf '=== stage %s\n' "$stage"
    client "bash /tmp/t989b/live-heartbeat.remote.sh $stage"
done
printf '=== PostgreSQL stopped on the datastore VM\n'
datastore "sudo systemctl stop postgresql@16-main"
printf '=== stage pg-wait-stale\n'
client "bash /tmp/t989b/live-heartbeat.remote.sh pg-wait-stale"
printf '=== PostgreSQL started on the datastore VM\n'
datastore "sudo systemctl start postgresql@16-main"
printf '=== stage pg-wait-fresh\n'
client "bash /tmp/t989b/live-heartbeat.remote.sh pg-wait-fresh"
client "bash /tmp/t989b/live-heartbeat.remote.sh leak"
printf 'PASS: every stage answered\n'
