#!/usr/bin/env bash
# Usage: crates/cloud-cost/tests/live-service.sh <task-id> [bin-dir]
# Live proof (T989B) on a datastore-pair lab: the ostyr-cost service on the client VM against Garage (S3), ClickHouse and PostgreSQL of the datastore VM.
# bin-dir holds the musl ostyr-cost binary and the cost_read example (default target/x86_64-unknown-linux-musl/debug).
# Stages (live-service.remote.sh): setup (or reset: state only), A two rounds with hostile and flooding objects, a budget alert and the reload
# attacks; B SIGTERM during a load; C-down and C-up ClickHouse stopped and started here, on the datastore VM; E then E-page the alert of tenant lab
# on GET /alerts of the web UI (needs the e2e-linux setup with E2E_ONLY=1 first).
# Every ssh, scp, curl and remote run is bounded by the constants below, so a dead peer ends the script with a named failure.
set -euo pipefail

readonly SSH_CONNECT_TIMEOUT_SECONDS=10
readonly SSH_ALIVE_INTERVAL_SECONDS=5
readonly SSH_ALIVE_COUNT_MAX=3
readonly REMOTE_STEP_TIMEOUT_SECONDS=120
readonly REMOTE_STAGE_TIMEOUT_SECONDS=900

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

task_id="${1:?usage: live-service.sh <task-id> [bin-dir]}"
bin_dir="${2:-$REPO_DIR/target/x86_64-unknown-linux-musl/debug}"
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

stages="${STAGES:-setup A B C-down C-up}"
case " $stages " in
    *" setup "*) client "rm -rf /tmp/t989b && mkdir /tmp/t989b" ;;
    *) client "mkdir -p /tmp/t989b" ;;
esac
timeout "$REMOTE_STEP_TIMEOUT_SECONDS" scp "${ssh_options[@]}" "$bin_dir/ostyr-cost" "$bin_dir/examples/cost_read" \
    "$(dirname "${BASH_SOURCE[0]}")/live-service.remote.sh" "$client_user@$client_address:/tmp/t989b/"
web_alerts_page() {
    local cookie_jar="$lab_state/t989b-cookies" web_url="https://$datastore_address:7445" token page
    web_curl() {
        curl --fail --silent --show-error --max-time "$REMOTE_STEP_TIMEOUT_SECONDS" --cacert "$lab_state/e2e-stage/pki/platform.pem" \
            --cookie "$cookie_jar" --cookie-jar "$cookie_jar" "$@"
    }
    rm -f "$cookie_jar"
    token="$(web_curl "$web_url/login" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n 1)"
    web_curl --output /dev/null --data-urlencode "csrf=$token" --data-urlencode "username=analyst" --data-urlencode "password=Lab-Analyst-Pass-1" "$web_url/login"
    page="$(web_curl "$web_url/alerts")"
    rm -f "$cookie_jar"
    grep -o 'Budget cloud reached 50% of its monthly amount in [0-9-]*' <<<"$page" | head -n 1 || { printf 'FAIL the budget alert is not on /alerts\n' >&2; exit 1; }
    printf 'ok the budget alert is on GET /alerts of the web UI\n'
}

for stage in $stages; do
    printf '=== stage %s\n' "$stage"
    if [[ "$stage" == "E-page" ]]; then
        web_alerts_page
        continue
    fi
    case "$stage" in
        C-down) datastore "sudo systemctl stop clickhouse-server" ;;
        C-up) datastore "sudo systemctl start clickhouse-server" ;;
        D-down) datastore "sudo systemctl stop postgresql@16-main" ;;
        D-up) datastore "sudo systemctl start postgresql@16-main" ;;
    esac
    client "bash /tmp/t989b/live-service.remote.sh $stage"
done
printf 'PASS: every stage answered\n'
