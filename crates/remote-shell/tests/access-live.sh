#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/access-live.sh <lab-state-dir>
# Live check of the access-request routes on a datastore-pair lab (e2e-linux): two rshell_api instances (tenants a and b) serve a scratch database on the client VM with
# custom roles and local accounts, curl drives the routes, and auto_explain on the datastore proves the plans of the production statements under stale statistics.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: access-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_access_$$"
work="/tmp/rshell-access-$$"
port_base=$((20000 + $$ % 20000))
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_phase() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "WORK=$work DATABASE=$database PORT_BASE=$port_base bash $work/access-live-remote.sh $1"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists $database" || true' EXIT
ssh -n "${ssh_options[@]}" "$client_user@$client_address" "mkdir -p -m 700 $work && chmod 700 $work"
for binary in rshell_api rshell_request rshell_command rshell_approval; do scp "${ssh_options[@]}" "$musl/$binary" "$client_user@$client_address:$work/$binary"; done
scp "${ssh_options[@]}" "$musl/../ostyr-auth" "$client_user@$client_address:$work/ostyr-auth"
scp "${ssh_options[@]}" "$here/crates/remote-shell/tests/access-live-remote.sh" "$client_user@$client_address:$work/access-live-remote.sh"

client_phase setup
client_phase routes
client_phase attacks
client_phase command
client_phase seed
datastore_ssh "sudo -u postgres psql -Atc \"ALTER DATABASE $database SET session_preload_libraries = 'auto_explain'\" -c \"ALTER DATABASE $database SET auto_explain.log_min_duration = 0\" -c \"ALTER DATABASE $database SET auto_explain.log_analyze = on\" -c \"ALTER DATABASE $database SET auto_explain.log_buffers = on\" -c \"ALTER DATABASE $database SET auto_explain.log_nested_statements = on\""
mark="$(datastore_ssh "sudo wc -l /var/log/postgresql/postgresql-16-main.log" | cut -d" " -f1)"
client_phase plans
sleep 2
datastore_ssh "sudo tail -n +$((mark + 1)) /var/log/postgresql/postgresql-16-main.log" >"$lab_state/access-plans-$$.log"
echo "== plans captured by auto_explain ($(wc -l <"$lab_state/access-plans-$$.log") lines)"
echo "== plan checks"
block_with() { awk -v needle="$2" '/^20[0-9][0-9]-/ { if (index(block, needle) > 0 && block ~ /plan:/) { print block; found = 1; exit } block = "" } { block = block "\n" $0 } END { if (!found && index(block, needle) > 0 && block ~ /plan:/) print block }' "$1"; }
pending_plan="$(block_with "$lab_state/access-plans-$$.log" 'requester <> ')"
count_plan="$(block_with "$lab_state/access-plans-$$.log" 'p_per_tenant')"
requester_plan="$(block_with "$lab_state/access-plans-$$.log" 'p_per_requester')"
command_plan="$(block_with "$lab_state/access-plans-$$.log" "command_summary FROM remote_shell_requests")"
for name in pending count requester command; do
    variable="${name}_plan"
    echo "-- $name plan"; echo "${!variable}" | sed 's/^[^]]*] //' | cut -c1-220
done
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; plan_failures=$((plan_failures + 1)); fi; }
buffers_of() { grep -o 'Buffers: shared hit=[0-9]*' <<<"$1" | head -1 | grep -o '[0-9]*$'; }
plan_failures=0
for name in pending count requester command; do variable="${name}_plan"; check "the $name plan was captured" 1 "$(grep -c 'Index' <<<"${!variable}" | awk '{print ($1 > 0) ? 1 : 0}')"; done
check "pending list plan rides remote_shell_requests_pending_kind" 1 "$(grep -c 'remote_shell_requests_pending_kind' <<<"$pending_plan" | awk '{print ($1 > 0) ? 1 : 0}')"
check "pending list reads under 50 buffers" 1 "$(awk -v n="$(buffers_of "$pending_plan")" 'BEGIN {print (n < 50) ? 1 : 0}')"
check "tenant count has the created_at range on every kind arm" 3 "$(grep -c "Index Cond: ((tenant = 'big'::text) AND (kind = '[a-z]*'::text) AND (created_at >" <<<"$count_plan")"
check "tenant count reads under 50 buffers" 1 "$(awk -v n="$(buffers_of "$count_plan")" 'BEGIN {print (n < 50) ? 1 : 0}')"
check "command pending list rides remote_shell_requests_pending_kind" 1 "$(grep -c 'remote_shell_requests_pending_kind' <<<"$command_plan" | awk '{print ($1 > 0) ? 1 : 0}')"
check "command pending list reads under 50 buffers" 1 "$(awk -v n="$(buffers_of "$command_plan")" 'BEGIN {print (n < 50) ? 1 : 0}')"
check "requester count reads under 50 buffers" 1 "$(awk -v n="$(buffers_of "$requester_plan")" 'BEGIN {print (n < 50) ? 1 : 0}')"
for plan in "$pending_plan" "$count_plan" "$requester_plan" "$command_plan"; do check "no Seq Scan in a statement plan" 0 "$(grep -c 'Seq Scan' <<<"$plan" || true)"; done
[[ "$plan_failures" -eq 0 ]]
