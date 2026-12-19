#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/claim-live.sh <lab-state-dir>
# Live proof of the shell claim statement on a datastore-pair lab: rshell_claim migrates a populated scratch database to rshell_0011, races two claims on
# one session and runs the refusals and trigger checks; psql on the datastore then reads the rows back.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: claim-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_claim_$$"
work="/home/$client_user/rshell-claim-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
client_ssh "mkdir -m 700 $work"
scp "${ssh_options[@]}" "$musl/rshell_claim" "$here/crates/remote-shell/tests/claim-live-remote.sh" "$client_user@$client_address:$work/"
client_ssh "WORK=$work DATABASE=$database bash $work/claim-live-remote.sh"
sql="$("$musl/rshell_claim" --sql)"
echo "plan with 200000 rows of one tenant and no ANALYZE since the inserts:"
plan="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo -u postgres psql -At -d $database" <<SQL
INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at)
  SELECT 'big', 's-' || g, 'alice' || (g % 50), 'host-1', 'INC-1', 1800000000 FROM generate_series(1, 200000) g;
INSERT INTO remote_shell_signed (tenant, session_id, agent_id, approvers, max_seconds, idle_seconds, issued_at, expires_at, key_id)
  SELECT 'big', 's-' || g, 'pc-' || (g % 7), 'bob', 3600, 900, 1800000000, 1800000070, 'shell-1' FROM generate_series(1, 200000) g;
BEGIN;
PREPARE claim_plan (text, text, text, bigint) AS $sql;
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE claim_plan('big', 's-777', 'pc-0', 1800000010);
ROLLBACK;
SQL
)"
echo "$plan"
grep -q 'Index Scan using remote_shell_sessions_pkey' <<<"$plan" && grep -q 'Bitmap Index Scan on remote_shell_signed_pkey' <<<"$plan" || { echo "FAIL the claim plan is not two primary key lookups"; exit 1; }
echo "PASS the claim plan is two primary key lookups"
echo "psql read-back:"
datastore_ssh "sudo -u postgres psql -At -d $database -c \"SELECT tenant, session_id, claimed_at, closed_at, close_reason FROM remote_shell_sessions ORDER BY tenant, session_id\""
datastore_ssh "sudo -u postgres psql -At -d $database -c \"SELECT count(*) FROM remote_shell_sessions WHERE claimed_at IS NOT NULL\""
