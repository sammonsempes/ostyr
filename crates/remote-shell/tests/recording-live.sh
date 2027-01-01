#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/recording-live.sh <lab-state-dir>
# Live proof of the start of a recording on a datastore-pair lab: rshell_0013 on a populated table and applied twice, the refused edits, whole sessions
# written by the bridge into 0600 files, the reason of each end and a second close, the budget, the directory and link attacks as root and as a second user, and the budget plan with no ANALYZE.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: recording-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_recording_$$"
work="/home/$client_user/rshell-recording-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
client_ssh "mkdir -m 700 $work"
scp "${ssh_options[@]}" "$musl/rshell_recording" "$musl/shell_record" "$here/crates/remote-shell/tests/recording-live-remote.sh" "$client_user@$client_address:$work/"
client_ssh "WORK=$work DATABASE=$database bash $work/recording-live-remote.sh"
echo "psql read-back:"
datastore_ssh "sudo -u postgres psql -At -d $database -c \"SELECT tenant, session_id, close_reason, recording_bytes, recording_file_bytes, recording_deleted_at, left(encode(recording_hash, 'hex'), 12) FROM remote_shell_sessions WHERE session_id !~ '^f-' OR session_id = 'f-1' ORDER BY tenant, session_id\""
ends="$(datastore_ssh "sudo -u postgres psql -At -d $database -c \"SELECT right(session_id, 1), close_reason, octet_length(recording_hash), recording_bytes = recording_file_bytes FROM remote_shell_sessions WHERE tenant = 'ends' ORDER BY session_id\"")"
wanted=$'8|frame_error|32|t\n9|user_close|32|t\na|channel_dead|32|t\nb|channel_dead|32|t\nc|channel_dead|32|t\nd|agent_exit|32|t'
if [[ "$ends" != "$wanted" ]]; then echo "FAIL each row holds the reason of its end: got [$ends]"; exit 1; fi
echo "PASS each row holds the reason of its end"
negative="$(datastore_ssh "sudo -u postgres psql -At -d $database -c \"INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes) VALUES ('neg', 'n-1', 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'user_close', -1)\"" 2>&1 || true)"
if ! grep -q 'violates check constraint "remote_shell_sessions_file_bytes_range"' <<<"$negative"; then echo "FAIL a negative file size is refused: got [$negative]"; exit 1; fi
echo "PASS a negative file size is refused"
sql="$("$musl/rshell_recording" sql)"
echo "plan with 200000 rows of 20 tenants and no ANALYZE since the inserts:"
plan="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo -u postgres psql -At -d $database" <<SQL
ALTER TABLE remote_shell_sessions SET (autovacuum_enabled = false);
INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes)
  SELECT 'big' || (g % 20), 's-' || g, 'alice', 'host-1', 'INC-1', 1800000000, 1800000010, 'user_close', 1000 FROM generate_series(1, 200000) g;
BEGIN;
PREPARE used_plan (text, bigint, text) AS $sql;
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE used_plan('big7', 268435456, 's-7');
EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE used_plan('new-tenant', 268435456, 's-7');
ROLLBACK;
SQL
)"
echo "$plan"
if grep -q 'Seq Scan' <<<"$plan"; then echo "FAIL the budget reads the whole table"; exit 1; fi
echo "PASS the budget reads one tenant through an index"
