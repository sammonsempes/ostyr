#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/read-live.sh <lab-state-dir>
# Live proof of the audited read and of the close of abandoned sessions on a datastore-pair lab: a real session written by the bridge and read back,
# the refused reads, open sessions judged by their own signed bounds, stale sessions with a torn, missing, empty, foreign, linked, piped and 4 GiB file on the real register, the CHECKs, and the plans of the open list and of the close on stale statistics.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: read-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_read_$$"
work="/home/$client_user/rshell-read-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
on() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
sql() { ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo -u postgres psql -At -v ON_ERROR_STOP=1 -d $database" <<<"$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
on "mkdir -m 700 $work $work/rec"
scp "${ssh_options[@]}" "$musl/rshell_recording" "$musl/rshell_retention" "$musl/shell_record" "$musl/shell_read" "$client_user@$client_address:$work/"
on "sudo cat /etc/ostyr-lab/datastore.env >$work/env; chmod 600 $work/env; . $work/env; umask 077; printf %s \"\$POSTGRES_PASSWORD\" >$work/password
printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s\nca_file: /etc/ostyr-lab/ca.pem\n' \"\$DATASTORE_DOMAIN\" \"\$POSTGRES_PORT\" $database \"\$POSTGRES_USER\" $work/password >$work/pg.yaml"
id() { printf '%032x' "$1"; }
reading() { on "timeout 60 ${4:-}$work/shell_read $work/pg.yaml $work/rec ${3:-$work/audit.log} $1 $2 auditor-1 2>&1 && echo exit=0 || echo exit=\$?" | tr '\n' ' ' | sed 's/ $//'; }
audits() { on "grep '\"target\":\"$1\"' $work/audit.log | grep -c shell.recording_read || true"; }
row() { sql "SELECT coalesce(close_reason, 'open'), coalesce(closed_at::text, '-'), coalesce(encode(recording_partial_hash, 'hex'), '-'), coalesce(recording_partial_bytes::text, '-'), coalesce(recording_file_bytes::text, '-'), recording_hash IS NULL FROM remote_shell_sessions WHERE tenant = '$1' AND session_id = '$2'"; }
stale() { on "${3:-}timeout 120 $work/rshell_retention stale $work/pg.yaml $work/rec $1 $2 2>/dev/null"; }

echo "a real session, read back:"
on "timeout 300 $work/rshell_recording live $work/pg.yaml $work/rec" | grep -E '^session acme' | head -2
verified="$(on "$work/shell_record verify $work/rec/$(id 1).rec" | grep -o 'final_hash=.*')"
check "the read gives the frames and the hash that verify gives, and the register agrees" "frames=4 $verified register=Match exit=0" "$(reading acme "$(id 1)")"
check "one audit record of the read" "1" "$(audits "$(id 1)")"
on "grep shell.recording_read $work/audit.log"
check "a recording with no proved hash is read and named" "register=Unproved exit=0" "$(reading acme "$(id 2)" | grep -o 'register=.*')"

echo "refused reads:"
count="$(on "grep -c . $work/audit.log")"
check "another tenant's session is unknown" "no such session for this tenant exit=1" "$(reading evil "$(id 1)")"
check "a row under the same id opens nobody else's file" "the file's header is not the one of this session exit=1" "$(reading globex "$(id 1)")"
check "an open session is refused" "the session is still open exit=1" "$(reading acme "$(id 7)")"
sql "UPDATE remote_shell_sessions SET recording_deleted_at = closed_at WHERE tenant = 'ends' AND session_id = '$(id 8)'" >/dev/null
check "a deleted recording is refused, its file still there" "the recording was deleted exit=1" "$(reading ends "$(id 8)")"
check "an id with a path is refused" "the session id is not 32 lowercase hexadecimal digits exit=1" "$(reading acme a/../../x)"
check "only the read that passed the register was audited" "$((count + 1))" "$(on "grep -c . $work/audit.log")"
on "sudo mkdir $work/small && sudo mount -t tmpfs -o size=4k,uid=\$(id -u),mode=700 tmpfs $work/small && head -c 4096 /dev/zero | tr '\\0' ' ' >$work/small/pad"
check "a read that cannot be audited gives nothing" "0" "$(reading acme "$(id 1)" "$work/small/audit.log" | grep -c 'frames=' || true)"
reading acme "$(id 1)" "$work/small/audit.log"
echo
on "sudo umount $work/small"
on "cp $work/rec/$(id 1).rec $work/saved.rec; printf x >>$work/rec/$(id 1).rec"
check "a byte after the trailer is a mismatch" "register=Mismatch exit=1" "$(reading acme "$(id 1)" | grep -o 'register=.*')"
on "cp $work/saved.rec $work/rec/$(id 1).rec"

echo "sessions of a crashed bridge:"
opened=1800100000
now=$((opened + 90000))
open_row() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) VALUES ('crash', '$1', 'alice', '${3:-asset-1}', 'TICKET-1', $2);"; }
sql "$(for n in 256 257 258 259 260 261 262 263 264; do open_row "$(id $n)" "$opened"; done; open_row "$(id 265)" $((now - 5)); open_row 'a/../../victim' "$opened")" >/dev/null
record() { on "printf 'one\ntwo\nthree\n' | $work/shell_record record $work/$2 $opened 1 --tenant $1 --session $3"; }
for n in 256 261 262 263; do record crash "$n.rec" "$(id "$n")"; done
record evil 260.rec "$(id 260)"
record crash 258x.rec "$(id 258)"
record crash 265.rec "$(id 265)"
on "cd $work && size=\$(stat -c %s 256.rec) && head -c \$((size - 1)) 256.rec >rec/$(id 256).rec && cp 260.rec rec/$(id 260).rec && : >rec/$(id 258).rec && cp 265.rec rec/$(id 265).rec && ln -s $work/261.rec rec/$(id 261).rec && mkfifo rec/$(id 262).rec && cp 263.rec rec/$(id 263).rec && truncate -s 4294967296 rec/$(id 263).rec && mkdir rec/$(id 264).rec && cp 256.rec victim.rec"
swept="$(stale "$now" crash "prlimit --as=67108864 ")"
echo "$swept"
check "each file is judged, in 64 MiB of address space" "stale crash StaleSweep { closed: 9, abandoned_no_file: 2, no_header: 1, not_regular: 3, foreign: 1, already_closed: 0, bad_id: 1, failed: 0 }" "$(tail -1 <<<"$swept")"
whole="$(on "$work/shell_record verify $work/263.rec" | sed 's/.*final_hash=//')"
size="$(on "stat -c %s $work/263.rec")"
check "a 4 GiB sparse file: the hash up to the last good frame, the size on disk" "abandoned|$now|$whole|$size|4294967296|t" "$(row crash "$(id 263)")"
torn="$(row crash "$(id 256)")"
echo "torn row: $torn"
check "a torn trailer: less is proved than the file holds" "t" "$(sql "SELECT recording_partial_bytes < recording_file_bytes AND octet_length(recording_partial_hash) = 32 FROM remote_shell_sessions WHERE tenant = 'crash' AND session_id = '$(id 256)'")"
next_prev="$(on "od -An -v -tx1 -j $(($(cut -d'|' -f4 <<<"$torn") + 5)) -N 32 $work/256.rec | tr -d ' \n'")"
check "its partial hash is the one the torn frame names as its previous" "$next_prev" "$(cut -d'|' -f3 <<<"$torn")"
check "no file, no hash and no size" "abandoned|$now|-|-|-|t" "$(row crash "$(id 257)")"
check "an empty file has a size and no hash" "abandoned|$now|-|-|0|t" "$(row crash "$(id 258)")"
for n in 260 261 262 264; do check "a foreign file, a link, a pipe or a directory gives nothing ($n)" "abandoned|$now|-|-|-|t" "$(row crash "$(id $n)")"; done
check "a live session stays open" "open|-|-|-|-|t" "$(row crash "$(id 265)")"
check "an id no file can have is skipped" "open|-|-|-|-|t" "$(row crash 'a/../../victim')"
check "a second sweep closes nothing more" "stale crash StaleSweep { closed: 0, abandoned_no_file: 0, no_header: 0, not_regular: 0, foreign: 0, already_closed: 0, bad_id: 1, failed: 0 }" "$(stale "$now" crash | tail -1)"
check "an abandoned recording is read up to its partial hash" "frames=4 final_hash=$(cut -d'|' -f3 <<<"$torn") register=Match exit=0" "$(reading crash "$(id 256)")"
check "a link is never read" "the entry under the session's name is not a regular file exit=1" "$(reading crash "$(id 261)")"
check "a pipe is never waited for" "the entry under the session's name is not a regular file exit=1" "$(reading crash "$(id 262)")"
check "root refuses the directory of the service user" "recordings directory refused: owned by another user" "$(on "sudo install -m 600 -o root $work/password $work/root-password; sed 's/password\$/root-password/' $work/pg.yaml >$work/root.yaml; sudo timeout 60 $work/shell_read $work/root.yaml $work/rec $work/root.log acme $(id 1) auditor-1 2>&1" | tail -1)"

echo "each open session is judged by its own signed bounds:"
signed_row() { echo "INSERT INTO remote_shell_signed (tenant, session_id, agent_id, approvers, max_seconds, idle_seconds, issued_at, expires_at, key_id) VALUES ('$1', '$2', 'agent-1', 'bob', $3, 60, $opened, $((opened + 60)), 'key-1');"; }
bound_row() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) VALUES ('$1', '$2', 'alice', 'asset-1', 'TICKET-1', $opened);"; }
sql "$(for n in 400 401 402; do bound_row bounds "$(id $n)"; done; bound_row elsewhere "$(id 402)")
$(signed_row bounds "$(id 400)" 28800) $(signed_row bounds "$(id 401)" 600) $(signed_row elsewhere "$(id 402)" 1)" >/dev/null
closed_at() { stale "$((opened + $1))" bounds | tr '\n' ' ' | grep -o 'rows=.* closed: [0-9]*' | sed 's/ stale bounds StaleSweep {//'; }
check "signed for 600 s: open at its last second" "rows=3 skipped=0 truncated=false closed: 0" "$(closed_at 665)"
check "signed for 600 s: stale one second later, alone" "rows=3 skipped=0 truncated=false closed: 1" "$(closed_at 666)"
check "it is the 600 s session" "abandoned|$((opened + 666))|-|-|-|t" "$(row bounds "$(id 401)")"
check "signed for 8 h: open at its last second" "rows=2 skipped=0 truncated=false closed: 0" "$(closed_at 28865)"
check "signed for 8 h: stale one second later" "rows=2 skipped=0 truncated=false closed: 1" "$(closed_at 28866)"
check "never signed: open at the ceiling, whatever another tenant's order says" "rows=1 skipped=0 truncated=false closed: 0" "$(closed_at 43265)"
check "never signed: stale one second later" "rows=1 skipped=0 truncated=false closed: 1" "$(closed_at 43266)"
check "the other tenant's session is still open" "open|-|-|-|-|t" "$(row elsewhere "$(id 402)")"
sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) SELECT 'flood', md5(g::text), 'alice', 'asset-1', 'TICKET-1', $opened + g FROM generate_series(1, 4097) g" >/dev/null
check "a flood is cut at the bound and named" "open flood rows=4096 skipped=0 truncated=true" "$(stale "$((opened + 1))" flood | head -1)"

echo "two sweeps at once, and a disk that fails:"
sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) SELECT 'twin', 'cc' || lpad(to_hex(g), 30, '0'), 'alice', 'asset-1', 'TICKET-1', $opened FROM generate_series(1, 150) g" >/dev/null
twins="$(on "for f in a b; do timeout 120 $work/rshell_retention stale $work/pg.yaml $work/rec $now twin >$work/\$f.out 2>/dev/null & done; wait; cat $work/a.out $work/b.out")"
echo "$twins"
check "each row closed once between the two" "150" "$(grep -o 'closed: [0-9]*, abandoned' <<<"$twins" | grep -o '[0-9]*' | paste -sd+ | bc)"
sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) SELECT 'killed', 'dd' || lpad(to_hex(g), 30, '0'), 'alice', 'asset-1', 'TICKET-1', $opened FROM generate_series(1, 200) g" >/dev/null
on "timeout -s KILL 0.15 $work/rshell_retention stale $work/pg.yaml $work/rec $now killed >/dev/null 2>&1" || true
half="$(sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'killed' AND closed_at IS NOT NULL")"
echo "closed when the sweep was killed: $half of 200"
check "a sweep after a killed one closes exactly the rest" "closed: $((200 - half))" "$(stale "$now" killed | grep -o ' closed: [0-9]*' | sed 's/^ //')"
sql "$(open_row "$(id 272)" "$opened")" >/dev/null
record crash 272.rec "$(id 272)"
on "cp $work/272.rec $work/rec/$(id 272).rec; chmod 000 $work/rec/$(id 272).rec"
check "a file that cannot be opened leaves its row open" "failed: 1 open|-|-|-|-|t" "$(stale "$now" crash | grep -o 'failed: [0-9]*') $(row crash "$(id 272)")"
on "chmod 600 $work/rec/$(id 272).rec"
check "the next sweep closes it" "closed: 1, abandoned_no_file: 0" "$(stale "$now" crash | grep -o ' closed: [0-9]*, abandoned_no_file: [0-9]*' | sed 's/^ //')"

echo "the register's own CHECKs and trigger:"
refused() { sql "$1" 2>&1 | grep -o 'violates check constraint "[a-z_]*"\|a row is closed once[a-z ]*' | head -1 || true; }
check "a partial hash on another reason" 'violates check constraint "remote_shell_sessions_partial_abandoned_only"' "$(refused "UPDATE remote_shell_sessions SET closed_at = $now, close_reason = 'channel_dead', recording_partial_hash = decode(repeat('00', 32), 'hex'), recording_partial_bytes = 1 WHERE tenant = 'crash' AND session_id = '$(id 265)'")"
check "a partial hash changed after the close" "a row is closed once and only recording" "$(refused "UPDATE remote_shell_sessions SET recording_partial_bytes = 1 WHERE tenant = 'crash' AND session_id = '$(id 256)'")"

echo "plan of the open list with no ANALYZE since the tenant 'long' came (300000 closed rows, 5 open, every one signed):"
open_sql="$("$musl/rshell_retention" sql open)"
history() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason) SELECT $1, md5(g::text), 'alice', 'host-1', 'INC-1', $opened + g, CASE WHEN g > 5 THEN $opened + g + 1 END, CASE WHEN g > 5 THEN 'user_close' END FROM generate_series(1, $2) g;
INSERT INTO remote_shell_signed (tenant, session_id, agent_id, approvers, max_seconds, idle_seconds, issued_at, expires_at, key_id) SELECT $1, md5(g::text), 'agent-1', 'bob', 600, 60, $opened + g, $opened + g + 60, 'key-1' FROM generate_series(1, $2) g;"; }
explain_open() { for mode in force_custom_plan force_generic_plan; do
    echo "SET plan_cache_mode = $mode; EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE open_plan('long', 4097);"
done; }
open_plan="$(sql "ALTER TABLE remote_shell_sessions SET (autovacuum_enabled = false); ALTER TABLE remote_shell_signed SET (autovacuum_enabled = false);
PREPARE open_plan (text, bigint) AS $open_sql;
$(history "'long'" 300005)
SELECT 'no statistics at all';
$(explain_open)
$(history "'old' || (g % 20)" 100000)
DISCARD PLANS;
SELECT 'more tenants, still no statistics';
$(explain_open)")"
echo "$open_plan"
sql "CREATE TABLE kept_sessions AS SELECT * FROM remote_shell_sessions WHERE tenant = 'long'; CREATE TABLE kept_signed AS SELECT * FROM remote_shell_signed WHERE tenant = 'long';
ALTER TABLE remote_shell_sessions DISABLE TRIGGER USER; ALTER TABLE remote_shell_signed DISABLE TRIGGER USER;
DELETE FROM remote_shell_signed WHERE tenant = 'long'; DELETE FROM remote_shell_sessions WHERE tenant = 'long';
ALTER TABLE remote_shell_sessions ENABLE TRIGGER USER; ALTER TABLE remote_shell_signed ENABLE TRIGGER USER;" >/dev/null
sql "VACUUM ANALYZE remote_shell_sessions; VACUUM ANALYZE remote_shell_signed;" >/dev/null
late_plan="$(sql "INSERT INTO remote_shell_sessions SELECT * FROM kept_sessions; INSERT INTO remote_shell_signed SELECT * FROM kept_signed;
PREPARE open_plan (text, bigint) AS $open_sql;
SELECT 'statistics from before the tenant came';
$(explain_open)")"
echo "$late_plan"
sql "DROP TABLE kept_sessions, kept_signed" >/dev/null
plans="$open_plan
$late_plan"
check "six plans" "6" "$(grep -c '^Execution Time' <<<"$plans")"
check "every plan reads the open rows by their own index" "6" "$(grep -c 'Index.* Scan using remote_shell_sessions_open on' <<<"$plans")"
check "every plan reads the signed record by its whole key" "6" "$(grep -c 'Index Cond: ((tenant = s.tenant) AND (session_id = s.session_id))' <<<"$plans")"
check "no plan reads a whole table or drops a row it read" "0" "$(grep -c 'Seq Scan\|Rows Removed' <<<"$plans" || true)"
check "five rows each" "6" "$(grep -c '^Limit (actual rows=5' <<<"$plans")"

echo "plan of the close with no ANALYZE since the tenant 'burst' came (100000 rows):"
close_sql="$("$musl/rshell_retention" sql abandoned)"
fill() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) SELECT $1, md5(g::text), 'alice', 'host-1', 'INC-1', $opened FROM generate_series(1, $2) g;"; }
plan="$(sql "ALTER TABLE remote_shell_sessions SET (autovacuum_enabled = false);
$(fill "'big' || (g % 20)" 200000)
ANALYZE remote_shell_sessions;
$(fill "'burst'" 100000)
PREPARE close_plan (text, text, bigint, text, bytea, bigint, bigint) AS $close_sql;
$(for mode in force_custom_plan force_generic_plan; do
    echo "SET plan_cache_mode = $mode;"
    echo "BEGIN; EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE close_plan('burst', md5('700'), $now, 'abandoned', decode(repeat('00', 32), 'hex'), 1, 1); ROLLBACK;"
done)")"
echo "$plan"
check "no plan reads the whole table" "0" "$(grep -c 'Seq Scan' <<<"$plan" || true)"
on "rm -rf $work"
echo "failures=$failures"
exit "$((failures > 0))"
