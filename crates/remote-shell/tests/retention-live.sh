#!/usr/bin/env bash
# Usage: crates/remote-shell/tests/retention-live.sh <lab-state-dir>
# Live proof of the retention sweep on a datastore-pair lab: real sessions written by the bridge, then swept at 90 days on the real register and audit log;
# planted entries, a foreign file, files too recent for the row that names them, a sweep killed between the unlink and the mark, two sweeps at once, a read-only directory, a million entries, and the plan of each statement on stale statistics.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: retention-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release/examples"
database="rshell_retention_$$"
work="/home/$client_user/rshell-retention-$$"
datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
on() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
sql() { ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo -u postgres psql -At -v ON_ERROR_STOP=1 -d $database" <<<"$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
report() { echo "Ok(RetentionReport { deleted: ${1}, already_gone: ${2}, not_regular: ${3}, already_marked: ${4}, foreign: ${5}, too_recent: ${8:-0}, bad_id: 0, audit_failed: 0, failed: ${6}, full_batch: ${7} })"; }

owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --if-exists --force $database" || true' EXIT
on "mkdir -m 700 $work $work/rec"
scp "${ssh_options[@]}" "$musl/rshell_recording" "$musl/rshell_retention" "$client_user@$client_address:$work/"
on "sudo cat /etc/ostyr-lab/datastore.env >$work/env; chmod 600 $work/env; . $work/env; umask 077; printf %s \"\$POSTGRES_PASSWORD\" >$work/password
printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s\nca_file: /etc/ostyr-lab/ca.pem\n' \"\$DATASTORE_DOMAIN\" \"\$POSTGRES_PORT\" $database \"\$POSTGRES_USER\" $work/password >$work/pg.yaml"
tick() { on "timeout ${3:-120} $work/rshell_retention sweep $work/pg.yaml ${4:-$work/rec} $work/audit.log $1 $2 2>&1" || echo "exit=$?"; }
audits() { on "grep -c '\"target\":\"$1\"' $work/audit.log || true"; }
present() { on "sudo test -e $work/rec/$1.rec -o -L $work/rec/$1.rec && echo present || echo absent"; }
marked() { sql "SELECT coalesce(recording_deleted_at::text, 'kept') FROM remote_shell_sessions WHERE tenant = '$1' AND session_id = '$2'"; }
id() { printf '%032x' "$1"; }
row() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes) VALUES ('$1', '$2', 'alice', 'host-1', 'INC-1', $3 - 10, $3, 'recording_failed', 5);"; }

echo "real sessions, closed at 1800000001:"
on "timeout 300 $work/rshell_recording live $work/pg.yaml $work/rec" | grep -E '^(session|slots)' | head -4
on "cp $work/rec/$(id 1).rec $work/acme.rec"
echo "a row rewound by a role that disabled the trigger:"
rewind() { sql "ALTER TABLE remote_shell_sessions DISABLE TRIGGER USER; UPDATE remote_shell_sessions SET opened_at = $1, closed_at = $1 + 1 WHERE tenant = 'acme' AND session_id = '$(id 4)'; ALTER TABLE remote_shell_sessions ENABLE TRIGGER USER;" >/dev/null; }
rewind 1700000000
check "the header says when the session opened: the file is kept" "swept acme $(report 0 0 0 0 0 0 false 1) present kept 0" "$(tick 1800000100 acme | grep '^swept') $(present "$(id 4)") $(marked acme "$(id 4)") $(audits "$(id 4)")"
rewind 1800000000
due=$((1800000001 + 90 * 86400))
before="$(on "ls $work/rec | wc -l")"
check "no session is due at exactly 90 days" "swept acme $(report 0 0 0 0 0 0 false)" "$(tick "$due" acme | head -1)"
check "nothing was deleted" "$before" "$(on "ls $work/rec | wc -l")"
check "a clock a year behind deletes nothing" "swept acme $(report 0 0 0 0 0 0 false)" "$(tick $((due - 31536000)) acme | head -1)"
now=$((due + 1))
echo "the tick after 90 days:"
first="$(tick "$now" 'globex acme ends full')"
echo "$first"
check "a tenant whose id is another tenant's file deletes nothing" "swept globex $(report 0 0 0 0 1 0 false)" "$(sed -n 1p <<<"$first")"
check "three files deleted, one row without a file" "swept acme $(report 3 1 0 0 0 0 false)" "$(sed -n 2p <<<"$first")"
check "each ended session's file is deleted" "swept ends $(report 6 0 0 0 0 0 false)" "$(sed -n 3p <<<"$first")"
check "the recording is gone" "absent" "$(present "$(id 1)")"
check "its row reads the deletion time" "$now" "$(marked acme "$(id 1)")"
check "a recording with no hash is deleted too" "absent $now" "$(present "$(id 2)") $(marked acme "$(id 2)")"
check "one audit record of the deletion" "1" "$(audits "$(id 1)")"
on "grep '\"target\":\"$(id 1)\"' $work/audit.log"
check "ids that no file can have stay unmarked" "63" "$(sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'full' AND session_id LIKE 'f-%' AND recording_deleted_at IS NULL")"
second="$(tick "$now" 'globex acme')"
check "the foreign file gone, its row is marked" "swept globex $(report 0 1 0 0 0 0 false)" "$(sed -n 1p <<<"$second")"
check "a second tick has nothing to do" "swept acme $(report 0 0 0 0 0 0 false)" "$(sed -n 2p <<<"$second")"

echo "planted entries:"
old=$((now - 90 * 86400 - 5))
sql "$(for n in 160 161 162 163; do row plant "$(id $n)" "$old"; done; row plant 'a/../../victim' "$old"; row plant "$(id 164)" $((now + 31536000)))" >/dev/null
on "echo victim >$work/victim; cp $work/victim $work/victim.rec; ln -s $work/victim $work/rec/$(id 160).rec; mkfifo $work/rec/$(id 161).rec; mkdir $work/rec/$(id 162).rec; echo x >$work/rec/$(id 163).rec; echo x >$work/rec/$(id 164).rec; echo x >$work/rec/$(id 165).rec"
planted="$(tick "$now" plant)"
echo "$planted"
check "a link and a pipe removed alone, a directory refused, a cut file deleted" "swept plant $(report 1 0 2 0 0 1 false)" "$(sed -n 1p <<<"$planted")"
check "the directory, its row and the victims are intact" "present kept victim victim" "$(present "$(id 162)") $(marked plant "$(id 162)") $(on "cat $work/victim $work/victim.rec" | tr '\n' ' ' | sed 's/ $//')"
check "no deletion of the directory is audited" "0" "$(audits "$(id 162)")"
check "a row closed in the future keeps its file" "present kept" "$(present "$(id 164)") $(marked plant "$(id 164)")"
check "the file with no row is counted" "orphans Ok(1)" "$(sed -n 2p <<<"$planted")"
check "the file with no row is kept" "present" "$(present "$(id 165)")"

echo "an old row of tenant evil against two recent files of tenant acme, and a due cut file:"
cutoff=$((now - 90 * 86400))
sql "$(row acme "$(id 170)" $((cutoff + 10))) INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) VALUES ('acme', '$(id 171)', 'alice', 'host-1', 'INC-1', $now); $(row evil "$(id 170)" "$old") $(row evil "$(id 171)" "$old") $(row evil "$(id 172)" "$old")" >/dev/null
on "cd $work/rec && cp ../acme.rec $(id 170).rec && printf '\377' | dd of=$(id 170).rec bs=1 seek=53 conv=notrunc status=none; : >$(id 171).rec; head -c 100 ../acme.rec >$(id 172).rec; touch -d @$cutoff $(id 170).rec; touch -d @$now $(id 171).rec; touch -d @$((cutoff - 1)) $(id 172).rec"
check "one byte of acme's header is damaged" "1" "$(on "cmp -l $work/acme.rec $work/rec/$(id 170).rec | wc -l")"
evil="$(tick "$now" evil)"
echo "$evil"
check "the damaged file and the empty one are kept, the cut one goes" "swept evil $(report 1 0 0 0 0 0 false 2)" "$(grep '^swept' <<<"$evil")"
check "the damaged file is there, its row unmarked, nothing audited" "present kept 0" "$(present "$(id 170)") $(marked evil "$(id 170)") $(audits "$(id 170)")"
check "the open session's file is there, its row unmarked, nothing audited" "present kept 0" "$(present "$(id 171)") $(marked evil "$(id 171)") $(audits "$(id 171)")"
check "the cut file is gone, its row marked, its deletion audited" "absent $now 1" "$(present "$(id 172)") $(marked evil "$(id 172)") $(audits "$(id 172)")"

echo "a clock set forward by a year, then back:"
sql "$(row jump "$(id 176)" "$now")" >/dev/null
on "echo x >$work/rec/$(id 176).rec"
check "forward: the row is due" "swept jump $(report 1 0 0 0 0 0 false)" "$(tick $((now + 31536000)) jump | head -1)"
check "back: nothing more, the mark stays" "swept jump $(report 0 0 0 0 0 0 false) $((now + 31536000))" "$(tick "$now" jump | head -1) $(marked jump "$(id 176)")"

echo "a sweep killed between the unlink and the mark:"
sql "$(row crash "$(id 192)" "$old")" >/dev/null
on "echo x >$work/rec/$(id 192).rec"
sql "BEGIN; SELECT 1 FROM remote_shell_sessions WHERE tenant = 'crash' FOR UPDATE; SELECT pg_sleep(12); ROLLBACK;" >/dev/null &
holder=$!
sleep 3
tick "$now" crash "-s KILL 5" || true
check "after the kill the file is gone and the row unmarked" "absent kept" "$(present "$(id 192)") $(marked crash "$(id 192)")"
check "its statement still waiting in the store is ended too" "t" "$(sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$database' AND query LIKE 'UPDATE%recording_deleted_at%'")"
wait "$holder"
check "the next tick marks it" "swept crash $(report 0 1 0 0 0 0 false)" "$(tick "$now" crash | head -1)"
check "both attempts are audited" "2" "$(audits "$(id 192)")"

echo "two sweeps at once:"
sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes) SELECT 'twin', 'ee' || lpad(to_hex(g), 30, '0'), 'alice', 'host-1', 'INC-1', $old - 10, $old, 'user_close', 5 FROM generate_series(1, 400) g" >/dev/null
on "cd $work/rec && for n in \$(seq 1 400); do echo x >ee\$(printf %030x \$n).rec; done"
on "cp $work/audit.log $work/audit-b.log; for f in audit audit-b; do timeout 120 $work/rshell_retention sweep $work/pg.yaml $work/rec $work/\$f.log $now twin >$work/\$f.out 2>&1 & done; wait; cat $work/audit.out $work/audit-b.out"
check "every row marked, every file gone" "400 0" "$(sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'twin' AND recording_deleted_at = $now") $(on "ls $work/rec | grep -c '^ee' || true")"
check "no row failed in either sweep" "2" "$(on "cat $work/audit.out $work/audit-b.out | grep -c 'failed: 0, full_batch: false'")"

echo "the batch and a directory that refuses the unlink:"
sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason) SELECT 'batch', 'dd' || lpad(to_hex(g), 30, '0'), 'alice', 'host-1', 'INC-1', $old - 10, $old, 'issue_failed' FROM generate_series(1, 501) g; $(row stuck "$(id 208)" "$old")" >/dev/null
on "echo x >$work/rec/$(id 208).rec; sudo chattr +i $work/rec"
check "an unlink refused by the system is a failure" "swept stuck $(report 0 0 0 0 0 1 false) present kept" "$(tick "$now" stuck | head -1) $(present "$(id 208)") $(marked stuck "$(id 208)")"
on "sudo chattr -i $work/rec"
check "it is deleted once the directory allows it" "swept stuck $(report 1 0 0 0 0 0 false)" "$(tick "$now" stuck | head -1)"
check "one tick takes 500 rows" "swept batch $(report 0 500 0 0 0 0 true)" "$(tick "$now" batch | head -1)"
check "the next one takes the last" "swept batch $(report 0 1 0 0 0 0 false)" "$(tick "$now" batch | head -1)"

echo "another user's directory, and a million entries in 256 MiB of address space:"
on "sudo install -m 600 -o root $work/password $work/root-password; sed 's/password\$/root-password/' $work/pg.yaml >$work/root.yaml"
check "root refuses the directory of another user" "recordings directory refused: owned by another user" "$(on "sudo timeout 60 $work/rshell_retention sweep $work/root.yaml $work/rec $work/root.log $now batch 2>&1" | tail -1)"
on "mkdir -m 700 $work/many && cd $work/many && seq -f 'x%.0f' 1 1000000 | xargs -n 5000 touch"
check "a million entries are named, not read" "orphans Err(Files(DirTooLarge { cap: 100000 }))" "$(tick "$now" batch "120 prlimit --as=268435456" "$work/many" | tail -1)"
on "rm -rf $work/many"

echo "plans: 300000 rows, no ANALYZE since the tenant 'burst' came (100000 kept rows, half of them due):"
due_sql="$("$musl/rshell_retention" sql due)"
mark_sql="$("$musl/rshell_retention" sql mark)"
kept_sql="$("$musl/rshell_retention" sql kept)"
fill() { echo "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes) SELECT $1, md5(g::text), 'alice', 'host-1', 'INC-1', $old - 60000 + g, $old - 50000 + g, 'user_close', 1000 FROM generate_series(1, $2) g;"; }
plans="$(sql "ALTER TABLE remote_shell_sessions SET (autovacuum_enabled = false);
$(fill "'big' || (g % 20)" 200000)
ANALYZE remote_shell_sessions;
$(fill "'burst'" 100000)
PREPARE due_plan (text, bigint, bigint) AS $due_sql;
PREPARE mark_plan (text, text, bigint, bigint) AS $mark_sql;
PREPARE kept_plan (text, text) AS $kept_sql;
BEGIN;
SELECT string_agg(md5(g::text), ',') AS ids FROM generate_series(99001, 100000) g \\gset
$(for mode in force_custom_plan force_generic_plan; do
    echo "SET LOCAL plan_cache_mode = $mode;"
    echo "\\echo == $mode"
    echo "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE due_plan('burst', $old, 500);"
    echo "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE mark_plan('burst', md5('700'), $now, $old - 50000 + 700);"
    echo "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, BUFFERS) EXECUTE kept_plan('burst', :'ids');"
    echo "ROLLBACK; BEGIN;"
done)
ROLLBACK;")"
echo "$plans"
check "no plan reads the whole table" "0" "$(grep -c 'Seq Scan' <<<"$plans" || true)"
on "rm -rf $work"
echo "failures=$failures"
exit "$((failures > 0))"
