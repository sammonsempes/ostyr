#!/usr/bin/env bash
# Usage: [MUTANT=any_row|ascending|no_tenant|before_lock] crates/grc/tests/store-live.sh <lab-state-dir>
# Live check of migration grc_0002 (the report store keeps the newest-row dedupe) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>):
# scratch databases of the datastore VM, SQL run by the postgres superuser there. Every line is a check; the script exits with the failure count.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: store-live.sh <lab-state-dir>}"
mutant="${MUTANT:-none}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$datastore_address" ]] || { echo "a datastore VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scratch="$(mktemp -d "$here/target/store-live.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
migration="$scratch/grc_0002.sql"
cp "$here/crates/grc/migrations/grc_0002.sql" "$migration"
case "$mutant" in
    none) ;;
    any_row) sed -i 's/ORDER BY r.id DESC LIMIT 1;/AND r.generated = p_generated::date AND r.digest = p_digest ORDER BY r.id DESC LIMIT 1;/' "$migration" ;;
    ascending) sed -i 's/ORDER BY r.id DESC LIMIT 1;/ORDER BY r.id LIMIT 1;/' "$migration" ;;
    no_tenant) sed -i 's/WHERE r.tenant = p_tenant AND r.framework = p_framework ORDER/WHERE r.framework = p_framework ORDER/' "$migration" ;;
    before_lock)
        python3 -I - "$migration" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
lock = "    PERFORM pg_advisory_xact_lock(hashtextextended('grc_report/' || p_tenant, 0));\n"
text = text.replace(lock, "")
marker = "    IF FOUND AND"
text = text.replace(marker, "    PERFORM pg_sleep(0.05);\n" + lock + marker, 1)
open(path, "w").write(text)
PY
        ;;
    *) echo "unknown mutant $mutant" >&2; exit 2 ;;
esac
echo "MUTANT=$mutant"
diff "$here/crates/grc/migrations/grc_0002.sql" "$migration" || true

cat >"$scratch/bench.sql" <<'SQL'
\set d random(0,1)
SELECT outcome FROM grc_report_store('bench', 'nis2', 1, '2026-12-06', repeat((:d)::text, 64), '{}', 5);
SQL
cat >"$scratch/run.sh" <<'REMOTE'
set -uo pipefail
db="grc_store_live_$$"
sudo -u postgres createdb "$db"
trap 'sudo -u postgres dropdb --if-exists "$db"; rm -rf "$HOME/store-live"' EXIT
P() { sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$db" "$@"; }
chmod 755 "$HOME" 2>/dev/null
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
digest() { printf '%064d' "$1" | tr 0 "$(printf '%x' "$1")"; }
S() { P -c "SELECT outcome || ':' || report_id FROM grc_report_store('$1', '$2', 1, '2026-12-06', '$(digest "$3")', '{}', ${4:-1000})"; }

P -f "$HOME/store-live/grc_0001.sql"
check "the unique constraint name read back" grc_report_tenant_framework_generated_digest_key \
    "$(P -c "SELECT conname FROM pg_constraint WHERE conrelid = 'grc_report'::regclass AND contype = 'u'")"
P -c "INSERT INTO grc_report (tenant, framework, framework_version, generated, digest, body) VALUES
('acme','nis2',1,'2026-12-06','$(digest 1)','{}'),('acme','dora',1,'2026-12-06','$(digest 1)','{}'),('acme','nis2',1,'2026-12-05','$(digest 1)','{}')"
P -f "$HOME/store-live/grc_0002.sql"
check "the migration kept the grc_0001 rows" 3 "$(P -c "SELECT count(*) FROM grc_report")"
check "the unique constraint is gone" 0 "$(P -c "SELECT count(*) FROM pg_constraint WHERE conrelid = 'grc_report'::regclass AND contype = 'u'")"
check "the new index exists" 1 "$(P -c "SELECT count(*) FROM pg_indexes WHERE indexname = 'grc_report_tenant_framework_id'")"
check "the function keeps its pinned search path" "search_path=pg_catalog, public, pg_temp" \
    "$(P -c "SELECT c FROM pg_proc p, unnest(p.proconfig) c WHERE p.proname = 'grc_report_store'")"

first="$(S t1 nis2 1)"
second="$(S t1 nis2 2)"
third="$(S t1 nis2 1)"
check "A, B, A stores three rows" 3 "$(P -c "SELECT count(*) FROM grc_report WHERE tenant = 't1'")"
check "A, B, A: the newest row is A" "$(digest 1)" "$(P -c "SELECT digest FROM grc_report WHERE tenant = 't1' ORDER BY id DESC LIMIT 1")"
P -c "SELECT id, generated, digest FROM grc_report WHERE tenant = 't1' ORDER BY id"
check "A, B, A: the third answer is stored" stored "${third%%:*}"
again="$(S t1 nis2 1)"
check "A, A: already stored with the newest id" "already_stored:${third#*:}" "$again"
check "A, A stores no row" 3 "$(P -c "SELECT count(*) FROM grc_report WHERE tenant = 't1'")"
S t1 nis2 3 >/dev/null
check "B after A is stored" stored "$(S t1 nis2 4 | cut -d: -f1)"
check "another framework is judged on its own newest row" stored "$(S t1 dora 1 | cut -d: -f1)"

echo "tenants"
S ta nis2 5 >/dev/null
check "two tenants with the same framework and digest: the second stores its own" stored "$(S tb nis2 5 | cut -d: -f1)"
S tb nis2 6 >/dev/null
check "tenant ta newest is not decided by tb" "already_stored" "$(S ta nis2 5 | cut -d: -f1)"
check "tenant tb newest is its own" stored "$(S tb nis2 5 | cut -d: -f1)"

echo "cap"
S tc nis2 1 3 >/dev/null
S tc nis2 2 3 >/dev/null
S tc nis2 1 3 >/dev/null
check "A at the cap is already stored" already_stored "$(S tc nis2 1 3 | cut -d: -f1)"
check "B at the cap is refused" "refused:" "$(S tc nis2 2 3)"
check "nothing written at the cap" 3 "$(P -c "SELECT count(*) FROM grc_report WHERE tenant = 'tc'")"

echo "pgbench: 20 clients, 2 digests, cap 5"
sudo -u postgres pgbench -n -c 20 -j 4 -t 20 -f "$HOME/store-live/bench.sql" "$db" 2>&1 | tail -3 || echo "pgbench exit $?"
check "exactly 5 rows" 5 "$(P -c "SELECT count(*) FROM grc_report WHERE tenant = 'bench'")"
check "no two consecutive ids of a framework share a digest" 0 \
    "$(P -c "SELECT count(*) FROM (SELECT digest, lag(digest) OVER (ORDER BY id) AS previous FROM grc_report WHERE tenant = 'bench' AND framework = 'nis2') x WHERE digest = previous")"

echo "deterministic lock wait: two concurrent calls queue behind a held lock"
S tl nis2 1 >/dev/null
lock_key="hashtextextended('grc_report/' || 'tl', 0)"
sudo -u postgres env PGAPPNAME=f023-holder psql -X -q -tA -d "$db" -c "SELECT pg_advisory_lock($lock_key); SELECT pg_sleep(120)" >/dev/null 2>&1 &
holder_pid=$!
waiting_sql="SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND ((classid::bigint << 32) | objid::bigint) = $lock_key"
granted_sql="SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND ((classid::bigint << 32) | objid::bigint) = $lock_key"
held=0
for ((attempt = 0; attempt < 600 && held < 1; attempt++)); do held="$(P -c "$granted_sql")"; [[ "$held" -ge 1 ]] || sleep 0.1; done
S tl nis2 2 >"$HOME/store-live/w1.out" 2>&1 &
first_pid=$!
S tl nis2 2 >"$HOME/store-live/w2.out" 2>&1 &
second_pid=$!
waiting=0
for ((attempt = 0; attempt < 600 && waiting < 2; attempt++)); do waiting="$(P -c "$waiting_sql")"; [[ "$waiting" -ge 2 ]] || sleep 0.1; done
check "two calls are waiting on the tenant lock" 2 "$waiting"
P -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'f023-holder'" >/dev/null
wait "$holder_pid" 2>/dev/null
wait "$first_pid" "$second_pid"
outcomes="$(cat "$HOME/store-live/w1.out" "$HOME/store-live/w2.out" | cut -d: -f1 | sort | tr '\n' ' ')"
check "queued B, B: one stored and one already_stored" "already_stored stored " "$outcomes"
check "queued B, B: rows are A, B" "1 2" "$(P -c "SELECT string_agg(DISTINCT right(digest, 1), ' ' ORDER BY right(digest, 1)) FROM grc_report WHERE tenant = 'tl'")"
check "queued B, B: exactly two rows" 2 "$(P -c "SELECT count(*) FROM grc_report WHERE tenant = 'tl'")"

echo "plans under stale statistics"
P -c "ALTER TABLE grc_report SET (autovacuum_enabled = false)"
P -c "INSERT INTO grc_report (tenant, framework, framework_version, generated, digest, body)
SELECT 'big', 'fw' || (g % 8), 1, '2026-12-06', lpad(to_hex(g), 64, '0'), '{}' FROM generate_series(1, 600) g"
plan_lookup="$(P -c "PREPARE l(text, text) AS SELECT r.id, r.generated, r.digest FROM grc_report r WHERE r.tenant = \$1 AND r.framework = \$2 ORDER BY r.id DESC LIMIT 1; EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE l('big', 'fw3')")"
plan_list="$(P -c "PREPARE a(text, bigint) AS SELECT id::text FROM grc_report WHERE tenant = \$1 ORDER BY grc_report.id DESC LIMIT \$2; EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE a('big', 50)")"
plan_framework="$(P -c "PREPARE f(text, text, bigint) AS SELECT id::text FROM grc_report WHERE tenant = \$1 AND framework = \$2 ORDER BY grc_report.id DESC LIMIT \$3; EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE f('big', 'fw3', 50)")"
for name in lookup list framework; do
    variable="plan_$name"
    echo "--- $name"; echo "${!variable}"
    check "the $name plan is an index scan with no sort and no seq scan" 0 "$(grep -cE 'Seq Scan|Sort' <<<"${!variable}" || true)"
done
echo "failures=$failures"
exit "$failures"
REMOTE

read_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
read_ssh "mkdir -p store-live"
scp "${ssh_options[@]}" "$here/crates/grc/migrations/grc_0001.sql" "$migration" "$scratch/bench.sql" "$datastore_user@$datastore_address:store-live/"
scp "${ssh_options[@]}" "$scratch/run.sh" "$datastore_user@$datastore_address:store-live/run.sh"
ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "bash store-live/run.sh"
