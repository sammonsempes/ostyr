#!/usr/bin/env bash
# Usage: crates/core-pg/tests/search-path-wait-live.sh <lab-state-dir> <attack_paths_store of the parent commit>
# Live check of the function search path wait on a datastore-pair lab: vuln_0003 is held behind the advisory lock while a service with nothing to migrate starts.
# The binaries of this commit are built first, for musl:
# cargo build --release --target x86_64-unknown-linux-musl -p core-pg -p vuln-match -p attack-paths --example search_path_probe --example vuln_store --example attack_paths_store
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: search-path-wait-live.sh <lab-state-dir> <parent attack_paths_store>}"
parent="${2:?usage: search-path-wait-live.sh <lab-state-dir> <parent attack_paths_store>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "a datastore-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
examples="$here/target/x86_64-unknown-linux-musl/release/examples"
[[ -x "$parent" ]] || { echo "not executable: $parent" >&2; exit 2; }

database="path_wait_$$"
stage="/tmp/$database"
datastore_ssh() { timeout 60 ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { timeout 60 ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --force --if-exists $database"; client_ssh "rm -rf $stage"' EXIT

client_ssh "mkdir -m 700 $stage"
scp "${ssh_options[@]}" "$examples/search_path_probe" "$examples/vuln_store" "$examples/attack_paths_store" \
    "$here/crates/vuln-match/migrations/vuln_0001.sql" "$here/crates/vuln-match/migrations/vuln_0002.sql" "$client_user@$client_address:$stage/"
scp "${ssh_options[@]}" "$parent" "$client_user@$client_address:$stage/parent_store"

timeout 300 ssh "${ssh_options[@]}" "$client_user@$client_address" "DATABASE=$database STAGE=$stage bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
readonly LOCK_KEY=7021103100
readonly POLLS=120
cd "$STAGE"
umask 077
printf '%s' "$POSTGRES_PASSWORD" >password
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DATABASE
user: $POSTGRES_USER
password_file: $STAGE/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
export PGHOST="$DATASTORE_DOMAIN" PGPORT="$POSTGRES_PORT" PGUSER="$POSTGRES_USER" PGDATABASE="$DATABASE"
psql_plain=(psql -X -q -tA -v ON_ERROR_STOP=1)
sql() { "${psql_plain[@]}" -c "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
reached() {
    local attempt
    for attempt in $(seq "$POLLS"); do
        if [[ "$(sql "$1")" == "$2" ]]; then return 0; fi
        sleep 0.5
    done
    echo "FAIL not reached: $3"
    failures=$((failures + 1))
}
advisory="SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database WHERE d.datname = current_database() AND l.locktype = 'advisory' AND"
bad="SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND NOT coalesce(proconfig, '{}') @> ARRAY['search_path=pg_catalog, public, pg_temp']"
waiting="FROM pg_stat_activity a WHERE a.datname = current_database() AND a.query LIKE '%pg_catalog.pg_proc p WHERE%' AND a.pid <> pg_backend_pid()"

echo "--- 1. attack_paths_0001 and the probe applied, vuln_0001 and vuln_0002 committed with their records"
./attack_paths_store migrate pg.yaml
./search_path_probe pg.yaml 2>/dev/null
for version in vuln_0001 vuln_0002; do
    digest="$(sha256sum "$version.sql" | cut -d' ' -f1)"
    "${psql_plain[@]}" -1 -f "$version.sql" -c "INSERT INTO public.schema_migrations (namespace, version, digest) VALUES ('vuln', '$version', '$digest')"
done
check "functions without the pinned path" 3 "$(sql "$bad")"

echo "--- 2. psql holds the advisory lock, vuln_store queues on it"
mkfifo hold
"${psql_plain[@]}" <hold >/dev/null &
holder=$!
exec 3>hold
echo "SELECT pg_advisory_lock($LOCK_KEY);" >&3
reached "$advisory l.granted" 1 "the lock is held"
./vuln_store pg.yaml migrate &
migrator=$!
reached "$advisory NOT l.granted" 1 "vuln_store waits for the lock"
check "sessions waiting for the lock" 1 "$(sql "$advisory NOT l.granted")"

echo "--- 3. three starts of the parent commit"
for attempt in 1 2 3; do
    code=0
    text="$(./parent_store migrate pg.yaml 2>&1)" || code=$?
    echo "$text"
    check "parent start $attempt exits" 1 "$code"
done

echo "--- 4. one start of this commit, and the probe for its log"
./attack_paths_store migrate pg.yaml >store.out 2>&1 &
store=$!
./search_path_probe pg.yaml >probe.out 2>probe.log &
probe=$!
reached "SELECT count(*) $waiting AND a.state = 'idle'" 2 "both starts wait"
sleep 12
check "both starts still run" "2" "$(ps -o pid= -p "$store,$probe" | wc -l)"
check "waiting sessions: state, snapshot, locks" "idle|none|0
idle|none|0" "$(sql "SELECT a.state, coalesce(a.backend_xmin::text, 'none'), (SELECT count(*) FROM pg_locks l WHERE l.pid = a.pid) $waiting")"
check "warnings so far" 1 "$(grep -c 'WARN.*not started: waiting' probe.log)"

echo "--- 5. release"
echo '\q' >&3
exec 3>&-
wait "$holder"
code=0; wait "$migrator" || code=$?
check "vuln_store exits" 0 "$code"
code=0; wait "$store" || code=$?
check "attack_paths_store exits" 0 "$code"
code=0; wait "$probe" || code=$?
check "the probe exits" 0 "$code"
cat store.out probe.out probe.log
check "vuln records" 7 "$(sql "SELECT count(*) FROM public.schema_migrations WHERE namespace = 'vuln'")"
check "functions without the pinned path" 0 "$(sql "$bad")"
echo "failures: $failures"
[[ "$failures" == 0 ]]
REMOTE
