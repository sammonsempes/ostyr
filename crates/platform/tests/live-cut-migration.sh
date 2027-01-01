#!/usr/bin/env bash
# Usage: crates/platform/tests/live-cut-migration.sh <lab-state-dir> <new ostyr-platform> <older ostyr-platform>...
# Live check on a datastore-pair lab that the platform starts again after a kill between cmdb 005 (its function) and 006 (the repair).
# Each older binary must refuse or wait without serving on the same cut database. The binaries are built for musl.
set -euo pipefail

usage="usage: live-cut-migration.sh <lab-state-dir> <new ostyr-platform> <older ostyr-platform>..."
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?$usage}"
new="${2:?$usage}"
shift 2
[[ $# -gt 0 ]] || { echo "$usage" >&2; exit 2; }
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "a datastore-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

prefix="cut_$$"
stage="/tmp/$prefix"
datastore_ssh() { timeout 60 ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client_ssh() { timeout 60 ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
trap 'for name in killed psql; do datastore_ssh "sudo -u postgres dropdb --force --if-exists ${prefix}_$name"; done; client_ssh "rm -rf $stage"' EXIT
for name in killed psql; do datastore_ssh "sudo -u postgres createdb -O '$owner' '${prefix}_$name'"; done

client_ssh "mkdir -m 700 $stage $stage/alerts $stage/cases $stage/cmdb"
scp "${ssh_options[@]}" "$new" "$client_user@$client_address:$stage/new"
index=0
for binary in "$@"; do
    index=$((index + 1))
    scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:$stage/older$index"
done
for module in alerts cases cmdb; do
    scp "${ssh_options[@]}" "$here/crates/$module/migrations/"0*.sql "$client_user@$client_address:$stage/$module/"
done

timeout 1500 ssh "${ssh_options[@]}" "$client_user@$client_address" "PREFIX=$prefix STAGE=$stage OLDER=$index bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
readonly POLLS=120
readonly PORT=$((20000 + $$ % 20000))
cd "$STAGE"
umask 077
printf '%s' "$POSTGRES_PASSWORD" >password
printf 'passwordpassword\n' >compromised.txt
head -c 32 /dev/urandom >store.key
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
export PGHOST="$DATASTORE_DOMAIN" PGPORT="$POSTGRES_PORT" PGUSER="$POSTGRES_USER"
psql_plain=(psql -X -q -tA -v ON_ERROR_STOP=1)
sql() { "${psql_plain[@]}" -c "$1"; }
failures=0
platform=
trap '[[ -z "$platform" ]] || kill -KILL "$platform" 2>/dev/null || true' EXIT
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
site() {
    export PGDATABASE="${PREFIX}_$1"
    cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $PGDATABASE
user: $POSTGRES_USER
password_file: $STAGE/password
ca_file: /etc/ostyr-lab/ca.pem
YAML
    cat >module.yaml <<YAML
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "$2"
  pg_settings: $STAGE/pg.yaml
  accounts_store: $STAGE/accounts.json
  audit_log: $STAGE/audit.log
  key_file: $STAGE/store.key
  compromised_list: $STAGE/compromised.txt
YAML
}
start() { timeout -k 5 1200 "./$1" module.yaml >"$2" 2>&1 & platform=$!; }
stop() {
    kill -"$1" "$(pgrep -P "$platform")"
    wait "$platform" || true
    platform=
}
http() { curl -s -o /dev/null --max-time 5 -w '%{http_code}' "http://127.0.0.1:$PORT$1" || true; }
reached() {
    local attempt
    for attempt in $(seq "$POLLS"); do
        if [[ "$("${@:3}")" == "$1" ]]; then return 0; fi
        sleep 0.5
    done
    echo "FAIL not reached: $2"
    failures=$((failures + 1))
}
versions="SELECT coalesce(max(version), 'none') FROM public.schema_migrations WHERE namespace = 'cmdb'"
bad="SELECT coalesce(string_agg(oid::regprocedure::text, ' '), 'none') FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND NOT coalesce(proconfig, '{}') @> ARRAY['search_path=pg_catalog, public, pg_temp']"
blocked="SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%006_cmdb_search_path_pg_temp%' AND pid <> pg_backend_pid()"
cut_state() {
    check "$1: last cmdb record" 005_cmdb_tenant_room_64_bit "$(sql "$versions")"
    check "$1: functions without the pinned path" "cmdb_tenant_room(text)" "$(sql "$bad")"
}
older_never_serve() {
    local binary attempt code
    for binary in $(seq "$OLDER"); do
        for attempt in 1 2 3; do
            start "older$binary" "older$binary.log"
            sleep 12
            check "$1: older$binary start $attempt answers" 000 "$(http /health)"
            if kill -0 "$platform" 2>/dev/null; then
                stop KILL
                code=waiting
            else
                code=0
                wait "$platform" || code=$?
                platform=
            fi
            echo "older$binary start $attempt: $code: $(grep -o 'function(s) of any module.*' "older$binary.log" | head -n 1)"
        done
    done
    cut_state "$1 after the older binaries"
}
new_serves() {
    start new new.log
    reached 200 "$1: the new platform serves" http /health
    check "$1: /health" 200 "$(http /health)"
    check "$1: /alerts without a token" 401 "$(http /alerts)"
    check "$1: last cmdb record" 008_cmdb_mac_canonical "$(sql "$versions")"
    check "$1: functions without the pinned path" none "$(sql "$bad")"
    check "$1: waits" 0 "$(grep -c 'not started' new.log || true)"
    grep 'migrations checked\|"serving"' new.log
    stop INT
}

echo "--- 1. the platform is killed between cmdb 005 and 006"
site killed "alerts"
start new first.log
reached 200 "the first start serves alerts" http /health
stop INT
mkfifo hold
"${psql_plain[@]}" <hold >/dev/null &
holder=$!
exec 3>hold
echo "BEGIN; INSERT INTO public.schema_migrations (namespace, version, digest) VALUES ('cmdb', '006_cmdb_search_path_pg_temp', 'held');" >&3
sleep 1
site killed "alerts,cases,cmdb"
start new killed.log
reached 1 "the platform waits inside 006" sql "$blocked"
stop KILL
reached 0 "the killed platform's session has ended" sql "$blocked"
echo 'ROLLBACK;' >&3
echo '\q' >&3
exec 3>&-
wait "$holder"
check "last migration of the killed start" 006_cmdb_search_path_pg_temp "$(grep -o '"applying migration".*' killed.log | tail -n 1 | grep -o '006_cmdb_search_path_pg_temp')"
cut_state killed
older_never_serve killed
new_serves killed

echo "--- 2. the same state written by psql, each file with its record in one transaction"
site psql "alerts,cases,cmdb"
sql "CREATE TABLE public.schema_migrations (namespace text NOT NULL, version text NOT NULL, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (namespace, version))"
for file in alerts/*.sql cases/*.sql cmdb/00[1-5]*.sql; do
    digest="$(sha256sum "$file" | cut -d' ' -f1)"
    "${psql_plain[@]}" -1 -f "$file" -c "INSERT INTO public.schema_migrations (namespace, version, digest) VALUES ('${file%%/*}', '$(basename "$file" .sql)', '$digest')"
done
cut_state psql
older_never_serve psql
new_serves psql

echo "--- 3. a function no migration repairs: no listener, named, then served once repaired"
sql "CREATE FUNCTION public.planted() RETURNS integer LANGUAGE sql AS 'SELECT 1'"
start new planted.log
sleep 12
check "planted: /health" 000 "$(http /health)"
check "planted: listening sockets on the port" 0 "$(ss -Hltn "sport = :$PORT" | wc -l)"
check "planted: named once with every namespace" 1 "$(grep 'not started' planted.log | grep 'planted()' | grep -c '"namespace":"alerts,cases,cmdb"')"
sql "ALTER FUNCTION public.planted() SET search_path = pg_catalog, public, pg_temp"
reached 200 "planted: served after the repair" http /health
check "planted: /health after the repair" 200 "$(http /health)"
stop INT
echo "failures: $failures"
[[ "$failures" == 0 ]]
REMOTE
