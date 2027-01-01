#!/bin/bash
set -u
probe="$1"
config="$2"
password_file="$3"
lock_key=7021103100
export PGPASSWORD PGHOST PGUSER=ostyr PGDATABASE=ostyr PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
PGPASSWORD="$(cat "$password_file")"
PGHOST=datastore.lab.test
waiter_sql="SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory'"
granted_sql="SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted"

query() { psql -qAtX -c "$1"; }

wait_for_count_at_least() {
    local attempt
    for attempt in $(seq 1 40); do
        if [ "$(query "$1")" -ge 1 ]; then return 0; fi
        sleep 0.5
    done
    echo "timed out waiting for: $1"
    return 1
}

query "DROP TABLE IF EXISTS public.schema_migrations"
psql -qAtX -c "SELECT pg_advisory_lock($lock_key); SELECT pg_sleep(90)" >/dev/null 2>&1 &
holder=$!
wait_for_count_at_least "$granted_sql" || exit 1
"$probe" "$config" >/dev/null 2>&1 &
migrator=$!
wait_for_count_at_least "$waiter_sql" || exit 1
echo "waiters before stop: $(query "$waiter_sql")"
kill -9 "$migrator"
wait "$migrator" 2>/dev/null
sleep 15
echo "waiters 15 s after the process is gone: $(query "$waiter_sql")"
query "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND granted" >/dev/null
wait "$holder" 2>/dev/null
sleep 3
echo "schema_migrations exists after the lock was released: $(query "SELECT to_regclass('public.schema_migrations') IS NOT NULL")"
echo "migration backends still running: $(query "SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%schema_migrations%' AND pid <> pg_backend_pid()")"
