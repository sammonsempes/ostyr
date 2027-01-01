#!/bin/bash
set -euo pipefail
umask 077
readonly SERVER=https://clickhouse:8443/
readonly SCHEMA_FILE=/etc/ostyr-schema/schema.sql
readonly WGET_CONFIG=/tmp/wgetrc
readonly STATEMENT_FILE=/tmp/statement.sql
readonly DATABASE=ostyr
readonly DEDUP_WINDOW=100000
readonly VERTICAL_MERGE_MIN_ROWS=1
readonly VERTICAL_MERGE_MIN_BYTES=0
printf 'http_user=schema\nhttp_password=%s\nauth_no_challenge=on\nca_certificate=/run/secrets/pg_ca\n' "$(cat /run/secrets/clickhouse_schema_password)" >"$WGET_CONFIG"
export WGETRC="$WGET_CONFIG"
post() {
    wget --content-on-error --no-verbose --tries=1 --output-document=- --post-file="$STATEMENT_FILE" "$1"
}
set_events_setting() {
    local name="$1" expected="$2" seen
    printf 'ALTER TABLE events MODIFY SETTING %s = %s' "$name" "$expected" >"$STATEMENT_FILE"
    post "$SERVER?database=$DATABASE"
    printf "SELECT extract(engine_full, '%s = ([0-9]+)') FROM system.tables WHERE database = '%s' AND name = 'events'" "$name" "$DATABASE" >"$STATEMENT_FILE"
    seen="$(post "$SERVER")"
    if [[ "$seen" != "$expected" ]]; then
        printf 'events setting %s is %s, expected %s\n' "$name" "${seen:-not set}" "$expected" >&2
        exit 1
    fi
}
printf 'CREATE DATABASE IF NOT EXISTS %s' "$DATABASE" >"$STATEMENT_FILE"
post "$SERVER"
mapfile -t lines <"$SCHEMA_FILE"
statement=""
count=0
for line in "${lines[@]}"; do
    if [[ "$line" == ";" ]]; then
        printf '%s' "$statement" >"$STATEMENT_FILE"
        post "$SERVER?database=$DATABASE"
        count=$((count + 1))
        statement=""
    else
        statement+="$line"$'\n'
    fi
done
set_events_setting non_replicated_deduplication_window "$DEDUP_WINDOW"
set_events_setting vertical_merge_algorithm_min_rows_to_activate "$VERTICAL_MERGE_MIN_ROWS"
set_events_setting vertical_merge_algorithm_min_bytes_to_activate "$VERTICAL_MERGE_MIN_BYTES"
printf 'schema applied: %s statements\n' "$count"
