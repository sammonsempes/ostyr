#!/bin/bash
# Run as root on the datastore-pair client VM: live checks of the intel trigger indicator read and migration 0009 (T958B).
# Usage: [SUPER_SSH="ssh ... ubuntu@<datastore>"] live-intel-trigger.sh <bin-dir with ostyr-intel, hunt_intel_indicators and hunt_state>
# SUPER_SSH reaches the datastore VM: the scratch databases of step 4 are created there as the postgres superuser.
set -euo pipefail
BIN=$1
ENV_FILE=/etc/ostyr-lab/datastore.env
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a
umask 077
cd "$WORK"
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '%s' "$POSTGRES_PASSWORD" >pg.pw
printf '%s' 'reader-password-lab' >reader.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert "$DATASTORE_CA" -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
sql() { PGPASSWORD=$POSTGRES_PASSWORD PGSSLROOTCERT=$DATASTORE_CA PGSSLMODE=verify-full psql -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "${DB:-$POSTGRES_DATABASE}" -v ON_ERROR_STOP=1 -At "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
block() {
    cat <<YAML
  url: $url
  user: $1
  password_file: $WORK/$2
  ca_file: $DATASTORE_CA
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  tenant: $3
YAML
}

ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE tenant IN ('ta', 'tb') SETTINGS mutations_sync = 2" >/dev/null 2>&1 || echo 'no previous rows'
echo "--- setup: two tenants' feeds loaded by ostyr-intel, one reader user per tenant"
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
for tenant in a b; do
    ch "CREATE USER IF NOT EXISTS hunt_reader_$tenant IDENTIFIED BY 'reader-password-lab'" >/dev/null
    ch "GRANT SELECT ON ostyr.iocs_v2 TO hunt_reader_$tenant" >/dev/null
done
printf 'value\n1.2.3.4\n10.0.0.0/8\n2001:db8::/32\nevil.example\n' >a.csv
printf 'value\n5.6.7.8\n192.0.2.0/24\n' >b.csv
for tenant in ta tb; do
    file=$([[ $tenant == ta ]] && echo a.csv || echo b.csv)
    {
        printf 'feeds:\n  - name: lab\n    format: csv\n    path: %s/%s\n    tlp: red\n    ttl_seconds: 4000000000\n    mapping:\n      value: value\nclickhouse:\n' "$WORK" "$file"
        block "$CLICKHOUSE_USER" ch.pw "$tenant"
    } >"feeds-$tenant.yaml"
    printf 'feeds_file: %s/feeds-%s.yaml\naudit_file: %s/audit-%s.jsonl\ninterval_seconds: 60\n' "$WORK" "$tenant" "$WORK" "$tenant" >"service-$tenant.yaml"
    timeout 300 "$BIN/ostyr-intel" "service-$tenant.yaml" 2>"run-$tenant.log" &
    pid=$!
    for _ in $(seq 1 120); do grep -q 'intel round' "run-$tenant.log" && break; sleep 1; done
    kill -TERM "$pid"
    wait "$pid" || true
    grep 'intel round' "run-$tenant.log" | cut -c1-200
done
for tenant in ta tb; do
    short=${tenant#t}
    { printf 'url: %s\nuser: hunt_reader_%s\npassword_file: %s/reader.pw\nca_file: %s\ndatabase: ostyr\ntable: iocs\ndictionary: ioc_trie\ntenant: %s\ntimeout_ms: 60000\n' "$url" "$short" "$WORK" "$DATASTORE_CA" "$tenant"; } >"reader-$tenant.yaml"
done

echo "--- 1. each tenant's read returns its own set (domain counted and left out)"
check "tenant ta" "cidr	10.0.0.0/8|cidr	2001:db8::/32|ipv4	1.2.3.4" "$("$BIN/hunt_intel_indicators" reader-ta.yaml 2>ta.err | tr '\n' '|' | sed 's/|$//')"
check "ta counts" "values=3 refused=0 domains=1 other=0 gap=0" "$(cat ta.err)"
check "tenant tb" "cidr	192.0.2.0/24|ipv4	5.6.7.8" "$("$BIN/hunt_intel_indicators" reader-tb.yaml 2>tb.err | tr '\n' '|' | sed 's/|$//')"
check "tb counts" "values=2 refused=0 domains=0 other=0 gap=0" "$(cat tb.err)"

echo "--- 2. hostile stored values: quote, uppercase, 44 bytes are refused alone, the rest is read"
ch "INSERT INTO ostyr.iocs_v2 (tenant, ioc_type, value, feed, feed_version, confidence, tlp, first_seen, last_seen, expires_at, version, checked) VALUES
 ('tb', 'ipv4', '9.9.9.9''', 'hostile', '1', 50, 'red', now(), now(), now() + 86400, 1, 1),
 ('tb', 'ipv4', 'A.B.C.D', 'hostile', '1', 50, 'red', now(), now(), now() + 86400, 1, 1),
 ('tb', 'ipv6', '$(printf '1%.0s' $(seq 1 44))', 'hostile', '1', 50, 'red', now(), now(), now() + 86400, 1, 1)" >/dev/null
check "hostile tb" "cidr	192.0.2.0/24|ipv4	5.6.7.8" "$("$BIN/hunt_intel_indicators" reader-tb.yaml 2>tb.err | tr '\n' '|' | sed 's/|$//')"
check "hostile counts (the shared reader refuses them, the gap report carries them)" "values=2 refused=0 domains=0 other=0 gap=3" "$(cat tb.err)"

echo "--- 3. more than 250000 live indicators for ta: a named failure for ta only, tb still read"
ch "INSERT INTO ostyr.iocs_v2 (tenant, ioc_type, value, feed, feed_version, confidence, tlp, first_seen, last_seen, expires_at, version, checked)
 SELECT 'ta', 'ipv4', IPv4NumToString(toUInt32(number + 16777216)), 'bulk', '1', 50, 'red', now(), now(), now() + 86400, 1, 1 FROM numbers(250100)" >/dev/null
if "$BIN/hunt_intel_indicators" reader-ta.yaml >/dev/null 2>ta.err; then echo "FAIL ta accepted"; failures=$((failures + 1)); else echo "ta failed: $(cat ta.err)"; fi
check "tb after ta cap" "values=2 refused=0 domains=0 other=0 gap=3" "$("$BIN/hunt_intel_indicators" reader-tb.yaml 2>&1 >/dev/null)"

echo "--- 4. migration 0009: fresh database, replay, and a database at 0008"
admin_db() { ${SUPER_SSH:-} sudo -u postgres psql -v ON_ERROR_STOP=1 -q -At -d postgres "$@"; }
for name in fresh at0008; do
    SCRATCH=t958b_$name
    admin_db <<<"DROP DATABASE IF EXISTS $SCRATCH; CREATE DATABASE $SCRATCH OWNER $POSTGRES_USER;"
    printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s/pg.pw\nca_file: %s\n' "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$SCRATCH" "$POSTGRES_USER" "$WORK" "$DATASTORE_CA" >"pg-$name.yaml"
    "$BIN/hunt_state" "pg-$name.yaml" get ta x >/dev/null
    "$BIN/hunt_state" "pg-$name.yaml" get ta x >/dev/null
done
DB=t958b_at0008
sql -c "DROP TABLE hunt_intel_hunted, hunt_intel_alert_budget" -c "DELETE FROM schema_migrations WHERE version = 'hunt_packs_0009'"
check "at 0008 last version" "hunt_packs_0008" "$(sql -c "SELECT version FROM schema_migrations WHERE version LIKE 'hunt_packs_%' ORDER BY version DESC LIMIT 1")"
"$BIN/hunt_state" pg-at0008.yaml get ta x >/dev/null
"$BIN/hunt_state" pg-at0008.yaml get ta x >/dev/null
for name in fresh at0008; do
    DB=t958b_$name
    check "$name applied once" "1" "$(sql -c "SELECT count(*) FROM schema_migrations WHERE version = 'hunt_packs_0009'")"
    echo "$name tables: $(sql -c "SELECT string_agg(table_name, ',' ORDER BY table_name) FROM information_schema.tables WHERE table_name LIKE 'hunt_intel_%'")"
    echo "$name columns:"
    sql -F ' ' -c "SELECT table_name, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name LIKE 'hunt_intel_%' ORDER BY table_name, ordinal_position"
    echo "$name constraints:"
    sql -c "SELECT conrelid::regclass, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid::regclass::text LIKE 'hunt_intel_%' ORDER BY 1, 2"
    echo "$name grants on the tables: $(sql -c "SELECT count(*) FROM information_schema.role_table_grants WHERE table_name LIKE 'hunt_intel_%' AND grantee <> '$POSTGRES_USER'")"
done
DB=
admin_db <<<"DROP DATABASE t958b_fresh; DROP DATABASE t958b_at0008;"
ch "ALTER TABLE ostyr.iocs_v2 DELETE WHERE tenant IN ('ta', 'tb') SETTINGS mutations_sync = 2" >/dev/null
echo "failures=$failures"
exit "$failures"
