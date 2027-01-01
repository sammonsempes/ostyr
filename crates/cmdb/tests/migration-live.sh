#!/usr/bin/env bash
# Usage: crates/cmdb/tests/migration-live.sh <lab-state-dir>
# Live check of migration 008 (canonical MAC) on the PostgreSQL of a datastore-pair lab (lab/up.sh <task> with LAB_PROFILE=datastore-pair).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lab_state="${1:?usage: migration-live.sh <lab-state-dir>}"
read -r _ user address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$address" ]] || { echo "no datastore VM in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

scp "${ssh_options[@]}" "$here"/migrations/00[1-8]_*.sql "$user@$address:/tmp/"
ssh "${ssh_options[@]}" "$user@$address" 'bash -s' <<'REMOTE'
set -euo pipefail
database=cmdb_live_$$
sudo -u postgres createdb "$database"
trap 'sudo -u postgres dropdb --if-exists "$database"' EXIT
run() { sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected $2 got $3"; failures=$((failures + 1)); fi
}
for number in 1 2 3 4 5 6 7; do run -f /tmp/00${number}_*.sql; done

run -c "
INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version)
SELECT t, a, 'server', 'in_service', 1 FROM (VALUES ('a'), ('b')) tenants(t), (VALUES ('x1'), ('x2'), ('x3'), ('x4'), ('x5'), ('x6'), ('x7')) assets(a);
INSERT INTO cmdb_identity_keys (tenant, key, value, asset) VALUES
 ('a', 'mac', 'aa:bb:cc:dd:ee:01', 'x1'), ('a', 'mac', 'AA-BB-CC-DD-EE-01', 'x2'),
 ('a', 'mac', 'aa-bb-cc-dd-ee-02', 'x3'), ('a', 'mac', 'AA:BB:CC:DD:EE:02', 'x4'),
 ('a', 'mac', 'bad', 'x5'), ('a', 'mac', '01-00-5E-00-00-01', 'x6'), ('a', 'mac', '01:00:5e:00:00:01', 'x7'),
 ('b', 'mac', 'aa:bb:cc:dd:ee:01', 'x1'), ('b', 'serial_number', 'aa:bb:cc:dd:ee:01', 'x2');"

data_part() { sed '/^ALTER TABLE/,$d' /tmp/008_cmdb_mac_canonical.sql; }
data_part > /tmp/data_008.sql
migrate_output="$(sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -f /tmp/data_008.sql 2>&1)"
echo "migration output: $migrate_output"
check "legacy count warning" 1 "$(grep -c 'cmdb.mac_legacy count=5' <<<"$migrate_output")"
keys() { run -c "SELECT string_agg(asset || '=' || value, ',' ORDER BY asset) FROM cmdb_identity_keys WHERE tenant = '$1' AND key = 'mac'"; }
check "tenant a keys" "x1=aa:bb:cc:dd:ee:01,x2=AA-BB-CC-DD-EE-01,x3=AA-BB-CC-DD-EE-02,x4=AA:BB:CC:DD:EE:02,x5=bad,x6=01-00-5E-00-00-01,x7=01:00:5e:00:00:01" "$(keys a)"
check "tenant b rewritten, no cross-tenant loser" "x1=AA-BB-CC-DD-EE-01" "$(keys b)"
check "non-mac key untouched" "aa:bb:cc:dd:ee:01" "$(run -c "SELECT value FROM cmdb_identity_keys WHERE key = 'serial_number'")"
conflicts() { run -c "SELECT string_agg(asset || '>' || current_value || '>' || observed_value || '>' || current_source || '>' || observed_source || '>' || resolution, ',' ORDER BY asset) FROM cmdb_conflicts WHERE tenant = '$1' AND attribute = 'key:mac'"; }
check "tenant a conflicts" "x1>x2>aa:bb:cc:dd:ee:01>cmdb>cmdb>kept_current,x4>x3>AA:BB:CC:DD:EE:02>cmdb>cmdb>kept_current" "$(conflicts a)"
check "tenant b has no conflict" "" "$(conflicts b)"
sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "$database" -f /tmp/data_008.sql >/dev/null 2>&1
check "second run keeps keys" "x1=aa:bb:cc:dd:ee:01,x2=AA-BB-CC-DD-EE-01,x3=AA-BB-CC-DD-EE-02,x4=AA:BB:CC:DD:EE:02,x5=bad,x6=01-00-5E-00-00-01,x7=01:00:5e:00:00:01" "$(keys a)"
check "second run adds no conflict" 2 "$(run -c "SELECT count(*) FROM cmdb_conflicts")"
run -c "ALTER TABLE cmdb_identity_keys ADD CONSTRAINT cmdb_identity_keys_mac_canonical CHECK (key <> 'mac' OR value ~ '^[0-9A-F]{2}(-[0-9A-F]{2}){5}\$') NOT VALID"
run -c "INSERT INTO cmdb_assets (tenant, id, kind, lifecycle, version) VALUES ('a', 'n1', 'server', 'in_service', 1)"
refused="$(sudo -u postgres psql -X -q -tA -d "$database" -c "INSERT INTO cmdb_identity_keys (tenant, key, value, asset) VALUES ('a', 'mac', 'aa:bb:cc:dd:ee:09', 'n1')" 2>&1 || true)"
check "raw lower-case insert fails the CHECK" 1 "$(grep -c 'cmdb_identity_keys_mac_canonical' <<<"$refused")"
run -c "INSERT INTO cmdb_identity_keys (tenant, key, value, asset) VALUES ('a', 'mac', 'AA-BB-CC-DD-EE-09', 'n1'), ('a', 'name', 'any text', 'n1')"
check "canonical mac and other key kinds insert" 1 "$(run -c "SELECT count(*) FROM cmdb_identity_keys WHERE asset = 'n1' AND key = 'mac'")"
sudo -u postgres createdb "${database}_whole"
whole=ok
for number in 1 2 3 4 5 6 7 8; do
    sudo -u postgres psql -X -q -tA -v ON_ERROR_STOP=1 -d "${database}_whole" -f /tmp/00${number}_*.sql >/dev/null 2>&1 || whole="fail at $number"
done
sudo -u postgres dropdb "${database}_whole"
check "migrations 001 to 008 apply whole on a clean database" ok "$whole"
exit "$failures"
REMOTE
