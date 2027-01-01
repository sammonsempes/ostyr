#!/usr/bin/env bash
# Usage: crates/dns-rpz/tests/live-heartbeat.sh <lab-state-dir>
# Live proof of the ostyr-dns-rpz heartbeat (V5H9) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>) with the real ostyr-healthcheck file-age.
# The lab has no Unbound, so /usr/sbin/unbound-control is a stand-in script: auth_zone_reload succeeds, list_auth_zones prints the serial of the zone file.
# Build first: cargo build --target x86_64-unknown-linux-musl -p dns-rpz -p healthcheck --bins
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-heartbeat.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/debug"
[[ -x "$musl/ostyr-dns-rpz" && -x "$musl/ostyr-healthcheck" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-dns-rpz" "$musl/ostyr-healthcheck" "$client_user@$client_address:/tmp/" >/dev/null
ssh "${ssh_options[@]}" "$client_user@$client_address" "cat >/tmp/rpz-hb-remote.sh" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work=$(mktemp -d /tmp/rpz-hb.XXXXXX)
hbdir=$(mktemp -d /tmp/rpz-hb-dir.XXXXXX)
hb=$hbdir/beat
max_age=100
pid=""
cleanup() {
    [[ -n "$pid" ]] && kill -KILL "$pid" 2>/dev/null || true
    sudo rm -f /usr/sbin/unbound-control
    rm -rf "$work" "$hbdir"
}
trap cleanup EXIT
cd "$work"
umask 077
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.iocs_v2 SYNC" >/dev/null
ch "CREATE TABLE ostyr.iocs_v2 (tenant String, ioc_type LowCardinality(String), value String, feed String, feed_version String, confidence UInt8, tlp LowCardinality(String), first_seen DateTime('UTC'), last_seen DateTime('UTC'), expires_at DateTime('UTC'), version UInt32, checked UInt8 DEFAULT 0) ENGINE = ReplacingMergeTree(version) ORDER BY (tenant, ioc_type, value, feed)" >/dev/null
ch "INSERT INTO ostyr.iocs_v2 VALUES ('tenant-a', 'domain', 'evil.example.com', 'pub', 'v1', 90, 'amber', now(), now(), now() + 86400, toUInt32(now()), 1)"
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
cat >feeds.yaml <<YAML
feeds: []
clickhouse:
  url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
  user: $CLICKHOUSE_USER
  password_file: $work/ch.pw
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  timeout_ms: 5000
  tenant: tenant-a
YAML
cat >policy.yaml <<YAML
zone: rpz.example.org
soa:
  mname: ns1.example.org
  rname: hostmaster.example.org
ns: [ns1.example.org]
unbound:
  zonefile: $work/zone.db
YAML
sudo tee /usr/sbin/unbound-control >/dev/null <<STUB
#!/bin/bash
case "\$1" in
auth_zone_reload) exit 0 ;;
list_auth_zones) serial=\$(awk '/ SOA /{print \$6}' $work/zone.db); printf 'rpz.example.org.\tserial %s\n' "\$serial" ;;
*) exit 1 ;;
esac
STUB
sudo chmod 755 /usr/sbin/unbound-control
settings() {
    printf 'policy_file: %s/policy.yaml\naudit_file: %s/audit.log\nioc_source: clickhouse:%s/feeds.yaml\ncounter_file: %s/counter\nzone_file: %s/zone.db\ninterval_seconds: 60\nheartbeat_file: %s\n' \
        "$work" "$work" "$work" "$work" "$work" "${1:-$hb}" >service.yaml
}
health() { /tmp/ostyr-healthcheck file-age "$hb" "$max_age" && echo "  healthy (exit 0)" || echo "  unhealthy (exit $?)"; }
wait_for() {
    for _ in $(seq 1 150); do grep -q "$1" service.log && return 0; sleep 1; done
    echo "  timed out waiting for $1"; tail -5 service.log; return 1
}
settings
echo "=== A: a stale file is removed at start; the first healthy round touches"
: >"$hb"
touch -d '2 hours ago' "$hb"
echo "  before the start: $(health 2>&1 | tr '\n' ' ')"
/tmp/ostyr-dns-rpz "$work/service.yaml" 2>service.log &
pid=$!
wait_for "round finished"
sleep 1
echo "  after the first round:"
health
grep -c "evil.example.com" zone.db | sed 's/^/  zone lines naming the IOC: /'

echo "=== B: ClickHouse stopped (host firewall drop): the round fails, the file ages past the max age"
sudo iptables -I OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
sleep $((max_age + 90))
echo "  $((max_age + 90)) s later:"
health
grep -c "ClickHouse IOC source failed" service.log | sed 's/^/  source failures logged: /'
echo "=== C: ClickHouse back: healthy again after the next round"
sudo iptables -D OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
for _ in $(seq 1 40); do /tmp/ostyr-healthcheck file-age "$hb" 20 >/dev/null 2>&1 && break; sleep 5; done
health
grep 'heartbeat' service.log | sed 's/^[^ ]* //'
echo "  password hits in the log: $(grep -c -F "$CLICKHOUSE_PASSWORD" service.log || true)"
kill -TERM "$pid"
wait "$pid" && echo "  exit 0" || echo "  exit $?"
pid=""

echo "=== D: a reload changing heartbeat_file is refused (restart only)"
settings
/tmp/ostyr-dns-rpz "$work/service.yaml" 2>service.log &
pid=$!
wait_for "round finished"
settings "$hbdir/other"
kill -HUP "$pid"
sleep 3
echo "  denied audit lines: $(grep -c denied audit.log || true); other path created: $(test -e "$hbdir/other" && echo yes || echo no)"
kill -TERM "$pid"
wait "$pid" && echo "  exit 0" || echo "  exit $?"
pid=""

echo "=== E: hostile paths refused at start"
refuse() {
    settings "$2"
    if timeout 60 /tmp/ostyr-dns-rpz "$work/service.yaml" 2>f.log; then echo "  $1: started (unexpected)"; else echo "  $1: refused: $(tail -1 f.log)"; fi
}
refuse equals-zone "$work/zone.db"
refuse equals-audit "$work/audit.log"
refuse equals-counter "$work/counter"
refuse equals-password "$work/ch.pw"
refuse equals-feeds "$work/feeds.yaml"
refuse equals-settings "$work/service.yaml"
refuse below-audit-dir "$work/beat"
rm -f "$hb"
ln -s "$work/ch.pw" "$hb"
settings
timeout 30 /tmp/ostyr-dns-rpz "$work/service.yaml" 2>f.log &
pid=$!
wait_for_f() { for _ in $(seq 1 60); do grep -q "round finished" f.log && return 0; sleep 1; done; }
wait_for_f
echo "  symlink at the path replaced by a regular file at start: $(test -f "$hb" && ! test -L "$hb" && echo yes || echo no); password file still $(wc -c <"$work/ch.pw") bytes"
kill -TERM "$pid" || true
wait "$pid" || true
pid=""
echo "live-heartbeat done"
REMOTE
ssh "${ssh_options[@]}" "$client_user@$client_address" "timeout 1500 bash /tmp/rpz-hb-remote.sh"
