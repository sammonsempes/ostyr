#!/usr/bin/env bash
# Usage: crates/ad-export/tests/live-pipeline.sh <lab-state-dir>
# Live proof of the whole V5-F2 chain on an ad-pair lab (LAB_PROFILE=ad-pair lab/up.sh <task>): the Samba DC, ostyr-ad-export (musl release build, run as the
# unprivileged user on client), the sealed snapshot, ostyr-attack-paths storing its report in a PostgreSQL installed on client (own CA, TLS verify-full),
# the report read back with psql, ad_posture on the same file, then the hostile objects of plant-eve.sh, and the heartbeat file fresh, missing and stale.
# Build first: CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl -p ad-export -p attack-paths -p healthcheck -p ad-posture --bins --examples
# Every wait is a capped poll that names its timeout. The services run under timeout inside the VM, never bare.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-pipeline.sh <lab-state-dir>}"
read -r dc_user dc_address < <(awk '$1 == "dc" {print $2, $3}' "$lab_state/vms.txt")
read -r client_user client_address < <(awk '$1 == "client" {print $2, $3}' "$lab_state/vms.txt")
[[ -n "${dc_address:-}" && -n "${client_address:-}" ]] || { echo "dc and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
for binary in "$release/ostyr-ad-export" "$release/ostyr-attack-paths" "$release/ostyr-healthcheck" "$release/examples/ad_posture" "$release/examples/ad_paths"; do
    [[ -x "$binary" ]] || { echo "build it first, see the header: $binary" >&2; exit 2; }
done

on_client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
on_dc() { ssh -n "${ssh_options[@]}" "$dc_user@$dc_address" "$@"; }
client_script() { ssh "${ssh_options[@]}" "$client_user@$client_address" bash -s -- "$@"; }

failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
check_contains() {
    if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found [$2]"; else echo "FAIL $1: [$2] missing from [$3]"; failures=$((failures + 1)); fi
}

pipe=/home/$client_user/pipe
threshold=3995
dc_dn_base='DC=lab,DC=test'
cleanup() {
    on_client "sudo iptables -D OUTPUT -d $dc_address -j DROP 2>/dev/null || true; for pidfile in $pipe/run/*.pid; do [ -f \"\$pidfile\" ] && kill -TERM \$(cat \"\$pidfile\") 2>/dev/null || true; done" || true
}
trap cleanup EXIT

echo "--- client preparation: PostgreSQL with its own CA, stand-in sops, directories"
scp "${ssh_options[@]}" "$lab_state/ro_password" "$client_user@$client_address:/tmp/pipe-ro.pw" >/dev/null
for binary in "$release/ostyr-ad-export" "$release/ostyr-attack-paths" "$release/ostyr-healthcheck" "$release/examples/ad_posture" "$release/examples/ad_paths"; do
    scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/pipe-$(basename "$binary")" >/dev/null
done
client_script "$pipe" <<'REMOTE'
set -euo pipefail
pipe="$1"
umask 077
sudo mkdir -p /var/empty
sudo install -m 644 -o root -g root /tmp/pipe-ro.pw /usr/local/share/ostyr-lab-ro.pw
printf '#!/bin/sh\ncat >/dev/null\nexec cat /usr/local/share/ostyr-lab-ro.pw\n' | sudo tee /usr/bin/sops >/dev/null
sudo chmod 755 /usr/bin/sops
if ! dpkg -s postgresql >/dev/null 2>&1; then
    sudo apt-get update -qq >/dev/null
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql >/dev/null
fi
version="$(ls /etc/postgresql | head -1)"
rm -rf "$pipe"
mkdir -p "$pipe"
chmod 700 "$pipe"
(cd "$pipe" && mkdir -m 700 bin cfg secrets age snap run pg tags log)
work="$pipe/pg"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.pem" -subj "/CN=pipe-ca" -days 2 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$work/srv.key" -out "$work/srv.csr" -subj "/CN=client.lab.test" 2>/dev/null
printf 'subjectAltName=DNS:client.lab.test\nbasicConstraints=CA:FALSE\n' >"$work/ext.cnf"
openssl x509 -req -in "$work/srv.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -out "$work/srv.pem" -days 2 -extfile "$work/ext.cnf" 2>/dev/null
sudo install -d -o postgres -g postgres -m 700 /var/lib/postgresql/pipe-tls
sudo install -o postgres -g postgres -m 600 "$work/srv.key" /var/lib/postgresql/pipe-tls/srv.key
sudo install -o postgres -g postgres -m 644 "$work/srv.pem" /var/lib/postgresql/pipe-tls/srv.pem
printf "listen_addresses = '*'\nssl = on\nssl_cert_file = '/var/lib/postgresql/pipe-tls/srv.pem'\nssl_key_file = '/var/lib/postgresql/pipe-tls/srv.key'\npassword_encryption = 'scram-sha-256'\n" |
    sudo tee "/etc/postgresql/$version/main/conf.d/pipe.conf" >/dev/null
if ! sudo grep -q '^hostssl ap ap' "/etc/postgresql/$version/main/pg_hba.conf"; then
    printf 'hostssl ap ap 0.0.0.0/0 scram-sha-256\n' | sudo tee -a "/etc/postgresql/$version/main/pg_hba.conf" >/dev/null
fi
sudo systemctl restart postgresql
password="$(openssl rand -hex 16)"
sudo -u postgres psql -X -q -c "DROP DATABASE IF EXISTS ap" -c "DROP ROLE IF EXISTS ap" -c "CREATE ROLE ap LOGIN PASSWORD '$password'" -c "CREATE DATABASE ap OWNER ap"
printf '%s' "$password" >"$work/password"
chmod 600 "$work/password"
cat >"$pipe/cfg/pg.yaml" <<YAML
host: client.lab.test
port: 5432
database: ap
user: ap
password_file: $pipe/pg/password
ca_file: $pipe/pg/ca.pem
YAML
for name in ostyr-ad-export ostyr-attack-paths ostyr-healthcheck ad_posture ad_paths; do
    install -m 755 "/tmp/pipe-$name" "$pipe/bin/$name"
done
printf 'AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54K\n' >"$pipe/age/age.key"
chmod 600 "$pipe/age/age.key"
cat >"$pipe/secrets/ad.enc.yaml" <<YAML
bind:
    password: ENC[AES256_GCM,data:abcd,iv:efgh,tag:ijkl,type:str]
sops:
    age:
        - recipient: age1$(printf 'q%.0s' $(seq 1 58))
          enc: |
              -----BEGIN AGE ENCRYPTED FILE-----
              abcd
              -----END AGE ENCRYPTED FILE-----
    mac: ENC[AES256_GCM,data:abcd,iv:efgh,tag:ijkl,type:str]
YAML
chmod 600 "$pipe/secrets/ad.enc.yaml"
cat >"$pipe/cfg/export.yaml" <<YAML
audit_file: $pipe/log/export-audit.log
secrets_dir: $pipe/secrets
age_key_file: $pipe/age/age.key
heartbeat_file: $pipe/run/heartbeat
interval_seconds: 3600
deadline_seconds: 60
tenants:
  - name: 'acme'
    snapshot_file: $pipe/snap/acme.json
    ldaps_url: 'ldaps://dc.lab.test'
    bind_dn: 'CN=ostyr-ro,CN=Users,DC=lab,DC=test'
    base_dn: 'DC=lab,DC=test'
    ca_file: /usr/local/share/ostyr-lab/ad/ca.pem
    bind_password: 'sops:ad.enc.yaml#bind.password'
YAML
printf 'critical: []\n' >"$pipe/tags/tags.yaml"
"$pipe/bin/ostyr-attack-paths" seal-tags "$pipe/tags/tags.yaml"
cat >"$pipe/cfg/attack.yaml" <<YAML
pg_settings: $pipe/cfg/pg.yaml
audit_file: $pipe/log/attack-audit.log
interval_seconds: 3600
deadline_seconds: 60
max_depth: 8
max_paths: 1000
tenants:
  - tenant: 'acme'
    snapshot_file: $pipe/snap/acme.json
    tags_file: $pipe/tags/tags.yaml
YAML
printf 'krbtgt_max_age_days: 180\nprivileged_max_members: 10\ninactive_days: 90\n' >"$pipe/cfg/thresholds.yaml"
echo "client ready"
REMOTE

echo "--- the lab domain gets a non-admin path: hd -> ops -> Domain Admins"
on_dc "sudo samba-tool user create hd 'Lab-Passw0rd!x1' >/dev/null 2>&1 || true; sudo samba-tool group add ops >/dev/null 2>&1 || true; \
sudo samba-tool group addmembers ops hd >/dev/null 2>&1 || true; sudo samba-tool group addmembers 'Domain Admins' ops >/dev/null 2>&1 || true; \
sudo samba-tool group listmembers ops; sudo samba-tool group listmembers 'Domain Admins'"

node_id() { printf 'ad:%s' "$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sha256sum | cut -d' ' -f1)"; }
hd_id="$(node_id "CN=hd,CN=Users,$dc_dn_base")"
ops_id="$(node_id "CN=ops,CN=Users,$dc_dn_base")"
admins_id="$(node_id "CN=Domain Admins,CN=Users,$dc_dn_base")"

echo "--- the tag file names Domain Admins as the critical asset (a manual tag names the hashed id), sealed by seal-tags"
on_client "printf 'critical:\n  - $admins_id\n' >$pipe/tags/tags.yaml && $pipe/bin/ostyr-attack-paths seal-tags $pipe/tags/tags.yaml"

start_service() {
    on_client "cd $pipe && { nohup timeout 1200 bin/$1 cfg/$2.yaml >log/$1.log 2>&1 </dev/null & echo \$! >$pipe/run/$1.pid; }"
}
stop_service() {
    on_client "kill -TERM \$(cat $pipe/run/$1.pid) 2>/dev/null || true; for i in \$(seq 1 120); do kill -0 \$(cat $pipe/run/$1.pid) 2>/dev/null || exit 0; sleep 1; done; echo 'stop timeout: 120 s' >&2; exit 1"
}
wait_for_log() {
    local service="$1" text="$2" seconds="$3"
    on_client "for i in \$(seq 1 $seconds); do grep -q '$text' $pipe/log/$service.log && exit 0; sleep 1; done; echo 'timeout ($seconds s) waiting for: $text' >&2; tail -5 $pipe/log/$service.log >&2; exit 1"
}
psql_ap() {
    on_client "PGPASSWORD=\$(cat $pipe/pg/password) PGSSLMODE=verify-full PGSSLROOTCERT=$pipe/pg/ca.pem psql -X -q -tA -v ON_ERROR_STOP=1 -h client.lab.test -U ap -d ap -c \"$1\""
}

round() {
    local label="$1"
    echo "--- $label: export round"
    on_client "rm -f $pipe/snap/acme.json; : >$pipe/log/ostyr-ad-export.log"
    start_service ostyr-ad-export export
    wait_for_log ostyr-ad-export "tenant snapshot written" 600
    on_client "cat $pipe/log/ostyr-ad-export.log"
    check "$label: the heartbeat is fresh after the healthy round" "ok" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
    stop_service ostyr-ad-export
    echo "--- $label: attack-paths round into PostgreSQL"
    on_client ": >$pipe/log/ostyr-attack-paths.log"
    start_service ostyr-attack-paths attack
    wait_for_log ostyr-attack-paths "attack path report" 300
    on_client "cat $pipe/log/ostyr-attack-paths.log"
    stop_service ostyr-attack-paths
}

assert_path() {
    local label="$1" body_row
    body_row="$(psql_ap "SELECT body FROM attack_path_report WHERE tenant = 'acme' ORDER BY id DESC LIMIT 1")"
    echo "$label: report body (first 1500 bytes): ${body_row:0:1500}"
    check_contains "$label: the report holds hd" "$hd_id" "$body_row"
    check_contains "$label: the report holds ops" "$ops_id" "$body_row"
    check_contains "$label: the report holds Domain Admins" "$admins_id" "$body_row"
    check "$label: hd, ops and Domain Admins are one path" "1" "$(grep -c "$hd_id.*$ops_id.*$admins_id" <<<"$body_row" || true)"
}

round "baseline"
psql_ap "SELECT tenant, id, truncated, budget_reached, unsearched_count, octet_length(body), left(digest, 12) FROM attack_path_report ORDER BY id"
assert_path "baseline"
check "baseline: the report is complete" "f|f|0" "$(psql_ap "SELECT truncated, budget_reached, unsearched_count FROM attack_path_report WHERE tenant = 'acme' ORDER BY id DESC LIMIT 1")"
echo "--- ad_posture and ad_paths read the same snapshot file"
on_client "$pipe/bin/ad_posture $pipe/snap/acme.json $pipe/cfg/thresholds.yaml | head -20"
on_client "$pipe/bin/ad_paths $pipe/snap/acme.json $pipe/tags/tags.yaml | head -12"
baseline_findings="$(on_client "$pipe/bin/ad_posture $pipe/snap/acme.json $pipe/cfg/thresholds.yaml | wc -l")"
echo "baseline findings lines: $baseline_findings"

echo "--- hostile objects planted as eve: bidi-cn, many-memberof, many-users 2000"
"$lab_state/plant-eve.sh" bidi-cn
"$lab_state/plant-eve.sh" many-memberof
"$lab_state/plant-eve.sh" many-users 2000
round "hostile"
psql_ap "SELECT tenant, id, truncated, budget_reached, unsearched_count, octet_length(body), left(digest, 12) FROM attack_path_report ORDER BY id"
assert_path "hostile"
check "hostile: the stored report says truncated" "t" "$(psql_ap "SELECT truncated FROM attack_path_report WHERE tenant = 'acme' ORDER BY id DESC LIMIT 1")"
check_contains "hostile: the service warns of an incomplete graph" "incomplete graph, report marked truncated" "$(on_client "cat $pipe/log/ostyr-attack-paths.log")"
paths_output="$(on_client "$pipe/bin/ad_paths $pipe/snap/acme.json $pipe/tags/tags.yaml")"
check_contains "hostile: the victim is an incomplete node, 1 001 memberOf values dropped" "field=memberOf reason=gap dropped=1001 over_limit=true" "$paths_output"
check "hostile: the path hd -> ops -> Domain Admins is still printed" "1" "$(grep -c '^path hd .* -> ops .* -> Domain Admins' <<<"$paths_output" || true)"
posture_output="$(on_client "$pipe/bin/ad_posture $pipe/snap/acme.json $pipe/cfg/thresholds.yaml")"
echo "$posture_output" | head -30
check_contains "hostile: the bidi-cn object is named unreadable by ad_posture" '"check":"UnreadableObject"' "$posture_output"
check_contains "hostile: the bidi-cn object is refused for an unsafe character" "unsafe character" "$posture_output"
check_contains "hostile: the 1 001 memberOf list is named as dropped values" '"check":"DroppedValues"' "$posture_output"
check_contains "hostile: the attack graph counts the unreadable entry" "unreadable=1" "$paths_output"
hostile_lines="$(wc -l <<<"$posture_output")"
[[ "$hostile_lines" -gt "$baseline_findings" ]] && echo "PASS hostile: ad_posture names more findings ($hostile_lines > $baseline_findings)" || { echo "FAIL hostile: ad_posture findings $hostile_lines <= $baseline_findings"; failures=$((failures + 1)); }
check "hostile: the snapshot entry count grew by the planted users" "1" "$(on_client "grep -o '\"count\":[0-9]*' $pipe/snap/acme.json | head -1 | sed 's/.*://' | awk '{print (\$1 > 2000) ? 1 : 0}'")"

echo "--- heartbeat: start with the DC reachable"
on_client "rm -f $pipe/run/heartbeat; : >$pipe/log/ostyr-ad-export.log"
start_service ostyr-ad-export export
wait_for_log ostyr-ad-export "tenant snapshot written" 600
check "heartbeat: fresh with the DC reachable" "ok" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
stop_service ostyr-ad-export

echo "--- heartbeat: DC dropped by iptables, restart: remove_stale at start, the round fails, the file is missing"
on_client "sudo iptables -I OUTPUT -d $dc_address -j DROP; sudo iptables -S OUTPUT | grep $dc_address"
on_client ": >$pipe/log/ostyr-ad-export.log"
start_service ostyr-ad-export export
wait_for_log ostyr-ad-export "the tenant snapshot was not written" 300
on_client "grep 'not written' $pipe/log/ostyr-ad-export.log"
check "heartbeat: missing after a failed round" "missing" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
stop_service ostyr-ad-export

echo "--- heartbeat: the drop is lifted, restart, fresh after one good round"
on_client "sudo iptables -D OUTPUT -d $dc_address -j DROP"
on_client ": >$pipe/log/ostyr-ad-export.log"
start_service ostyr-ad-export export
wait_for_log ostyr-ad-export "tenant snapshot written" 600
check "heartbeat: fresh again after one good round" "ok" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"

echo "--- heartbeat: staleness by age (small maximum age, and the file aged past the threshold)"
on_client "sleep 3"
check "heartbeat: older than a 2 s maximum age is stale" "stale" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat 2" || true)"
on_client "touch -d '-$((threshold + 1)) seconds' $pipe/run/heartbeat"
check "heartbeat: past interval + longest round + 300 s is stale" "stale" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
on_client "touch -d '-$((threshold - 60)) seconds' $pipe/run/heartbeat"
check "heartbeat: inside the threshold is still ok" "ok" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
on_client "touch -d '+1 hour' $pipe/run/heartbeat"
check "heartbeat: a host clock moved back 1 h after a touch reads future, not ok" "future" "$(on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true)"
stop_service ostyr-ad-export

echo "--- start refusals on the same client: heartbeat inside the snapshot directory, and a hard link to the snapshot"
on_client "sed 's|^heartbeat_file: .*|heartbeat_file: $pipe/snap/heartbeat|' $pipe/cfg/export.yaml >$pipe/cfg/inside.yaml"
refusal="$(on_client "cd $pipe && timeout 60 bin/ostyr-ad-export cfg/inside.yaml 2>&1 || true")"
check_contains "refusal: a heartbeat inside the snapshot directory stops the start" "settings.heartbeat_file must not be a file of the service" "$refusal"
on_client "rm -f $pipe/run/heartbeat; ln $pipe/snap/acme.json $pipe/run/heartbeat"
refusal="$(on_client "cd $pipe && timeout 60 bin/ostyr-ad-export cfg/export.yaml 2>&1 || true")"
check_contains "refusal: a heartbeat hard-linked to the snapshot stops the start" "heartbeat_file_refused" "$refusal"
check "refusal: the snapshot is kept" "1" "$(on_client "test -s $pipe/snap/acme.json && echo 1 || echo 0")"
on_client "rm -f $pipe/run/heartbeat"

echo "failures=$failures"
exit "$failures"
