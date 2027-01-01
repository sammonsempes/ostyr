#!/usr/bin/env bash
# Usage: crates/cert-inventory/tests/scanthread-live.sh <lab-state-dir>   (lab: LAB_PROFILE=datastore-pair lab/up.sh <task>)
# F088B live proof: ostyr-certs under a systemd unit with a low TasksMax. A refused scan thread is a named failed round, the unit stays active
# with no panic line; a higher TasksMax lets a later round store the certificate.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: scanthread-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-certs"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p cert-inventory --bin ostyr-certs" >&2; exit 2; }

datastore() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

suffix="$$"
database="certs_st_$suffix"
owner="$(datastore "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore "sudo -u postgres createdb -O '$owner' '$database'"
cleanup() {
    datastore "sudo -u postgres dropdb --if-exists $database" || true
    client "sudo systemctl stop f088b.service 2>/dev/null; sudo systemctl reset-failed f088b.service 2>/dev/null; rm -rf /tmp/st-live /tmp/ostyr-certs" || true
}
trap cleanup EXIT

scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/ostyr-certs"

ssh "${ssh_options[@]}" "$client_user@$client_address" "SUFFIX=$suffix bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
rm -rf /tmp/st-live
mkdir -m 700 /tmp/st-live
cd /tmp/st-live
mkdir -m 755 certs
mkdir -m 700 pgfiles
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -out certs/one.pem -days 30 -subj /CN=scan.example.test -addext subjectAltName=DNS:scan.example.test 2>/dev/null
printf '%s' "$POSTGRES_PASSWORD" >pgfiles/password
chmod 600 pgfiles/password
cp /etc/ostyr-lab/ca.pem pgfiles/ca.pem
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: certs_st_$SUFFIX
user: $POSTGRES_USER
password_file: /tmp/st-live/pgfiles/password
ca_file: /tmp/st-live/pgfiles/ca.pem
YAML
cat >certs.yaml <<YAML
tenant: live3
pg_settings: /tmp/st-live/pg.yaml
audit_file: /tmp/st-live/audit.log
roots: [/tmp/st-live/certs]
host: scanner-1.lab
interval_seconds: 3600
max_depth: 4
deadline_seconds: 5
max_certs: 1000
YAML
REMOTE

unit_start() {
    client "sudo systemctl stop f088b.service 2>/dev/null; sudo systemctl reset-failed f088b.service 2>/dev/null; rm -f /tmp/st-live/audit.log
        started=\$(date +%s); echo \$started >/tmp/st-live/started; sudo systemd-run --quiet --unit=f088b --uid=\$(id -u) --gid=\$(id -g) -p TasksMax=$1 -p WorkingDirectory=/tmp/st-live -p StandardError=journal /tmp/ostyr-certs /tmp/st-live/certs.yaml"
}
journal() { client "sudo journalctl -u f088b.service --since @\$(cat /tmp/st-live/started) --no-pager -o cat | sed 's/\\x1b\\[[0-9;]*m//g'"; }

echo "== scan TasksMax for a refused scan thread"
chosen=""
for limit in $(seq 3 24); do
    unit_start "$limit" || true
    sleep 12
    state="$(client "systemctl is-active f088b.service || true")"
    refused="$(journal | grep -c 'refused a thread' || true)"
    panics="$(journal | grep -c 'panicked' || true)"
    echo "TasksMax=$limit active=$state refused_lines=$refused panic_lines=$panics"
    if [[ "$state" == active && "$refused" -ge 1 && "$panics" -eq 0 && -z "$chosen" ]]; then chosen="$limit"; break; fi
done
[[ -n "$chosen" ]] || { echo "FAIL no TasksMax gave a refused scan thread with the unit active"; exit 1; }

echo "== TasksMax=$chosen: the evidence"
journal | grep -E 'refused|round|serving' | head -20 || true
echo "unit state: $(client "systemctl show -p ActiveState -p SubState f088b.service | tr '\n' ' '")"

echo "== SIGTERM while the refused round waits for its next interval"
client "sudo systemctl kill -s TERM f088b.service"
sleep 3
echo "after SIGTERM: $(client "systemctl show -p ActiveState -p Result -p ExecMainStatus f088b.service | tr '\n' ' '")"
unit_start "$chosen"
sleep 8

echo "== a higher TasksMax: the next start stores the certificate (a failed round waits the full interval)"
unit_start 200
ok="no"
attempt=0
for attempt in $(seq 60); do
    if [[ "$(journal | grep -c 'scan round stored' || true)" -ge 1 ]]; then ok="yes"; break; fi
    sleep 1
done
echo "a stored round was logged: $ok (after $attempt tries)"
journal | grep -E 'scan round' | cut -c1-250
echo "unit: $(client "systemctl is-active f088b.service || true")"
echo "panic lines in the journal: $(journal | grep -c 'panicked' || true)"

echo "== SIGTERM"
client "sudo systemctl kill -s TERM f088b.service"
sleep 3
echo "after SIGTERM: $(client "systemctl show -p ActiveState -p Result -p ExecMainStatus f088b.service | tr '\n' ' '")"
