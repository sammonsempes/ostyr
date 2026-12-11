#!/usr/bin/env bash
# Usage: crates/backup-monitor/tests/jobthread-live.sh <lab-state-dir>   (lab: LAB_PROFILE=datastore-pair lab/up.sh <task>)
# F088A live proof: the service under a systemd unit with a low TasksMax. A refused round thread is a named, audited round failure, the unit stays
# active with no panic line; a higher TasksMax lets the next round run (retry within 300 s).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: jobthread-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-backup-monitor"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p backup-monitor --bin ostyr-backup-monitor" >&2; exit 2; }

datastore() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

suffix="$$"
database="backup_jt_$suffix"
owner="$(datastore "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore "sudo -u postgres createdb -O '$owner' '$database'"
cleanup() {
    datastore "sudo -u postgres dropdb --if-exists $database" || true
    client "sudo systemctl stop f088a.service 2>/dev/null; sudo systemctl reset-failed f088a.service 2>/dev/null; sudo rm -f /usr/bin/restic; rm -rf /tmp/jt-live /tmp/ostyr-backup-monitor" || true
}
trap cleanup EXIT

scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/ostyr-backup-monitor"
scp "${ssh_options[@]}" "$here/crates/backup-monitor/tests/fixtures/fake-service-restic.sh" "$client_user@$client_address:/tmp/fake-service-restic.sh"

ssh "${ssh_options[@]}" "$client_user@$client_address" "SUFFIX=$suffix bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
rm -rf /tmp/jt-live
mkdir -m 700 /tmp/jt-live
cd /tmp/jt-live
mkdir -m 700 bin secrets state pgfiles
install -m 755 /tmp/fake-service-restic.sh bin/restic
printf '%s' "$POSTGRES_PASSWORD" >pgfiles/password
chmod 600 pgfiles/password
cp /etc/ostyr-lab/ca.pem pgfiles/ca.pem
printf 'hunter2\n' >secrets/password
chmod 600 secrets/password
config_id="$(printf 'a%.0s' $(seq 64))"
snapshot_id="$(printf '2%.0s' $(seq 64))"
printf '{"version":2,"id":"%s"}' "$config_id" >bin/config.json
printf '[{"time":"%s","paths":["/data"],"hostname":"web1","id":"%s","short_id":"x"}]' "$(date -u -d '1 hour ago' +%Y-%m-%dT%H:%M:%SZ)" "$snapshot_id" >bin/snapshots.json
printf '%s\n' "$snapshot_id" >bin/list.txt
printf 'canary bytes\n' >bin/canary
digest="$(sha256sum bin/canary | cut -d' ' -f1)"
{
    echo "tenant: live3"
    echo "repositories:"
    printf '  - repository: main\n    expected_min_snapshots: 1\n    restic:\n      location: /srv/main\n      password_file: password\n'
    printf '    restore_test:\n      host: web1\n      path: /data/.ostyr-restore-canary\n      sha256: %s\n      max_bytes: 100\n' "$digest"
} >declarations.yaml
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: backup_jt_$SUFFIX
user: $POSTGRES_USER
password_file: /tmp/jt-live/pgfiles/password
ca_file: /tmp/jt-live/pgfiles/ca.pem
YAML
cat >service.yaml <<YAML
tenant: live3
declarations_file: /tmp/jt-live/declarations.yaml
state_dir: /tmp/jt-live/state
secrets_dir: /tmp/jt-live/secrets
pg_settings: /tmp/jt-live/pg.yaml
audit_file: /tmp/jt-live/audit.log
interval_seconds: 3600
restore_interval_seconds: 3600
YAML
printf '#!/bin/sh\nexec /tmp/jt-live/bin/restic "$@"\n' >restic-wrapper
sudo install -m 755 restic-wrapper /usr/bin/restic
REMOTE

unit_start() {
    client "sudo systemctl stop f088a.service 2>/dev/null; sudo systemctl reset-failed f088a.service 2>/dev/null; rm -f /tmp/jt-live/audit.log /tmp/jt-live/bin/args; rm -rf /tmp/jt-live/state/reports /tmp/jt-live/state/borg
        sudo systemd-run --quiet --unit=f088a --uid=\$(id -u) --gid=\$(id -g) -p TasksMax=$1 -p WorkingDirectory=/tmp/jt-live -p StandardError=journal /tmp/ostyr-backup-monitor /tmp/jt-live/service.yaml"
}
journal() { client "sudo journalctl -u f088a.service --no-pager -o cat | sed 's/\\x1b\\[[0-9;]*m//g'"; }

echo "== scan TasksMax for a refused round thread"
chosen=""
for limit in $(seq 4 24); do
    unit_start "$limit" || true
    sleep 12
    state="$(client "systemctl is-active f088a.service || true")"
    refused="$(journal | grep -c 'refused a thread' || true)"
    panics="$(journal | grep -c 'panicked' || true)"
    tasks="$(client "systemctl show -p TasksCurrent f088a.service | cut -d= -f2")"
    echo "TasksMax=$limit active=$state refused_lines=$refused panic_lines=$panics tasks_current=$tasks"
    if [[ "$state" == active && "$refused" -ge 1 && -z "$chosen" ]]; then chosen="$limit"; break; fi
done
[[ -n "$chosen" ]] || { echo "FAIL no TasksMax gave a refused round thread with the unit active"; exit 1; }

echo "== TasksMax=$chosen: the evidence"
journal | grep -E 'refused|round' | head -20 || true
echo "audit records:"
client "cat /tmp/jt-live/audit.log" | cut -c1-300 | head -5
echo "restic command lines run: $(client "grep -c . /tmp/jt-live/bin/args 2>/dev/null || echo 0")"
echo "unit state: $(client "systemctl show -p ActiveState -p SubState f088a.service | tr '\n' ' '")"

echo "== SIGTERM while the refused rounds wait for their retry"
client "sudo systemctl kill -s TERM f088a.service"
sleep 3
echo "after SIGTERM: $(client "systemctl show -p ActiveState -p Result -p ExecMainStatus f088a.service | tr '\n' ' '")"
unit_start "$chosen"
sleep 15
echo "restarted at TasksMax=$chosen: $(client "systemctl is-active f088a.service || true"), refused lines: $(journal | grep -c 'refused a thread' || true)"

echo "== raise TasksMax: the next round runs within the retry interval"
client "sudo systemctl set-property --runtime f088a.service TasksMax=200"
ok="no"
attempt=0
for attempt in $(seq 330); do
    if [[ "$(client "grep -c '\"outcome\":\"success\"' /tmp/jt-live/audit.log 2>/dev/null || true")" -ge 1 ]]; then ok="yes"; break; fi
    sleep 1
done
echo "a successful round was audited after the raise: $ok (after $attempt s)"
echo "audit records now:"
client "cat /tmp/jt-live/audit.log" | cut -c1-300
echo "unit: $(client "systemctl is-active f088a.service || true")"
echo "panic lines in the journal: $(journal | grep -c 'panicked' || true)"
