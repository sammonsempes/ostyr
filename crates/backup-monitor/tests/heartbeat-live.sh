#!/usr/bin/env bash
# Usage: crates/backup-monitor/tests/heartbeat-live.sh <lab-state-dir>   (lab: LAB_PROFILE=datastore-pair lab/up.sh <task>)
# Live check of the heartbeat file of ostyr-backup-monitor on the client VM, PostgreSQL on the datastore VM, a fake restic installed as /usr/bin/restic:
#   A restic missing from the image path: no heartbeat file.   B healthy service: the file appears and its mtime moves every period.
#   C one dead repository of two: the file appears.   D PostgreSQL stopped at the restore turn: no file; started again, the held store is retried
#   within 300 s and the file appears, restic run once more for nothing.   E no secret in the service log (hunter2 and the database password).
# Every line is a check; the script exits 1 when any fails.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: heartbeat-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-backup-monitor"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p backup-monitor --bin ostyr-backup-monitor" >&2; exit 2; }

datastore() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

suffix="$$"
database="backup_hb_$suffix"
owner="$(datastore "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
datastore "sudo -u postgres createdb -O '$owner' '$database'"
cleanup() {
    datastore "sudo systemctl start postgresql@16-main; sudo -u postgres dropdb --if-exists $database" || true
    client "/tmp/hb-live/stop.sh; sudo rm -f /usr/bin/restic; rm -rf /tmp/hb-live /tmp/ostyr-backup-monitor" || true
}
trap cleanup EXIT

scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/ostyr-backup-monitor"
scp "${ssh_options[@]}" "$here/crates/backup-monitor/tests/fixtures/fake-service-restic.sh" "$client_user@$client_address:/tmp/fake-service-restic.sh"

ssh "${ssh_options[@]}" "$client_user@$client_address" "SUFFIX=$suffix bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
rm -rf /tmp/hb-live
mkdir -m 700 /tmp/hb-live
cd /tmp/hb-live
mkdir -m 700 bin secrets state hb pgfiles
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
    for name in main second; do
        printf '  - repository: %s\n    expected_min_snapshots: 1\n    restic:\n      location: /srv/%s\n      password_file: password\n' "$name" "$name"
        printf '    restore_test:\n      host: web1\n      path: /data/.ostyr-restore-canary\n      sha256: %s\n      max_bytes: 100\n' "$digest"
    done
} >declarations.yaml
cat >pg.yaml <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: backup_hb_$SUFFIX
user: $POSTGRES_USER
password_file: /tmp/hb-live/pgfiles/password
ca_file: /tmp/hb-live/pgfiles/ca.pem
YAML
cat >service.yaml <<YAML
tenant: live3
declarations_file: /tmp/hb-live/declarations.yaml
state_dir: /tmp/hb-live/state
secrets_dir: /tmp/hb-live/secrets
pg_settings: /tmp/hb-live/pg.yaml
audit_file: /tmp/hb-live/audit.log
interval_seconds: 3600
restore_interval_seconds: 3600
heartbeat_file: /tmp/hb-live/hb/heartbeat
YAML
printf '#!/bin/sh\nexec /tmp/hb-live/bin/restic "$@"\n' >restic-wrapper
cat >run.sh <<'RUN'
#!/bin/bash
cd /tmp/hb-live
rm -f service.err audit.log hb/heartbeat bin/args
rm -rf state/reports state/borg
(timeout 600 /tmp/ostyr-backup-monitor /tmp/hb-live/service.yaml >/dev/null 2>service.err </dev/null & echo $! >service.pid)
RUN
cat >stop.sh <<'STOP'
#!/bin/bash
cd /tmp/hb-live
if [[ -f service.pid ]]; then kill -TERM "$(cat service.pid)" 2>/dev/null || true; fi
for _ in $(seq 100); do kill -0 "$(cat service.pid)" 2>/dev/null || break; sleep 0.1; done
rm -f service.pid
STOP
chmod +x run.sh stop.sh
REMOTE

wait_for_file() {
    local seconds="$1" attempt
    for attempt in $(seq "$seconds"); do
        if [[ "$(client "test -e /tmp/hb-live/hb/heartbeat && echo yes || echo no")" == yes ]]; then echo "yes"; return 0; fi
        sleep 1
    done
    echo "no"
}
plain_log() { client "sed 's/\\x1b\\[[0-9;]*m//g' /tmp/hb-live/service.err"; }
mtime() { client "stat -c %Y /tmp/hb-live/hb/heartbeat"; }

echo "== A restic missing from the image path"
client "sudo rm -f /usr/bin/restic; /tmp/hb-live/run.sh"
check "A no heartbeat file while restic is missing" "no" "$(wait_for_file 25)"
check "A the log names the class only" "1" "$(plain_log | grep -c 'class_name="spawn"' || true)"
client "/tmp/hb-live/stop.sh"

echo "== B healthy service"
client "sudo install -m 755 /tmp/hb-live/restic-wrapper /usr/bin/restic; /tmp/hb-live/run.sh"
check "B the heartbeat file appears" "yes" "$(wait_for_file 40)"
first="$(mtime)"
sleep 70
second="$(mtime)"
check "B the mtime moved after one period" "moved" "$([[ "$second" -gt "$first" ]] && echo moved || echo same)"
check "B the mode of the file" "600" "$(client "stat -c %a /tmp/hb-live/hb/heartbeat")"
client "/tmp/hb-live/stop.sh"

echo "== C one dead repository of two"
client "printf /srv/second >/tmp/hb-live/bin/dead; /tmp/hb-live/run.sh"
check "C the heartbeat file appears" "yes" "$(wait_for_file 40)"
client "/tmp/hb-live/stop.sh; rm -f /tmp/hb-live/bin/dead"

echo "== D PostgreSQL down at the restore turn, then up"
client "printf config >/tmp/hb-live/bin/block; rm -f /tmp/hb-live/bin/release /tmp/hb-live/bin/blocked; /tmp/hb-live/run.sh"
for attempt in $(seq 60); do
    [[ "$(client "test -e /tmp/hb-live/bin/blocked && echo yes || echo no")" == yes ]] && break
    sleep 1
done
datastore "sudo systemctl stop postgresql@16-main"
client "touch /tmp/hb-live/bin/release"
sleep 25
check "D no heartbeat file while PostgreSQL is down" "no" "$(client "test -e /tmp/hb-live/hb/heartbeat && echo yes || echo no")"
runs_before="$(client "grep -c . /tmp/hb-live/bin/args")"
datastore "sudo systemctl start postgresql@16-main"
started="$(date +%s)"
check "D the heartbeat file appears after the retry" "yes" "$(wait_for_file 330)"
echo "seconds from the start of PostgreSQL to the first touch: $(( $(date +%s) - started ))"
runs_after="$(client "grep -c . /tmp/hb-live/bin/args")"
check "D the retry ran no restic command" "$runs_before" "$runs_after"
echo "D class lines: $(plain_log | grep -c 'class_name=' || true)"
client "/tmp/hb-live/stop.sh"

echo "== F planted files at the heartbeat path"
attack() {
    client "sed -i 's|^heartbeat_file:.*|heartbeat_file: $1|' /tmp/hb-live/service.yaml; rm -f /tmp/hb-live/hb/heartbeat /tmp/hb-live/secrets/heartbeat /tmp/hb-live/pgfiles/heartbeat"
}
run_once() { client "cd /tmp/hb-live && timeout 20 /tmp/ostyr-backup-monitor /tmp/hb-live/service.yaml >/dev/null 2>/tmp/hb-live/attack.err </dev/null; echo \$?"; }
secret_intact() { client "cat /tmp/hb-live/secrets/password"; }
attack "secrets/heartbeat"
check "F1 a relative path below the secrets directory is refused (exit)" "1" "$(run_once)"
check "F1 the refusal names the setting" "1" "$(client "grep -c 'heartbeat_file' /tmp/hb-live/attack.err")"
attack "/tmp/hb-live/secrets/heartbeat"
client "ln -s /tmp/hb-live/secrets/password /tmp/hb-live/secrets/heartbeat"
check "F2 a symlink to the secret in the secrets directory: start refused" "1" "$(run_once)"
check "F2 the symlink was not unlinked" "link" "$(client "test -L /tmp/hb-live/secrets/heartbeat && echo link || echo gone")"
check "F2 the secret is intact" "hunter2" "$(secret_intact)"
attack "/tmp/hb-live/pgfiles/heartbeat"
client "mkfifo /tmp/hb-live/pgfiles/heartbeat"
check "F3 a FIFO in the database password directory: start refused" "1" "$(run_once)"
check "F3 the FIFO was not unlinked" "fifo" "$(client "test -p /tmp/hb-live/pgfiles/heartbeat && echo fifo || echo gone")"
attack "/tmp/hb-live/hb/heartbeat"
client "ln /tmp/hb-live/secrets/password /tmp/hb-live/hb/heartbeat"
check "F4 a hard link to the secret at the heartbeat path: start refused" "1" "$(run_once)"
check "F4 the secret is intact" "hunter2" "$(secret_intact)"
check "F4 the hard link is still there" "2" "$(client "stat -c %h /tmp/hb-live/secrets/password")"
client "rm -f /tmp/hb-live/hb/heartbeat; mkfifo /tmp/hb-live/hb/heartbeat"
check "F5 a FIFO at the heartbeat path is unlinked and the service serves (timeout exit)" "124" "$(run_once)"
check "F5 the heartbeat is a regular file afterwards" "regular empty file" "$(client "stat -c '%F' /tmp/hb-live/hb/heartbeat")"
client "rm -f /tmp/hb-live/hb/heartbeat"

echo "== G a PostgreSQL that hangs: the connect deadline"
client "sed -i 's|^heartbeat_file:.*|heartbeat_file: /tmp/hb-live/hb/heartbeat|' /tmp/hb-live/service.yaml; printf config >/tmp/hb-live/bin/block; rm -f /tmp/hb-live/bin/release /tmp/hb-live/bin/blocked; /tmp/hb-live/run.sh"
for attempt in $(seq 60); do
    [[ "$(client "test -e /tmp/hb-live/bin/blocked && echo yes || echo no")" == yes ]] && break
    sleep 1
done
datastore "sudo pkill -STOP -o -x postgres"
released="$(date +%s)"
client "touch /tmp/hb-live/bin/release"
for attempt in $(seq 90); do
    [[ "$(client "grep -c 'restore_round' /tmp/hb-live/audit.log 2>/dev/null || true")" -ge 1 ]] && break
    sleep 1
done
echo "seconds from the release to the audited restore failure (connect deadline 5 s plus the rounds): $(( $(date +%s) - released ))"
check "G the failed store is audited as connect" "1" "$(client "grep -c '\"store\":\"connect\"' /tmp/hb-live/audit.log || true")"
check "G no heartbeat file while the store hangs" "no" "$(client "test -e /tmp/hb-live/hb/heartbeat && echo yes || echo no")"
datastore "sudo pkill -CONT -o -x postgres"
client "/tmp/hb-live/stop.sh"

echo "== E secrets in the log"
check "E hunter2 in the service log and the audit" "0" "$(client "cat /tmp/hb-live/service.err /tmp/hb-live/audit.log | grep -c hunter2 || true")"
check "E the database password in the service log and the audit" "0" "$(client "set -a; source <(sudo cat /etc/ostyr-lab/datastore.env); cat /tmp/hb-live/service.err /tmp/hb-live/audit.log | grep -c -F \"\$POSTGRES_PASSWORD\" || true")"

echo "failures: $failures"
[[ "$failures" -eq 0 ]]
