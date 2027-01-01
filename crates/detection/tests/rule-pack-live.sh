#!/usr/bin/env bash
# Usage: crates/detection/tests/rule-pack-live.sh <lab-state-dir>
# Live proof of the D6B rule pack source inside ostyr-detect on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl release binary
# runs on the client VM against the datastore VM's NATS; the alerts file, the audit log and the process state are read back.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: rule-pack-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
[[ -n "$client_address" && -n "$datastore_address" ]] || { echo "a datastore-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-detect"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl --bin ostyr-detect -p detection" >&2; exit 2; }
scp "${ssh_options[@]}" "$binary" "$client_user@$client_address:/tmp/ostyr-detect" >/dev/null
scp "${ssh_options[@]}" "$here/crates/sigma-sql/mappings/ecs.yaml" "$client_user@$client_address:/tmp/ecs.yaml" >/dev/null
nats_password="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo sed -n 's/^NATS_PASSWORD=//p' /etc/ostyr-lab/datastore.env")"
detection_password="$(ssh "${ssh_options[@]}" "$datastore_user@$datastore_address" "sudo sed -n 's/^NATS_DETECTION_PASSWORD=//p' /etc/ostyr-lab/datastore.env")"

ssh "${ssh_options[@]}" "$client_user@$client_address" "NATS_ADMIN_PASSWORD='$nats_password' NATS_DETECTION_PASSWORD='$detection_password' bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
cd "$work"
umask 077
printf '%s' "$NATS_DETECTION_PASSWORD" >nats.pw
natscli() {
    NATS_PASSWORD="$NATS_ADMIN_PASSWORD" nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca /etc/ostyr-lab/ca.pem --user admin "$@"
}
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
wait_for() {
    local description=$1 expected=$2 command=$3 attempts=$4 got=''
    for _ in $(seq "$attempts"); do
        got="$(eval "$command")"
        [[ "$got" == "$expected" ]] && break
        sleep 2
    done
    check "$description" "$expected" "$got"
}
alerts_of() { grep -c "\"tenant\":\"$1\"" state/alerts.jsonl 2>/dev/null || echo 0; }
audit_count() { grep -c "$1" state/audit.log 2>/dev/null || echo 0; }
publish() {
    natscli pub "events.$1" "{\"@timestamp\":\"2026-11-10T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"id\":\"$2\",\"kind\":\"event\",\"category\":[\"process\"]},\"process\":{\"executable\":\"/usr/bin/whoami\"},\"host\":{\"name\":\"h1\"}}" >/dev/null
}

natscli stream info events >/dev/null 2>&1 || natscli stream add events --subjects 'events.>' --storage file --retention limits --discard old --defaults >/dev/null
natscli consumer info events detection >/dev/null 2>&1 && natscli consumer rm events detection --force >/dev/null
natscli consumer add events detection --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 --max-pending 1000 \
    --wait 30s --defaults >/dev/null

mkdir -p pack state/checkpoints
chmod 700 pack state state/checkpoints
cp /tmp/ecs.yaml pack/ecs.yaml
cat >pack/rules.yml <<'YAML'
title: Whoami
id: whoami
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: /whoami
  condition: selection
---
title: Whoami seen
id: whoami-seen
correlation:
  type: event_count
  rules:
    - whoami
  timespan: 5m
  condition:
    gte: 1
YAML
printf '{"@timestamp":"2026-11-10T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"c1","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"h1"}}\n' >pack/case.jsonl
write_manifest() {
    printf 'mapping: ecs.yaml\nrules:\n  - rules.yml\ncorpus:\n  - name: whoami\n    events: case.jsonl\n    expect:\n      - rule: whoami-seen\n        count: %s\n' "$1" >pack/pack.yaml
}
write_manifest 1
write_config() {
    cat >detection.yaml <<YAML
audit_file: $work/state/audit.log
checkpoint_dir: $work/state/checkpoints
alerts_file: $work/state/alerts.jsonl
$1
ingest:
  nats_url: "tls://$DATASTORE_DOMAIN:$NATS_PORT"
  nats_tls_first: true
  nats_ca_file: /etc/ostyr-lab/ca.pem
  nats_user: detection
  nats_password_file: $work/nats.pw
  nats_stream: events
  nats_consumer: detection
YAML
}

echo "--- start refusals: two sources, no source, a pack that holds the audit file"
write_config "rule_pack: $work/pack
rule_files:
  - $work/pack/rules.yml"
set +e
timeout 30 /tmp/ostyr-detect detection.yaml >refused.log 2>&1
check "pack with rule_files refuses the start" 1 "$?"
set -e
check "the refusal names rule_pack" 1 "$(grep -c 'rule_pack' refused.log)"
write_config ""
set +e
timeout 30 /tmp/ostyr-detect detection.yaml >refused.log 2>&1
check "no source refuses the start" 1 "$?"
set -e
write_config "rule_pack: $work/state"
set +e
timeout 30 /tmp/ostyr-detect detection.yaml >refused.log 2>&1
check "a pack holding the audit file refuses the start" 1 "$?"
set -e
write_config "rule_pack: $work"
set +e
timeout 30 /tmp/ostyr-detect detection.yaml >refused.log 2>&1
check "a pack that is the service file's directory refuses the start" 1 "$?"
set -e
check "that refusal names rule_pack" 1 "$(grep -c 'rule_pack' refused.log)"

echo "--- run on the pack"
write_config "rule_pack: $work/pack"
RUST_LOG=info timeout 900 /tmp/ostyr-detect detection.yaml >run.log 2>&1 &
service_pid=$!
sleep 3
publish tenant-a e1
wait_for "an alert is stored for the first event" 1 "alerts_of tenant-a" 60

echo "--- a corpus case edited to fail: refused, audited, the same event still alerts"
write_manifest 2
kill -HUP "$service_pid"
wait_for "the refusal is audited" 1 "[[ \$(audit_count 'count mismatch') -ge 1 ]] && echo 1 || echo 0" 30
check "the audit holds no rule text" 0 "$(grep -c 'Whoami seen' state/audit.log || true)"
publish tenant-b e2
wait_for "the same event still alerts under the old rules" 1 "alerts_of tenant-b" 60

echo "--- the case reverted: accepted"
write_manifest 1
printf '\n' >>pack/rules.yml
kill -HUP "$service_pid"
sleep 10
publish tenant-c e3
wait_for "alert after the revert" 1 "alerts_of tenant-c" 60
check "the service still runs" 1 "$(kill -0 "$service_pid" 2>/dev/null && echo 1 || echo 0)"
audit_before="$(wc -l <state/audit.log)"

echo "--- attack 1: a pack file replaced by a link to /etc/shadow, then by a FIFO"
rm pack/case.jsonl
ln -s /etc/shadow pack/case.jsonl
kill -HUP "$service_pid"
wait_for "the link refusal is audited" 1 "[[ \$(wc -l <state/audit.log) -gt $audit_before ]] && echo 1 || echo 0" 30
check "no shadow content in the audit" 0 "$(grep -c 'root:' state/audit.log || true)"
rm pack/case.jsonl
mkfifo pack/case.jsonl
audit_before="$(wc -l <state/audit.log)"
kill -HUP "$service_pid"
wait_for "the FIFO refusal is audited without a hang" 1 "[[ \$(wc -l <state/audit.log) -gt $audit_before ]] && echo 1 || echo 0" 30
rm pack/case.jsonl
printf '{"@timestamp":"2026-11-10T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"c1","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"h1"}}\n' >pack/case.jsonl

echo "--- attack 5: a rule title with ESC bytes and 64 KB"
audit_before="$(wc -l <state/audit.log)"
python3 -I -c 'import sys; sys.stdout.write("title: \"\\e[31m" + "T" * 65536 + "\"\n")' >title.txt
sed -i '/^title: Whoami seen$/{r title.txt
d}' pack/rules.yml
kill -HUP "$service_pid"
wait_for "the title refusal is audited" 1 "[[ \$(wc -l <state/audit.log) -gt $audit_before ]] && echo 1 || echo 0" 30
check "no 64 KB title in the audit or the log" 0 "$(grep -c 'TTTTTTTT' state/audit.log run.log | awk -F: '{s+=$2} END {print s+0}')"
check "no ESC byte in the audit or the log" 0 "$(grep -c -P '\x1b' state/audit.log run.log | awk -F: '{s+=$2} END {print s+0}')"
check "the service still runs" 1 "$(kill -0 "$service_pid" 2>/dev/null && echo 1 || echo 0)"

echo "--- a changed rule_pack is a start-only change"
audit_before="$(wc -l <state/audit.log)"
mkdir -p pack2
cp -r pack/. pack2/
sed -i "s|rule_pack: .*|rule_pack: $work/pack2|" detection.yaml
kill -HUP "$service_pid"
wait_for "the start-only refusal is audited" 1 "[[ \$(grep -c 'read at start only' state/audit.log) -ge 1 ]] && echo 1 || echo 0" 30

echo "--- audit lines (config.reload, parameters only)"
grep 'config.reload' state/audit.log | grep -o '"parameters":{[^}]*}' | cut -c1-300
kill -INT "$service_pid" 2>/dev/null || true
wait "$service_pid" 2>/dev/null || true
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
REMOTE
