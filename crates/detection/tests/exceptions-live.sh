#!/usr/bin/env bash
# Usage: crates/detection/tests/exceptions-live.sh <lab-state-dir>
# Live proof of R01G2D on a v0-pair lab (LAB_PROFILE=v0-pair lab/up.sh R01G2D): the musl ostyr-detect runs on the server VM against a NATS JetStream container
# and a TLS PostgreSQL container; five events of one host fold into one alert, an excepted host is suppressed and counted, a broken exceptions file is refused.
# R01LT2: a late repeat opens its own alert beside the live one, the next late one folds into it, and a closed late alert never takes a third.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: exceptions-live.sh <lab-state-dir>}"
read -r _ vm_user vm_address < <(awk '$1 == "server"' "$lab_state/vms.txt")
[[ -n "$vm_address" ]] || { echo "a v0-pair lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
binary="$here/target/x86_64-unknown-linux-musl/release/ostyr-detect"
[[ -x "$binary" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl --bin ostyr-detect -p detection" >&2; exit 2; }
scp "${ssh_options[@]}" "$binary" "$here/crates/sigma-sql/mappings/ecs.yaml" "$vm_user@$vm_address:/tmp/" >/dev/null
exec ssh "${ssh_options[@]}" "$vm_user@$vm_address" "sudo bash -s" <<'REMOTE'
set -euo pipefail
work=/srv/exc
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
nats_box() { docker run --rm --network host natsio/nats-box nats --server nats://127.0.0.1:4222 "$@"; }
pg() { docker exec pg psql -U ostyr -d ostyr --tuples-only --no-align --quiet -c "$1"; }
wait_for() {
    local description=$1 expected=$2 command=$3 attempts=$4 got=''
    for _ in $(seq "$attempts"); do
        got="$(eval "$command")"
        [[ "$got" == "$expected" ]] && break
        sleep 2
    done
    check "$description" "$expected" "$got"
}
event() {
    printf '{"@timestamp":"2026-11-10T10:00:%02dZ","ecs":{"version":"8.11"},"event":{"id":"%s","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"%s"}}' "$3" "$1" "$2"
}
rm -rf "$work"
mkdir -p "$work/conf" "$work/state" "$work/certs" "$work/nats"
docker rm -f pg nats >/dev/null 2>&1 || true
install -m 755 /tmp/ostyr-detect /usr/local/bin/ostyr-detect
cd "$work/certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj /CN=lab-ca -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=localhost >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' >san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile san.ext >/dev/null 2>&1
chown 70:70 server.key server.crt
chmod 600 server.key
printf 'lab-password' >"$work/conf/pg.pw"
docker run -d --name pg --network host -e POSTGRES_USER=ostyr -e POSTGRES_PASSWORD=lab-password -e POSTGRES_DB=ostyr -v "$work/certs:/certs:ro" \
    postgres:16-alpine -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key >/dev/null
printf 'jetstream {}\nmappings { "JS.EVENTS.API.>": "$JS.API.>" }\n' >"$work/nats/nats.conf"
docker run -d --name nats --network host -v "$work/nats/nats.conf:/nats.conf:ro" nats:2 -c /nats.conf >/dev/null
wait_for "postgres ready" 1 "pg 'SELECT 1' 2>/dev/null || echo 0" 30
sleep 3
nats_box stream add events --subjects 'events.>' --storage memory --retention limits --discard old --defaults >/dev/null
nats_box consumer add events det-exc --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 --max-pending 1000 --wait 30s --defaults >/dev/null
cp /tmp/ecs.yaml "$work/conf/mapping.yaml"
printf 'title: Whoami\nid: whoami\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\n---\ntitle: Whoami seen\nid: whoami-seen\ncorrelation:\n  type: event_count\n  rules:\n    - whoami\n  group-by:\n    - host.name\n  timespan: 5m\n  condition:\n    gte: 1\n  dedupe:\n    key: [host.name]\n    window_seconds: 600\n' >"$work/conf/rules.yaml"
printf 'exceptions:\n  - rule: whoami\n    match:\n      - field: host.name\n        value: excepted-host\n' >"$work/conf/exceptions.yaml"
chmod 644 "$work/conf/exceptions.yaml"
cat >"$work/conf/detection.yaml" <<EOF
audit_file: $work/state/audit.log
checkpoint_dir: $work/state/checkpoints
alerts_file: $work/state/alerts.jsonl
sink: postgres
mapping_file: $work/conf/mapping.yaml
rule_files:
  - $work/conf/rules.yaml
exceptions_file: $work/conf/exceptions.yaml
postgres:
  host: 127.0.0.1
  port: 5432
  database: ostyr
  user: ostyr
  password_file: $work/conf/pg.pw
  ca_file: $work/certs/ca.pem
ingest:
  nats_url: "nats://127.0.0.1:4222"
  nats_fetch_deadline_ms: 500
  nats_request_timeout_ms: 30000
  max_batch_messages: 1
  retry_attempts: 1
  nats_consumer: det-exc
EOF
chmod 600 "$work/conf/pg.pw"
RUST_LOG=info nohup timeout 1h /usr/local/bin/ostyr-detect "$work/conf/detection.yaml" >"$work/state/detect.log" 2>&1 &
sleep 5
for number in 1 2 3 4 5; do nats_box pub events.a "$(event "e$number" h1 "$number")" >/dev/null; done
nats_box pub events.a "$(event x1 excepted-host 9)" >/dev/null
wait_for "one alert row for five hits" 1 "pg \"SELECT count(*) FROM alerts WHERE tenant='a' AND rule_id='whoami-seen'\" 2>/dev/null || echo 0" 30
check "fold hit_count" 5 "$(pg "SELECT f.hit_count FROM alert_fold f JOIN alerts a ON a.id=f.alert_id AND a.tenant=f.tenant WHERE a.rule_id='whoami-seen'")"
check "one dedupe window" 1 "$(pg "SELECT count(*) FROM alert_dedupe WHERE tenant='a'")"
check "excepted host raised nothing" 0 "$(pg "SELECT count(*) FROM alerts WHERE tenant='a' AND summary::text LIKE '%excepted-host%'")"
wait_for "suppression count logged" 1 "grep -c 'events suppressed by exceptions total=1' $work/state/detect.log || true" 15
grep -E 'suppressed|folded' "$work/state/detect.log" || true
echo "--- a broken exceptions file is refused, the old set stays"
printf 'exceptions: !!seq\n  - rule: whoami\n' >"$work/conf/exceptions.yaml"
wait_for "refusal audited" 1 "grep -c 'exceptions.yaml' $work/state/audit.log || true" 15
grep 'config.reload' "$work/state/audit.log" | tail -1 | cut -c1-400 || true
nats_box pub events.a "$(event x2 excepted-host 10)" >/dev/null
sleep 6
check "old set still suppresses" 1 "$(pg "SELECT count(*) FROM alerts WHERE tenant='a' AND rule_id='whoami-seen'")"
echo "--- late alerts fold apart from live ones"
at() { event "$1" h2 0 | sed "s/2026-11-10T10:00:00Z/$(date -u -d "$2" +%Y-%m-%dT%H:%M:%SZ)/"; }
h2_rows() { pg "SELECT count(*) FROM alerts WHERE tenant='a' AND host_name='h2'"; }
late_id() { pg "SELECT id FROM alerts WHERE tenant='a' AND host_name='h2' AND summary::json->>'delay_seconds' IS NOT NULL ORDER BY created DESC LIMIT 1"; }
hits_of() { pg "SELECT coalesce((SELECT hit_count FROM alert_fold WHERE tenant='a' AND alert_id='$1'), 1)"; }
nats_box pub events.a "$(at l1 now)" >/dev/null
wait_for "a live alert" 1 h2_rows 15
check "a live alert names no delay" "" "$(pg "SELECT summary::json->>'delay_seconds' FROM alerts WHERE tenant='a' AND host_name='h2'")"
nats_box pub events.a "$(at l2 '2 hours ago')" >/dev/null
wait_for "a late repeat opens its own alert" 2 h2_rows 15
first_late="$(late_id)"
nats_box pub events.a "$(at l3 '1 hour ago')" >/dev/null
wait_for "a second late repeat folds into the late alert" 2 "hits_of $first_late" 15
check "still two alerts" 2 "$(h2_rows)"
check "two windows for the key" 2 "$(pg "SELECT count(*) FROM alert_dedupe d JOIN alerts a ON a.tenant=d.tenant AND a.id=d.alert_id WHERE a.host_name='h2'")"
pg "INSERT INTO alert_triage (tenant, alert_id, status, actor, updated_at, version) VALUES ('a', '$first_late', 'closed', 'lab', 1, 1)"
nats_box pub events.a "$(at l4 '3 hours ago')" >/dev/null
wait_for "a late repeat after the close opens a new alert" 3 h2_rows 15
pg "SELECT event_time, to_timestamp(created / 1000000), summary::json->>'delay_seconds', left(id, 8) FROM alerts WHERE tenant='a' AND host_name='h2' ORDER BY created"
pkill -TERM -x ostyr-detect || true
docker rm -f pg nats >/dev/null 2>&1 || true
echo "failures: $failures"
exit "$failures"
REMOTE
