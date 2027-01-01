#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/heartbeat-live.sh <lab-state-dir>
# Live proof of the ostyr-intel heartbeat (T1197) on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>) with the real ostyr-healthcheck file-age:
# healthy rounds keep the file fresh, one feed answering 503 or a ClickHouse that does not answer makes it stale, a restore makes it fresh again, hostile paths are refused.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds -p healthcheck --bins
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: heartbeat-live.sh <lab-state-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" && -x "$musl/ostyr-healthcheck" ]] || { echo "build first, see the header" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$musl/ostyr-healthcheck" "$client_user@$client_address:/tmp/" >/dev/null
ssh "${ssh_options[@]}" "$client_user@$client_address" "cat >/tmp/hb-live-remote.sh" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work=$(mktemp -d /tmp/hb-live.XXXXXX)
hbdir=$(mktemp -d /tmp/hb-dir.XXXXXX)
hb=$hbdir/beat
max_age=100
pid=""
cleanup() {
    [[ -n "$pid" ]] && kill -KILL "$pid" 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP 2>/dev/null || true
    [[ -s "$work/fake.pid" ]] && kill -KILL "$(cat "$work/fake.pid")" 2>/dev/null || true
    [[ -n "${fake:-}" ]] && kill -KILL "$fake" 2>/dev/null || true
    rm -rf "$work" "$hbdir"
}
trap cleanup EXIT
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
printf '203.0.113.30\n' >good.txt
cat >fake503.py <<'PY'
import http.server
import os


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(503)
        self.end_headers()

    def log_message(self, *args):
        pass


with open("fake.pid", "w") as recorded:
    recorded.write(str(os.getpid()))
http.server.HTTPServer(("127.0.0.1", 18503), Handler).serve_forever()
PY
timeout 3000 python3 -I fake503.py &
fake=$!
good_feeds() {
    cat >feeds.yaml <<YAML
feeds:
  - name: good
    format: crowdsec
    path: $work/good.txt
    tlp: amber
    ttl_seconds: 100000
clickhouse:
  url: https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT
  user: $CLICKHOUSE_USER
  password_file: $work/ch.pw
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  timeout_ms: 5000
  tenant: tenant-a
YAML
}
bad_feeds() {
    good_feeds
    sed -i '/^clickhouse:/i\  - name: hub\n    format: taxii21\n    taxii:\n      api_root: http://127.0.0.1:18503/api\n      collection: 91a7b528-80eb-42ed-a74d-c6fbd5a26116\n      user: reader\n      password_file: '"$work"'/ch.pw\n      timeout_ms: 5000' feeds.yaml
}
settings() {
    printf 'feeds_file: %s/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\nheartbeat_file: %s\n' "$work" "$work" "${1:-$hb}" >service.yaml
}
health() { /tmp/ostyr-healthcheck file-age "$hb" "$max_age" && echo "  healthy (exit 0)" || echo "  unhealthy (exit $?)"; }
wait_for() {
    for _ in $(seq 1 150); do grep -q "$1" service.log && return 0; sleep 1; done
    echo "  timed out waiting for $1"; tail -5 service.log; return 1
}
count() { grep -c "$1" service.log || true; }

echo "=== A0: the first rounds fail (a feed answers 503): the stale file is removed at start and nothing is touched"
bad_feeds
settings
: >"$hb"
touch -d '2 hours ago' "$hb"
/tmp/ostyr-intel "$work/service.yaml" 2>service.log &
pid=$!
wait_for "intel round failed"
sleep 20
echo "  file after 20 s of failing rounds: $(test -e "$hb" && echo present || echo absent)"
health
grep 'intel health changed' service.log | sed 's/^[^ ]* //'
kill -TERM "$pid"
wait "$pid" && echo "  exit 0" || echo "  exit $?"
pid=""
echo "=== A: a stale file is removed at start; no touch before the first healthy round"
good_feeds
settings
: >"$hb"
touch -d '2 hours ago' "$hb"
echo "  before the start: $(health 2>&1 | tr '\n' ' ')"
/tmp/ostyr-intel "$work/service.yaml" 2>service.log &
pid=$!
wait_for "intel service started"
echo "  serving, round not yet done: file present? $(test -e "$hb" && echo yes || echo no)"
wait_for "intel round done"
sleep 1
echo "  after the first healthy round:"
health
echo "  health lines so far: $(count 'intel health changed')"
sleep 70
echo "  70 s later (second round, pause touches):"
health
echo "  health lines still: $(count 'intel health changed')"

echo "=== B: one feed answering 503 makes it stale; the log names a class only"
bad_feeds
kill -HUP "$pid"
wait_for "configuration reloaded"
wait_for "feed_failed"
sleep $((max_age + 20))
echo "  $((max_age + 20)) s after the failure:"
health
/tmp/ostyr-healthcheck file-age "$hb" "$max_age" || true
echo "  health lines: $(count 'intel health changed') (repeat rounds: $(count 'intel round failed'))"
grep 'intel health changed' service.log | sed 's/^[^ ]* //'

echo "=== C: the feed is restored, fresh within one retry"
good_feeds
kill -HUP "$pid"
for _ in $(seq 1 60); do /tmp/ostyr-healthcheck file-age "$hb" 20 >/dev/null 2>&1 && break; sleep 5; done
health
grep 'intel health changed' service.log | tail -1 | sed 's/^[^ ]* //'

echo "=== D: ClickHouse does not answer (packets dropped): the stored read hits its 5 s deadline, then stale"
sudo iptables -I OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
sleep $((max_age + 90))
echo "  after $((max_age + 90)) s:"
health
grep 'intel health changed' service.log | tail -1 | sed 's/^[^ ]* //'
grep 'intel round failed' service.log | tail -1 | sed 's/^[^ ]* //'
sudo iptables -D OUTPUT -p tcp --dport "$CLICKHOUSE_HTTPS_PORT" -j DROP
for _ in $(seq 1 60); do /tmp/ostyr-healthcheck file-age "$hb" 20 >/dev/null 2>&1 && break; sleep 5; done
echo "  restored:"
health
grep 'intel health changed' service.log | tail -1 | sed 's/^[^ ]* //'

echo "=== E: the password never reaches the log"
echo "  password hits in the log: $(grep -c -F "$CLICKHOUSE_PASSWORD" service.log || true)"
kill -TERM "$pid"
wait "$pid" && echo "  exit 0" || echo "  exit $?"
pid=""

echo "=== F: hostile paths"
refuse() {
    local name=$1 path=$2
    settings "$path"
    if timeout 60 /tmp/ostyr-intel "$work/service.yaml" 2>f.log; then echo "  $name: started (unexpected)"; else echo "  $name: refused: $(tail -1 f.log)"; fi
}
mkdir -p "$work/secrets"
printf secret >"$work/secrets/key"
refuse relative beat
refuse below-secret-dir "$work/secrets/beat"
refuse equals-secret "$work/ch.pw"
refuse equals-audit "$work/audit.jsonl"
refuse equals-feed "$work/good.txt"
refuse equals-settings "$work/service.yaml"
refuse below-feeds-dir "$work/beat"
rm -f "$hb"
ln -s "$work/ch.pw" "$hb"
settings
timeout 60 /tmp/ostyr-intel "$work/service.yaml" 2>f.log &
pid=$!
for _ in $(seq 1 60); do grep -q "intel service started" f.log && break; sleep 1; done
echo "  symlink at the path removed at start, target kept: $(test -L "$hb" && echo no || echo yes) $(cat "$work/ch.pw" | wc -c) bytes"
kill -TERM "$pid" || true
wait "$pid" || true
pid=""
rm -f "$hb"
ln "$work/ch.pw" "$hb"
settings
if timeout 60 /tmp/ostyr-intel "$work/service.yaml" 2>f.log; then echo "  hard link to the password file: started (unexpected)"; else echo "  hard link to the password file: refused: $(tail -1 f.log); still $(wc -c <"$work/ch.pw") bytes"; fi
rm -f "$hb"
mkfifo -m 600 "$hb"
settings
timeout 60 /tmp/ostyr-intel "$work/service.yaml" 2>f.log &
pid=$!
for _ in $(seq 1 60); do test -p "$hb" || break; sleep 1; done
echo "  fifo at the path removed at start: $(test -p "$hb" && echo no || echo yes)"
kill -TERM "$pid" || true
wait "$pid" || true
pid=""
REMOTE
ssh "${ssh_options[@]}" "$client_user@$client_address" "bash /tmp/hb-live-remote.sh"
