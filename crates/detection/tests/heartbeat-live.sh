#!/usr/bin/env bash
# Usage: crates/detection/tests/heartbeat-live.sh <lab-state-dir> <setup|health|restart|attacks|stuck|verdict>
# Live proof of the T1170 heartbeat on an ubuntu-docker lab (LAB_PROFILE=ubuntu-docker lab/up.sh <task>): the musl ostyr-detect and ostyr-healthcheck run in
# alpine containers beside a NATS JetStream container; a bind-mounted or tmpfs heartbeat directory is read back through ostyr-healthcheck file-age.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: heartbeat-live.sh <lab-state-dir> <setup|health|restart|attacks|stuck|verdict>}"
phase="${2:?phase}"
read -r _ vm_user vm_address < <(awk '$1 == "ubuntu"' "$lab_state/vms.txt")
[[ -n "$vm_address" ]] || { echo "an ubuntu-docker lab is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"

if [[ "$phase" == setup ]]; then
    scp "${ssh_options[@]}" "$release/ostyr-detect" "$release/ostyr-healthcheck" "$here/crates/sigma-sql/mappings/ecs.yaml" "$vm_user@$vm_address:/tmp/" >/dev/null
fi
scp "${ssh_options[@]}" "${BASH_SOURCE[0]}" "$vm_user@$vm_address:/tmp/heartbeat-live.sh" >/dev/null
exec ssh "${ssh_options[@]}" "$vm_user@$vm_address" "sudo bash -s $phase" <<'REMOTE'
set -euo pipefail
phase="$1"
work=/srv/hb
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
nats_box() { docker run --rm --network hbnet natsio/nats-box nats --server nats://nats:4222 "$@"; }
probe() {
    docker run --rm --user 10001:10001 -v "$work/$1/hb:/hb:ro" -v /usr/local/bin/ostyr-healthcheck:/ostyr-healthcheck:ro alpine:3 \
        /ostyr-healthcheck file-age /hb/beat 90 2>&1 || true
}
health() { docker inspect --format '{{.State.Health.Status}}' "det-$1" 2>/dev/null || echo none; }
wait_for() {
    local description=$1 expected=$2 command=$3 attempts=$4 got=''
    for _ in $(seq "$attempts"); do
        got="$(eval "$command")"
        [[ "$got" == "$expected" ]] && break
        sleep 2
    done
    check "$description" "$expected" "$got"
}
prepare() {
    local name=$1 heartbeat=$2 alerts=${3:-/state/alerts.jsonl} deadline=${4:-500}
    rm -rf "${work:?}/$name"
    mkdir -p "$work/$name/conf" "$work/$name/state" "$work/$name/hb"
    cp /tmp/ecs.yaml "$work/$name/conf/mapping.yaml"
    printf 'title: Whoami\nid: whoami\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    Image|endswith: /whoami\n  condition: selection\n---\ntitle: Whoami seen\nid: whoami-seen\ncorrelation:\n  type: event_count\n  rules:\n    - whoami\n  timespan: 5m\n  condition:\n    gte: 1\n' >"$work/$name/conf/rules.yaml"
    {
        printf 'audit_file: /state/audit.log\ncheckpoint_dir: /state/checkpoints\nalerts_file: %s\nmapping_file: /conf/mapping.yaml\nrule_files:\n  - /conf/rules.yaml\n' "$alerts"
        [[ -z "$heartbeat" ]] || printf 'heartbeat_file: %s\n' "$heartbeat"
        printf 'ingest:\n  nats_url: "nats://127.0.0.1:4222"\n  nats_fetch_deadline_ms: %s\n  nats_request_timeout_ms: 30000\n  max_batch_messages: 1\n  retry_attempts: 1\n  nats_consumer: det-%s\n' "$deadline" "$name"
    } >"$work/$name/conf/detection.yaml"
    chown -R 10001:10001 "$work/$name/state" "$work/$name/hb"
    chmod 700 "$work/$name/hb"
    nats_box consumer add events "det-$name" --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 --max-pending 1000 --wait 30s --defaults >/dev/null
}
launch() {
    local name=$1
    shift
    docker rm -f "det-$name" >/dev/null 2>&1 || true
    docker run -d --name "det-$name" --network container:nats --user 10001:10001 -v /usr/local/bin/ostyr-detect:/ostyr-detect:ro \
        -v /usr/local/bin/ostyr-healthcheck:/ostyr-healthcheck:ro -v "$work/$name/conf:/conf" -v "$work/$name/state:/state" "$@" \
        --health-cmd '/ostyr-healthcheck file-age /hb/beat 90' --health-interval 3s --health-timeout 3s --health-retries 1 --health-start-period 30s \
        alpine:3 /ostyr-detect /conf/detection.yaml >/dev/null
}
bind() { echo "-v $work/$1/hb:/hb"; }
publish() { nats_box pub "events.a" '{"@timestamp":"2026-11-10T10:00:00Z","ecs":{"version":"8.11"},"event":{"id":"e{{Count}}","kind":"event","category":["process"]},"process":{"executable":"/usr/bin/whoami"},"host":{"name":"h1"}}' --count "$1" >/dev/null; }
mtime() { stat -c %Y "$work/$1/hb/beat" 2>/dev/null || echo none; }
kind() { stat -c %F "$work/$1/hb/beat" 2>/dev/null || echo none; }
failing_lines() { docker logs "det-$1" 2>&1 | grep -c 'heartbeat touch failing' || true; }
state_of() { docker inspect --format '{{.State.Status}}' "det-$1"; }

case "$phase" in
setup)
    install -m 755 /tmp/ostyr-detect /tmp/ostyr-healthcheck /usr/local/bin/
    docker rm -f nats >/dev/null 2>&1 || true
    docker network rm hbnet >/dev/null 2>&1 || true
    docker network create hbnet >/dev/null
    mkdir -p /srv/hb-nats
    printf 'jetstream {}\nmappings { "JS.EVENTS.API.>": "$JS.API.>" }\n' >/srv/hb-nats/nats.conf
    docker run -d --name nats --network hbnet -v /srv/hb-nats/nats.conf:/nats.conf:ro nats:2 -c /nats.conf >/dev/null
    sleep 3
    nats_box stream add events --subjects 'events.>' --storage memory --retention limits --discard old --defaults >/dev/null
    echo "setup done"
    ;;
health)
    echo "--- main: tmpfs heartbeat directory, healthy after the first touch, periodic tick while idle"
    prepare main /hb/beat
    launch main --tmpfs /hb:uid=10001,gid=10001,mode=0700
    wait_for "main docker health" healthy "docker inspect --format '{{.State.Health.Status}}' det-main" 20
    check "main direct probe" ok "$(docker exec det-main /ostyr-healthcheck file-age /hb/beat 90)"
    first="$(docker exec det-main stat -c %Y /hb/beat)"
    sleep 66
    second="$(docker exec det-main stat -c %Y /hb/beat)"
    check "idle tick advanced the mtime (>= 59 s)" yes "$([[ $((second - first)) -ge 59 ]] && echo yes || echo "no $first $second")"
    echo "--- reload changing heartbeat_file is refused and audited, old file kept"
    sed -i 's#^heartbeat_file: .*#heartbeat_file: /hb/other#' "$work/main/conf/detection.yaml"
    docker kill -s HUP det-main >/dev/null
    sleep 4
    echo "audit: $(grep -c '"config.reload"' "$work/main/state/audit.log" || true) reload records"
    check "reload refused in audit" yes "$(grep 'config.reload' "$work/main/state/audit.log" | grep -qi 'denied' && echo yes || echo no)"
    check "old heartbeat file kept, no new file" none "$(docker exec det-main sh -c 'ls /hb/other 2>/dev/null || echo none')"
    check "still running" running "$(state_of main)"
    echo "--- pause: the file ages past the max age (bind-mounted directory)"
    prepare paused /hb/beat
    launch paused $(bind paused)
    wait_for "paused first touch" ok "probe paused" 20
    docker pause det-paused >/dev/null
    sleep 100
    check "paused beyond max age: stale" stale "$(probe paused)"
    docker unpause det-paused >/dev/null
    wait_for "unpaused: touched again" ok "probe paused" 40
    ;;
restart)
    echo "--- restart: a planted empty file is removed at start (inode changes), and the first touch comes after a completed cycle"
    prepare restart /hb/beat /state/alerts.jsonl 20000
    : >"$work/restart/hb/beat"
    chown 10001:10001 "$work/restart/hb/beat"
    chmod 600 "$work/restart/hb/beat"
    planted="$(stat -c "%i %w" "$work/restart/hb/beat")"
    check "planted file looks healthy before the start" ok "$(probe restart)"
    launch restart $(bind restart)
    check "docker status right after the start" starting "$(health restart)"
    started="$(date +%s)"
    wait_for "restart: ok after the first completed cycle" ok "probe restart" 40
    echo "  first ok after $(($(date +%s) - started)) s"
    check "restart: the planted file (inode and birth time) was replaced" different "$([[ "$(stat -c "%i %w" "$work/restart/hb/beat")" != "$planted" ]] && echo different || echo same)"
;;
attacks)
    echo "--- planted at start: a FIFO and a symlink are replaced, a hard link, a non-empty file and another uid refuse the start"
    prepare s_fifo /hb/beat
    mkfifo "$work/s_fifo/hb/beat"
    chown 10001:10001 "$work/s_fifo/hb/beat"
    launch s_fifo $(bind s_fifo)
    wait_for "s_fifo regular file after start" 'regular empty file' "kind s_fifo" 20
    prepare s_sym /hb/beat
    printf keep >"$work/s_sym/hb/victim"
    ln -s victim "$work/s_sym/hb/beat"
    chown -h 10001:10001 "$work/s_sym/hb/victim" "$work/s_sym/hb/beat"
    launch s_sym $(bind s_sym)
    wait_for "s_sym regular file after start" 'regular empty file' "kind s_sym" 20
    check "s_sym victim intact" keep "$(cat "$work/s_sym/hb/victim")"
    prepare s_hard /hb/beat
    : >"$work/s_hard/hb/one"
    ln "$work/s_hard/hb/one" "$work/s_hard/hb/beat"
    chown 10001:10001 "$work/s_hard/hb/one"
    launch s_hard $(bind s_hard)
    prepare s_full /hb/beat
    printf keep >"$work/s_full/hb/beat"
    chown 10001:10001 "$work/s_full/hb/beat"
    chmod 600 "$work/s_full/hb/beat"
    launch s_full $(bind s_full)
    prepare s_uid /hb/beat
    : >"$work/s_uid/hb/beat"
    chown 12345:12345 "$work/s_uid/hb/beat"
    chmod 600 "$work/s_uid/hb/beat"
    launch s_uid $(bind s_uid)
    prepare s_audit /state/audit.log
    launch s_audit
    prepare s_conf /conf/detection.yaml
    launch s_conf
    sleep 8
    for name in s_hard s_full s_uid s_audit s_conf; do
        check "$name refused the start (exited)" exited "$(state_of $name)"
        echo "  $name: $(docker logs det-$name 2>&1 | grep -i 'heartbeat' | head -1)"
    done
    check "s_full file content intact" keep "$(cat "$work/s_full/hb/beat")"
    check "s_audit log not touched by the heartbeat (no empty file turned)" yes "$([[ -s "$work/s_audit/state/audit.log" ]] || echo yes)"
    echo "--- planted at run time: each touch refused once, named, the service keeps running"
    for name in r_fifo r_sym r_hard r_full r_uid; do
        prepare "$name" /hb/beat
        launch "$name" $(bind "$name")
    done
    for name in r_fifo r_sym r_hard r_full r_uid; do
        wait_for "$name first touch" 'regular empty file' "kind $name" 20
    done
    printf keep >"$work/r_sym/hb/victim"
    chown 10001:10001 "$work/r_sym/hb/victim"
    rm "$work/r_fifo/hb/beat" "$work/r_sym/hb/beat" "$work/r_hard/hb/beat" "$work/r_full/hb/beat" "$work/r_uid/hb/beat"
    mkfifo "$work/r_fifo/hb/beat"
    chown 10001:10001 "$work/r_fifo/hb/beat"
    ln -s victim "$work/r_sym/hb/beat"
    chown -h 10001:10001 "$work/r_sym/hb/beat"
    : >"$work/r_hard/hb/one"
    ln "$work/r_hard/hb/one" "$work/r_hard/hb/beat"
    chown 10001:10001 "$work/r_hard/hb/one"
    printf keep >"$work/r_full/hb/beat"
    chown 10001:10001 "$work/r_full/hb/beat"
    chmod 600 "$work/r_full/hb/beat"
    : >"$work/r_uid/hb/beat"
    chown 12345:12345 "$work/r_uid/hb/beat"
    chmod 600 "$work/r_uid/hb/beat"
    sleep 80
    for name in r_fifo r_sym r_hard r_full r_uid; do
        check "$name: still running" running "$(state_of $name)"
        check "$name: logged once" 1 "$(failing_lines $name)"
        echo "  $name: $(docker logs det-$name 2>&1 | grep 'heartbeat touch failing' | head -1 | cut -c1-200)"
    done
    check "r_fifo still a FIFO" fifo "$(kind r_fifo)"
    check "r_sym victim intact" keep "$(cat "$work/r_sym/hb/victim")"
    check "r_full content intact" keep "$(cat "$work/r_full/hb/beat")"
    ;;
stuck)
    echo "--- stuck commit: the alerts file system is full, the cycle never completes, the file ages"
    prepare full /hb/beat /alerts/alerts.jsonl
    docker rm -f det-full >/dev/null 2>&1 || true
    docker run -d --name det-full --network container:nats --user 10001:10001 -v /usr/local/bin/ostyr-detect:/ostyr-detect:ro \
        -v /usr/local/bin/ostyr-healthcheck:/ostyr-healthcheck:ro -v "$work/full/conf:/conf" -v "$work/full/state:/state" -v "$work/full/hb:/hb" \
        --tmpfs /alerts:size=16k,uid=10001,gid=10001,mode=0700 alpine:3 /ostyr-detect /conf/detection.yaml >/dev/null
    wait_for "full: first touch" ok "probe full" 20
    publish 300
    sleep 100
    check "full: commit stuck, file stale" stale "$(probe full)"
    check "full: still running" running "$(state_of full)"
    echo "  retry lines: $(docker logs det-full 2>&1 | grep -ci 'retry\|failed' || true)"
    ;;
verdict)
    echo "--- F046G: the touch follows the NATS and PostgreSQL verdict (service in the NATS container's network namespace: DROP on its loopback port, DROP of the PostgreSQL address on its output)"
    address() { docker inspect --format '{{.NetworkSettings.Networks.hbnet.IPAddress}}' "$1"; }
    nats_pid() { docker inspect --format '{{.State.Pid}}' nats; }
    nats_drop_on() { nsenter -t "$(nats_pid)" -n iptables -I INPUT -i lo -p tcp --dport 4222 -j DROP; }
    nats_drop_off() { nsenter -t "$(nats_pid)" -n iptables -D INPUT -i lo -p tcp --dport 4222 -j DROP; }
    drop_on() { nsenter -t "$(nats_pid)" -n iptables -I OUTPUT -d "$(address "$1")" -j DROP; }
    drop_off() { nsenter -t "$(nats_pid)" -n iptables -D OUTPUT -d "$(address "$1")" -j DROP; }
    launch_net() {
        local name=$1
        docker rm -f "det-$name" >/dev/null 2>&1 || true
        docker run -d --name "det-$name" --network container:nats --user 10001:10001 -v /usr/local/bin/ostyr-detect:/ostyr-detect:ro \
            -v /usr/local/bin/ostyr-healthcheck:/ostyr-healthcheck:ro -v "$work/$name/conf:/conf" -v "$work/$name/state:/state" -v "$work/$name/hb:/hb" \
            alpine:3 /ostyr-detect /conf/detection.yaml >/dev/null
    }
    publish_ids() { nats_box pub "events.a" "{\"@timestamp\":\"2026-11-10T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"id\":\"$1-{{Count}}\",\"kind\":\"event\",\"category\":[\"process\"]},\"process\":{\"executable\":\"/usr/bin/whoami\"},\"host\":{\"name\":\"h1\"}}" --count "$2" >/dev/null; }
    alert_count() { docker exec hbpg psql -U ostyr -d ostyr -tAc 'select count(*) from alerts' 2>&1 | tr -d ' \n' || true; }
    echo "--- nats: DROP while serving, then restored"
    prepare vnats /hb/beat
    launch_net vnats
    wait_for "vnats first touch" ok "probe vnats" 30
    sleep 100
    check "vnats idle stays healthy through 100 s" ok "$(probe vnats)"
    nats_drop_on
    wait_for "vnats NATS dropped: stale within max age plus backoff" stale "probe vnats" 120
    echo "  log: $(docker logs det-vnats 2>&1 | grep -c 'bus fetch failed') bus fetch failed lines"
    nats_drop_off
    wait_for "vnats NATS back: healthy after one ok fetch" ok "probe vnats" 120
    echo "--- postgres: idle healthy, alert commit, DROP with an alerting event, recovery"
    nats_box stream add dead --subjects 'dead.events.*' --storage memory --retention limits --discard old --defaults >/dev/null 2>&1 || true
    rm -rf /srv/hb-pg
    mkdir -p /srv/hb-pg/certs
    cd /srv/hb-pg
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -subj /CN=lab-ca -days 2 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout certs/server.key -out server.csr -subj /CN=hbpg 2>/dev/null
    printf 'subjectAltName=DNS:hbpg,DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' >server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out certs/server.crt -days 2 -extfile server.ext 2>/dev/null
    chmod 755 certs
    chown 999:999 certs/server.key
    chmod 600 certs/server.key
    chmod 644 certs/server.crt
    cd /
    docker rm -f hbpg >/dev/null 2>&1 || true
    docker run -d --name hbpg --network hbnet -e POSTGRES_USER=ostyr -e POSTGRES_PASSWORD=labpassword -e POSTGRES_DB=ostyr -v /srv/hb-pg/certs:/certs:ro \
        postgres:16 -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key >/dev/null
    wait_for "hbpg ready" accepting "docker exec hbpg pg_isready -U ostyr -d ostyr -h 127.0.0.1 | grep -o accepting || true" 40
    prepare vpg /hb/beat
    cp /srv/hb-pg/ca.pem "$work/vpg/conf/ca.pem"
    printf 'labpassword' >"$work/vpg/conf/pg.pass"
    chown 10001:10001 "$work/vpg/conf/pg.pass"
    chmod 600 "$work/vpg/conf/pg.pass"
    printf 'sink: postgres\npostgres:\n  host: hbpg\n  port: 5432\n  database: ostyr\n  user: ostyr\n  password_file: /conf/pg.pass\n  ca_file: /conf/ca.pem\n  connect_timeout_secs: 2\n' >>"$work/vpg/conf/detection.yaml"
    launch_net vpg
    wait_for "vpg first touch" ok "probe vpg" 30
    sleep 100
    check "vpg idle stays healthy through 100 s with no alert yet" ok "$(probe vpg)"
    publish_ids first 2
    wait_for "vpg alert committed" yes "[[ \"\$(alert_count)\" =~ ^[1-9][0-9]*\$ ]] && echo yes || echo no" 30
    sleep 70
    check "vpg healthy after a committed alert" ok "$(probe vpg)"
    stored_before="$(alert_count)"
    drop_on hbpg
    publish_ids second 2
    wait_for "vpg PostgreSQL dropped with an alerting event: stale" stale "probe vpg" 120
    drop_off hbpg
    wait_for "vpg PostgreSQL back: healthy after the commit answers" ok "probe vpg" 150
    check "vpg alerts of the DROP window stored after recovery" yes "$([[ "$(alert_count)" -gt "$stored_before" ]] && echo yes || echo "no $stored_before $(alert_count)")"
    echo "--- dead-letter flood stays healthy while the stores answer"
    nats_box pub events.a 'not json' --count 200 >/dev/null
    sleep 90
    check "vpg healthy through a dead-letter flood" ok "$(probe vpg)"
    echo "  dead letters: $(nats_box stream info dead --json 2>&1 | grep -o '"messages": *[0-9]*' | head -1)"
    echo "--- the ClickHouse reader of the retro thread refused (no ClickHouse in this lab: a closed port stands for revoked credentials): stays healthy"
    prepare vretro /hb/beat
    cp /srv/hb-pg/ca.pem "$work/vretro/conf/ca.pem"
    printf 'labpassword' >"$work/vretro/conf/pg.pass"
    printf 'reader' >"$work/vretro/conf/ch.pass"
    chown 10001:10001 "$work/vretro/conf/pg.pass" "$work/vretro/conf/ch.pass"
    chmod 600 "$work/vretro/conf/pg.pass" "$work/vretro/conf/ch.pass"
    printf 'sink: postgres\npostgres:\n  host: hbpg\n  port: 5432\n  database: ostyr\n  user: ostyr\n  password_file: /conf/pg.pass\n  ca_file: /conf/ca.pem\n  connect_timeout_secs: 2\n' >>"$work/vretro/conf/detection.yaml"
    printf 'retro:\n  tenants: [a]\n  reader:\n    url: "http://127.0.0.1:1"\n    user: reader\n    password_file: /conf/ch.pass\n    database: ostyr\n    timeout_ms: 5000\n    max_rows: 100\n    max_execution_seconds: 30\n    max_rows_to_read: 1000000\n' >>"$work/vretro/conf/detection.yaml"
    launch_net vretro
    wait_for "vretro first touch" ok "probe vretro" 30
    sleep 120
    check "vretro healthy while every ClickHouse read fails" ok "$(probe vretro)"
    check "vretro running" running "$(state_of vretro)"
    ;;
esac
echo "failures: $failures"
[[ "$failures" -eq 0 ]]
REMOTE
