#!/usr/bin/env bash
# Usage: crates/intel-feeds/tests/bounds-live.sh <lab-state-dir> [scenario...]
# Live check of the document counts and the stored budget on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl release binary and the
# intel_read example run on the client VM against the datastore VM; peak RSS is read from /proc, rows are read back from ClickHouse and by intel_read.
# Scenarios: floods (STIX, MISP, JSON documents), files (1M and 6M IPs, FIFO, /dev/zero), rotate (rot), abusech (the URLhaus layout at its 249999 cap; /tmp/urlhaus_recent.csv is the real export when present), swap (tx, a SIGHUP reload), bytes (251-character domains against the read byte cap), empties (empty_document), heldbytes (the held-bytes budget: wide rows refused, the round byte cap, a reload at the cap), heldattacks (hostile rows, 32 feeds at the byte cap, a TLP held by a left-out feed), tlpbytes (a red feed left out unread, while parsing or by its own byte cap, in both orders, then one export), all (default).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: bounds-live.sh <lab-state-dir> [scenario...]}"
shift
scenarios="${*:-all}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
musl="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$musl/ostyr-intel" && -x "$musl/examples/intel_read" && -x "$musl/examples/intel_export" ]] || { echo "build first: cargo build --release --target x86_64-unknown-linux-musl -p intel-feeds --bins --examples" >&2; exit 2; }
scp "${ssh_options[@]}" "$musl/ostyr-intel" "$musl/examples/intel_read" "$musl/examples/intel_export" "$client_user@$client_address:/tmp/" >/dev/null

ssh "${ssh_options[@]}" "$client_user@$client_address" "SCENARIOS='$scenarios' bash -s" <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 077
printf '%s' "$CLICKHOUSE_PASSWORD" >ch.pw
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() { curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1"; }
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
wanted() { [[ " $SCENARIOS " == *" all "* || " $SCENARIOS " == *" $1 "* ]]; }

ips() {
    awk -v n="$1" -v o="$2" 'BEGIN { for (i = 0; i < n; i++) { x = i + o; printf "%d.%d.%d.%d\n", 11 + int(x / 16777216) % 200, int(x / 65536) % 256, int(x / 256) % 256, x % 256 } }'
}

clickhouse_block() {
    cat <<YAML
clickhouse:
  url: $url
  user: $CLICKHOUSE_USER
  password_file: $work/ch.pw
  ca_file: /etc/ostyr-lab/ca.pem
  database: ostyr
  table: iocs
  dictionary: ioc_trie
  dictionary_user: ostyr_dict
  dictionary_port: 9440
  tenant: tenant-a
YAML
}

feed_entry() {
    printf '  - name: %s\n    format: %s\n    path: %s\n    ttl_seconds: 2000000000\n' "$1" "$2" "$3"
    if [[ "$2" == json ]]; then printf '    mapping:\n      value: ioc\n'; fi
}

settings_for() {
    local dir=$1
    mkdir -p "$dir"
    printf 'feeds_file: %s/feeds.yaml\naudit_file: %s/audit.jsonl\ninterval_seconds: 60\n' "$dir" "$dir" >"$dir/service.yaml"
    [[ -s "$dir/good.txt" ]] || printf '192.0.2.1\n198.51.100.0/24\n' >"$dir/good.txt"
}

write_feeds() {
    local dir=$1
    shift
    {
        printf 'feeds:\n'
        printf '%s\n' "$@"
        clickhouse_block
    } >"$dir/feeds.yaml"
}

one_round() {
    local dir=$1 pid peak=0 rss
    /tmp/ostyr-intel "$dir/service.yaml" 2>"$dir/run.log" &
    pid=$!
    for _ in $(seq 1 3600); do
        rss="$(awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status" 2>/dev/null || echo 0)"
        [[ "${rss:-0}" -gt "$peak" ]] && peak="$rss"
        grep -q 'intel round' "$dir/run.log" && break
        sleep 0.5
    done
    rss="$(awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status" 2>/dev/null || echo 0)"
    [[ "${rss:-0}" -gt "$peak" ]] && peak="$rss"
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    echo "peak RSS $((peak / 1024)) MB"
    { grep -E 'intel (round|feed failed|feed warning|feeds left|service)|feed skipped|ERROR' "$dir/run.log" || true; } | cut -c1-420
    echo "$((peak / 1024))" >"$dir/peak_mb"
}

reset_table() {
    ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
    ch "TRUNCATE TABLE IF EXISTS ostyr.iocs_v2" >/dev/null
}

live_rows() { ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND expires_at > now()"; }

read_back() {
    local dir=$1
    /tmp/intel_read "$dir/feeds.yaml" >"$dir/read.out" 2>"$dir/read.err" && echo "intel_read ok: $(tail -1 "$dir/read.err")" || echo "intel_read FAILED: $(tail -1 "$dir/read.err")"
}

if wanted floods; then
    echo "=== floods: documents of 64 MiB of tiny elements"
    d="$work/floods"
    settings_for "$d"
    awk 'BEGIN { printf "{\"objects\":["; for (i = 0; i < 9000000; i++) printf "{\"\":0},"; print "{}]}" }' >"$d/stix_empty_key.json"
    awk 'BEGIN { printf "{\"objects\":["; for (i = 0; i < 22000000; i++) printf "{},"; print "{}]}" }' >"$d/stix_braces.json"
    awk 'BEGIN { printf "{\"Event\":{\"Object\":["; for (i = 0; i < 22000000; i++) printf "{},"; print "{}]}}" }' >"$d/misp_objects.json"
    awk 'BEGIN { printf "{\"Event\":{\"Object\":["; for (i = 0; i < 300; i++) { printf "{\"Attribute\":["; for (j = 0; j < 1000; j++) printf "{\"type\":\"ip-dst\",\"value\":\"10.1.%d.%d\",\"to_ids\":true},", i % 250, j % 250; printf "{}]},"; } print "{}]}}" }' >"$d/misp_attributes.json"
    awk 'BEGIN { printf "["; for (i = 0; i < 22000000; i++) printf "0,"; print "0]" }' >"$d/list.json"
    ls -l "$d"/*.json | awk '{ print $5, $9 }'
    write_feeds "$d" "$(feed_entry stix_a stix stix_empty_key.json)" "$(feed_entry stix_b stix stix_braces.json)" "$(feed_entry misp_o misp misp_objects.json)" "$(feed_entry misp_a misp misp_attributes.json)" "$(feed_entry list json list.json)" "$(feed_entry good crowdsec good.txt)"
    reset_table
    one_round "$d"
    check "peak RSS under 600 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 600 ]] && echo 1 || echo 0)"
    for name in stix_a stix_b misp_o misp_a list; do
        grep -q "feed=$name .*too_many" "$d/run.log" || grep -q "$name.*too_many_\(objects\|attributes\)" "$d/run.log" && echo "PASS $name named too_many_*" || { echo "FAIL $name not named"; failures=$((failures + 1)); }
    done
    check "good feed loaded" 2 "$(live_rows)"
    read_back "$d"
fi

if wanted files; then
    echo "=== files: 1M and 6M IPs, a FIFO, /dev/zero"
    d="$work/files"
    settings_for "$d"
    ips 1000000 0 >"$d/m1.txt"
    ips 6000000 2000000 >"$d/m6.txt"
    mkfifo "$d/fifo.txt"
    ln -s /dev/zero "$d/zero.txt"
    write_feeds "$d" "$(feed_entry m1 crowdsec m1.txt)" "$(feed_entry m6 crowdsec m6.txt)" "$(feed_entry fifo crowdsec fifo.txt)" "$(feed_entry zero crowdsec zero.txt)" "$(feed_entry good crowdsec good.txt)"
    reset_table
    one_round "$d"
    check "peak RSS under 300 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 300 ]] && echo 1 || echo 0)"
    check "named failed feeds" 1 "$(grep -c 'names="m1,m6,fifo,zero"' "$d/run.log")"
    check "good feed loaded" 2 "$(live_rows)"
    read_back "$d"
fi

if wanted rotate; then
    echo "=== rotate: 100000 IPs changing every round, three rounds, intel_read after each"
    d="$work/rotate"
    settings_for "$d"
    reset_table
    for round in 0 1 2 3; do
        ips 100000 "$((round * 100000))" >"$d/rot.txt"
        write_feeds "$d" "$(feed_entry rot crowdsec rot.txt)"
        echo "-- round $round"
        one_round "$d"
        echo "live rows: $(live_rows)"
        read_back "$d"
    done
    check "the tenant never passes the read bound" 1 "$([[ "$(live_rows)" -le 250000 ]] && echo 1 || echo 0)"
    check "the left-out feed is named" 1 "$(grep -c 'stored_ioc_cap' "$d/run.log")"
fi

if wanted swap; then
    echo "=== swap: a reload replaces the feed by one of other values (SIGHUP), two rounds"
    d="$work/swap"
    settings_for "$d"
    ips 100000 0 >"$d/a.txt"
    ips 100000 100000 >"$d/a2.txt"
    ips 100000 5000000 >"$d/b.txt"
    write_feeds "$d" "$(feed_entry a crowdsec a.txt)" "$(feed_entry a2 crowdsec a2.txt)"
    reset_table
    /tmp/ostyr-intel "$d/service.yaml" 2>"$d/run.log" &
    pid=$!
    for _ in $(seq 1 600); do grep -q 'intel round' "$d/run.log" && break; sleep 0.5; done
    echo "live rows after round 1: $(live_rows)"
    write_feeds "$d" "$(feed_entry b crowdsec b.txt)"
    kill -HUP "$pid"
    for _ in $(seq 1 400); do [[ "$(grep -c 'intel round' "$d/run.log")" -ge 2 ]] && break; sleep 0.5; done
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    { grep -E 'intel (round|feed failed|feeds left)|reload' "$d/run.log" || true; } | cut -c1-420
    echo "live rows after round 2: $(live_rows)"
    check "the tenant never passes the read bound" 1 "$([[ "$(live_rows)" -le 250000 ]] && echo 1 || echo 0)"
    read_back "$d"
fi

if wanted bytes; then
    echo "=== bytes: 251-character domains, 100000 then 60000: the second is left out as stored_ioc_bytes, intel_read works after each round"
    d="$work/bytes"
    settings_for "$d"
    long_domains() {
        awk -v n="$1" -v o="$2" 'BEGIN { pad = sprintf("%060d", 0); for (i = 0; i < n; i++) { a = sprintf("%020d", i + o) substr(pad, 1, 40); b = substr(pad, 1, 60); printf "%s.%s.%s.%s.example\n", a, b, b, b } }'
    }
    long_domains 100000 0 >"$d/la.txt"
    long_domains 60000 100000 >"$d/lb.txt"
    awk '{ print length($0) }' "$d/la.txt" | sort -u | head -1
    write_feeds "$d" "$(feed_entry la crowdsec la.txt)" "$(feed_entry lb crowdsec lb.txt)"
    reset_table
    for round in 1 2; do
        echo "-- round $round"
        one_round "$d"
        echo "live rows: $(live_rows)"
        read_back "$d"
        check "round $round: lb left out as stored_ioc_bytes" 1 "$(grep -c 'stored_ioc_bytes' "$d/run.log")"
        check "round $round: intel_read returned 100000 rows" 100000 "$(wc -l <"$d/read.out")"
    done
    reply="$(ch "SELECT sum(length(formatRow('JSONEachRow', ioc_type, value, feed, feed_version, confidence, tlp, first_seen, last_seen, expires_at))) FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND checked = 1 AND expires_at > now()")"
    budget="$(sed -n 's/.*stored_ioc_bytes: [0-9]* live rows (\([0-9]*\) bytes).*/\1/p' "$d/run.log" | head -1)"
    echo "real read reply bytes $reply, shipped budget figure (the bytes of the round warning) $budget"
    check "the shipped figure is at least the real reply and within 5 percent (the overhead is the widest row)" 1 "$([[ "${budget:-0}" -ge "$reply" && $((budget - reply)) -lt $((reply / 20)) ]] && echo 1 || echo 0)"
fi

if wanted empties; then
    echo "=== empties: a MISP event and a STIX bundle that yield nothing log empty_document"
    d="$work/empties"
    settings_for "$d"
    printf '{"Event":{"Object":[{}]}}' >"$d/m_emptyobj.json"
    printf '{"objects":[]}' >"$d/s_empty.json"
    write_feeds "$d" "$(feed_entry m_emptyobj misp m_emptyobj.json)" "$(feed_entry s_empty stix s_empty.json)" "$(feed_entry good crowdsec good.txt)"
    reset_table
    one_round "$d"
    check "empty_document logged for both feeds" 2 "$(grep -c 'warning="empty_document"' "$d/run.log")"
    check "round counts them" 1 "$(grep -c 'warned=2' "$d/run.log")"
fi

if wanted abusech; then
    echo "=== abusech: URLhaus layout at the 249999 cap: the real export, the widest 2048-byte URLs, the shortest URLs, 250000 refused, 32 feeds"
    d="$work/abusech"
    settings_for "$d"
    pad="$(head -c 2000 /dev/zero | tr '\0' 'a')"
    urlhaus_rows() {
        awk -v n="$1" -v o="$2" -v pad="$3" 'BEGIN { for (i = 0; i < n; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://h.example/%s%d\",\"online\",\"None\",\"malware_download\",\"t\",\"l\",\"r\"\r\n", i + o, pad, i + o }'
    }
    timed_round() {
        local started=$SECONDS
        one_round "$1"
        echo "round wall time $((SECONDS - started)) s"
    }
    if [[ -s /tmp/urlhaus_recent.csv ]]; then
        cp /tmp/urlhaus_recent.csv "$d/real.csv"
        write_feeds "$d" "$(feed_entry real abuse_ch_urlhaus real.csv)"
        reset_table
        timed_round "$d"
        check "the real URLhaus export loads" 1 "$([[ "$(live_rows)" -gt 100000 ]] && echo 1 || echo 0)"
        check "peak RSS under 512 MB (real)" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
        read_back "$d"
    fi
    row_bytes="$(urlhaus_rows 1 1000000 "$pad" | wc -c)"
    wide=$((268435456 / row_bytes - 1))
    echo "widest rows: $wide of $row_bytes bytes"
    urlhaus_rows "$wide" 0 "$pad" >"$d/wide.csv"
    ls -l "$d/wide.csv" | awk '{ print $5, $9 }'
    write_feeds "$d" "$(feed_entry wide abuse_ch_urlhaus wide.csv)"
    reset_table
    timed_round "$d"
    check "wide rows are refused as too_many_held_bytes" 1 "$([[ "$(grep -c 'too_many_held_bytes' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "peak RSS under 512 MB (wide)" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    rm -f "$d/wide.csv"
    urlhaus_rows 249999 0 "" >"$d/short.csv"
    write_feeds "$d" "$(feed_entry short abuse_ch_urlhaus short.csv)"
    reset_table
    timed_round "$d"
    check "249999 short rows load" 249999 "$(live_rows)"
    check "peak RSS under 512 MB (short)" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    read_back "$d"
    urlhaus_rows 250000 0 "" >"$d/over.csv"
    write_feeds "$d" "$(feed_entry over abuse_ch_urlhaus over.csv)"
    reset_table
    one_round "$d"
    check "250000 rows are refused as too_many_iocs" 1 "$([[ "$(grep -c 'too_many_iocs' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "nothing of it is kept" 0 "$(live_rows)"
    entries=("$(feed_entry short abuse_ch_urlhaus short.csv)")
    for k in $(seq 1 31); do ips 10 "$((k * 1000))" >"$d/small$k.txt"; entries+=("$(feed_entry "small$k" crowdsec "small$k.txt")"); done
    write_feeds "$d" "${entries[@]}"
    reset_table
    timed_round "$d"
    check "the 249999 feed loads beside 31 others" 1 "$([[ "$(live_rows)" -ge 249999 ]] && echo 1 || echo 0)"
    echo "left out: $(grep -c 'round_ioc_cap' "$d/run.log") lines name round_ioc_cap"
fi

if wanted heldbytes; then
    echo "=== heldbytes: wide rows beside a good feed, a realistic export, the round byte cap, a reload at the cap"
    d="$work/heldbytes"
    settings_for "$d"
    wide_rows() {
        awk -v n="$1" -v o="$2" -v pad="$(head -c "$3" /dev/zero | tr '\0' 'a')" 'BEGIN { for (i = 0; i < n; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://h.example/%s%d\",\"online\",\"None\",\"malware_download\",\"t\",\"l\",\"r\"\r\n", i + o, pad, i + o }'
    }
    realistic_rows() {
        awk 'BEGIN { srand(7); for (i = 0; i < 181811; i++) { n = 20 + int(rand() * 110); p = ""; for (j = 0; j < n; j++) p = p substr("abcdefghijklmnopqrstuvwxyz0123456789/._-", 1 + int(rand() * 39), 1); printf "\"%d\",\"2026-12-21 00:00:00\",\"http://%d.%d.%d.%d:%d/%s\",\"online\",\"None\",\"malware_download\",\"32-bit,elf,mips,Mozi\",\"https://urlhaus.abuse.ch/url/%d/\",\"reporter\"\r\n", i, i % 250, (i / 250) % 250, (i / 62500) % 250, 1 + i % 200, 80 + i % 9000, p, i } }'
    }
    echo "-- 1: 127400 rows of 2048-byte URLs beside a good feed"
    wide_rows 127400 0 2000 >"$d/wide.csv"
    ls -l "$d/wide.csv" | awk '{ print $5, $9 }'
    write_feeds "$d" "$(feed_entry wide abuse_ch_urlhaus wide.csv)" "$(feed_entry good crowdsec good.txt)"
    reset_table
    one_round "$d"
    check "wide feed named too_many_held_bytes" 1 "$([[ "$(grep -c 'too_many_held_bytes' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "good feed loaded beside it" 2 "$(live_rows)"
    check "peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    rm -f "$d/wide.csv"
    echo "-- 2: a realistic export (the real one needs an abuse.ch Auth-Key) and 249999 short URLs"
    if [[ -s /tmp/urlhaus_recent.csv ]]; then cp /tmp/urlhaus_recent.csv "$d/real.csv"; else realistic_rows >"$d/real.csv"; fi
    write_feeds "$d" "$(feed_entry real abuse_ch_urlhaus real.csv)"
    reset_table
    started=$SECONDS
    one_round "$d"
    echo "round wall time $((SECONDS - started)) s, live rows $(live_rows)"
    check "the export loads" 1 "$([[ "$(live_rows)" -gt 100000 ]] && echo 1 || echo 0)"
    check "peak RSS within 10 percent of 330 MB" 1 "$([[ "$(cat "$d/peak_mb")" -le 363 ]] && echo 1 || echo 0)"
    wide_rows 249999 0 0 >"$d/short.csv"
    write_feeds "$d" "$(feed_entry short abuse_ch_urlhaus short.csv)"
    reset_table
    started=$SECONDS
    one_round "$d"
    echo "round wall time $((SECONDS - started)) s"
    check "249999 short rows load" 249999 "$(live_rows)"
    check "peak RSS within 10 percent of 338 MB" 1 "$([[ "$(cat "$d/peak_mb")" -le 372 ]] && echo 1 || echo 0)"
    echo "-- 3: three feeds of 60000 rows of 1000-byte URLs (each about 59 percent of the round bytes): the first loads, the others are left out"
    for n in 1 2 3; do wide_rows 60000 "$((n * 100000))" 1000 >"$d/r$n.csv"; done
    write_feeds "$d" "$(feed_entry r1 abuse_ch_urlhaus r1.csv)" "$(feed_entry r2 abuse_ch_urlhaus r2.csv)" "$(feed_entry r3 abuse_ch_urlhaus r3.csv)"
    reset_table
    one_round "$d"
    check "r2 and r3 named round_ioc_bytes" 2 "$(grep -c 'intel feed failed.*reason="round_ioc_bytes' "$d/run.log")"
    check "only r1 is in ClickHouse" 60000 "$(live_rows)"
    check "peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    echo "-- 4: a SIGHUP reload during a round at the cap"
    reset_table
    /tmp/ostyr-intel "$d/service.yaml" 2>"$d/run.log" &
    pid=$!
    sleep 3
    write_feeds "$d" "$(feed_entry r1 abuse_ch_urlhaus r1.csv)" "$(feed_entry good crowdsec good.txt)"
    kill -HUP "$pid"
    for _ in $(seq 1 400); do [[ "$(grep -c 'intel round' "$d/run.log")" -ge 2 ]] && break; sleep 0.5; done
    alive=0
    kill -0 "$pid" 2>/dev/null && alive=1
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    { grep -E 'intel (round|feed failed|feeds left)|reload' "$d/run.log" || true; } | cut -c1-300
    check "the service survived the reload" 1 "$alive"
    check "two rounds ran" 1 "$([[ "$(grep -c 'intel round' "$d/run.log")" -ge 2 ]] && echo 1 || echo 0)"
fi

if wanted heldattacks; then
    echo "=== heldattacks: 2 KB URLs with 16 tags of 64 bytes, 32 feeds near the byte cap, a TLP held by a left-out feed, a left-out feed of 249999 short values"
    d="$work/heldattacks"
    settings_for "$d"
    tag64="$(head -c 64 /dev/zero | tr '\0' 't')"
    tags="$(for _ in $(seq 1 16); do printf '%s,' "$tag64"; done)"
    tags="${tags%,}"
    pad="$(head -c 2000 /dev/zero | tr '\0' 'a')"
    echo "-- 1 and 2: wide URLs with 16 tags of 64 bytes, then short URLs with the same tags"
    awk -v n=80000 -v pad="$pad" -v tags="$tags" 'BEGIN { for (i = 0; i < n; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://h.example/%s%d\",\"online\",\"None\",\"malware_download\",\"%s\",\"l\",\"r\"\r\n", i, pad, i, tags }' >"$d/hostile.csv"
    ls -l "$d/hostile.csv" | awk '{ print $5, $9 }'
    write_feeds "$d" "$(feed_entry hostile abuse_ch_urlhaus hostile.csv)" "$(feed_entry good crowdsec good.txt)"
    reset_table
    one_round "$d"
    check "the hostile feed is named too_many_held_bytes" 1 "$([[ "$(grep -c 'too_many_held_bytes' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "the good feed loaded" 2 "$(live_rows)"
    check "peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    awk -v n=150000 -v tags="$tags" 'BEGIN { for (i = 0; i < n; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://h.example/%d\",\"online\",\"None\",\"malware_download\",\"%s\",\"l\",\"r\"\r\n", i, i, tags }' >"$d/tagged.csv"
    write_feeds "$d" "$(feed_entry tagged abuse_ch_urlhaus tagged.csv)"
    reset_table
    one_round "$d"
    check "peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
    echo "tagged short rows: $(grep -c 'too_many_held_bytes' "$d/run.log") refused, live rows $(live_rows)"
    rm -f "$d/hostile.csv" "$d/tagged.csv"
    echo "-- 4: 32 feeds (hard links of one file of 100000 rows of 300-byte URLs), two rounds in one process"
    awk -v n=100000 -v pad="$(head -c 300 /dev/zero | tr '\0' 'a')" 'BEGIN { for (i = 0; i < n; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://h.example/%s%d\",\"online\",\"None\",\"malware_download\",\"t\",\"l\",\"r\"\r\n", i, pad, i }' >"$d/f0.csv"
    entries=()
    for k in $(seq 0 31); do [[ "$k" -gt 0 ]] && ln -f "$d/f0.csv" "$d/f$k.csv"; entries+=("$(feed_entry "f$k" abuse_ch_urlhaus "f$k.csv")"); done
    write_feeds "$d" "${entries[@]}"
    reset_table
    /tmp/ostyr-intel "$d/service.yaml" 2>"$d/run.log" &
    pid=$!
    peak=0
    for _ in $(seq 1 3600); do
        rss="$(awk '/^VmHWM:/ { print $2 }' "/proc/$pid/status" 2>/dev/null || echo 0)"
        [[ "${rss:-0}" -gt "$peak" ]] && peak="$rss"
        [[ "$(grep -c 'intel round' "$d/run.log")" -ge 1 ]] && break
        sleep 0.5
    done
    echo "peak RSS $((peak / 1024)) MB, live rows $(live_rows)"
    { grep -E 'intel (round|feeds left)' "$d/run.log" || true; } | cut -c1-300
    check "peak RSS under 512 MB" 1 "$([[ "$((peak / 1024))" -lt 512 ]] && echo 1 || echo 0)"
    check "the first feed loaded and the others are named" 1 "$([[ "$(grep -c 'reason="round_ioc_bytes' "$d/run.log")" -ge 30 ]] && echo 1 || echo 0)"
    kill -0 "$pid" 2>/dev/null && echo "PASS the process is alive" || { echo "FAIL the process died"; failures=$((failures + 1)); }
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    echo "-- 6: a TLP red value in a feed left out by the byte cap, the same values in a loaded amber feed"
    cp "$d/f0.csv" "$d/amber.csv"
    ln -f "$d/f0.csv" "$d/red.csv"
    write_feeds "$d" "$(feed_entry amber abuse_ch_urlhaus amber.csv)" "$(feed_entry red abuse_ch_urlhaus red.csv)"
    sed -i 's/^    path: red.csv$/    path: red.csv\n    tlp: red/' "$d/feeds.yaml"
    reset_table
    one_round "$d"
    check "red is left out by name" 1 "$([[ "$(grep -c 'reason="round_ioc_bytes' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "every loaded row carries tlp red" 100000 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND tlp = 'red' AND feed = 'amber'")"
    check "no amber row is stored" 0 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND tlp = 'amber'")"
    echo "-- 5: a feed of 249999 short values left out by the round count, beside a loaded one"
    awk 'BEGIN { for (i = 0; i < 249999; i++) printf "\"%d\",\"2026-12-21 00:00:00\",\"http://s.example/%d\",\"online\",\"None\",\"malware_download\",\"t\",\"l\",\"r\"\r\n", i, i }' >"$d/s.csv"
    write_feeds "$d" "$(feed_entry amber abuse_ch_urlhaus amber.csv)" "$(feed_entry s abuse_ch_urlhaus s.csv)"
    reset_table
    one_round "$d"
    check "s is left out by name" 1 "$([[ "$(grep -c 'reason="round_ioc_' "$d/run.log")" -ge 1 ]] && echo 1 || echo 0)"
    check "the loaded feed stays" 100000 "$(live_rows)"
    check "peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
fi

if wanted tlpbytes; then
    echo "=== tlpbytes: a red feed sharing 5000 values with a 186000-row amber export, left out three ways, in both orders"
    d="$work/tlpbytes"
    settings_for "$d"
    awk 'BEGIN { srand(7); for (i = 0; i < 186000; i++) { n = 20 + int(rand() * 110); p = ""; for (j = 0; j < n; j++) p = p substr("abcdefghijklmnopqrstuvwxyz0123456789", 1 + int(rand() * 36), 1); printf "http://%d.%d.%d.%d:%d/%s\n", 1 + i % 220, (i / 220) % 250, (i / 55000) % 250, 1 + i % 200, 8000 + i % 999, p } }' >"$d/urls.txt"
    awk '{ printf "\"%d\",\"2026-12-21 00:00:00\",\"%s\",\"online\",\"None\",\"malware_download\",\"32-bit,elf,mips,Mozi\",\"https://urlhaus.abuse.ch/url/%d/\",\"reporter\"\r\n", NR, $0, NR }' "$d/urls.txt" >"$d/urlhaus.csv"
    head -n 5000 "$d/urls.txt" >"$d/shared.txt"
    { cat "$d/shared.txt"; awk 'BEGIN { s = sprintf("%0500d", 0); for (i = 0; i < 240000; i++) print "#" s }'; } >"$d/unread.txt"
    { awk 'BEGIN { s = sprintf("%0500d", 0); for (i = 0; i < 56000; i++) print "#" s; for (i = 0; i < 15000; i++) printf "http://partner-%d.example/some/path/%d\n", i, i }'; cat "$d/shared.txt"; } >"$d/parsing.txt"
    { awk -v pad="$(head -c 1990 /dev/zero | tr '\0' 'a')" 'BEGIN { for (i = 0; i < 80000; i++) printf "http://w.example/%s%d\n", pad, i }'; cat "$d/shared.txt"; } >"$d/feedcap.txt"
    ls -l "$d"/*.txt "$d/urlhaus.csv" | awk '{ print $5, $9 }'
    ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.shared_values" >/dev/null
    ch "CREATE TABLE ostyr.shared_values (value String) ENGINE = Memory" >/dev/null
    curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/?query=INSERT%20INTO%20ostyr.shared_values%20FORMAT%20TSV" --data-binary "@$d/shared.txt"
    for how in unread parsing feedcap; do
        for order in "urlhaus red" "red urlhaus"; do
            echo "-- $how, order: $order"
            entries=()
            for name in $order; do
                if [[ "$name" == red ]]; then entries+=("$(feed_entry red crowdsec "$how.txt")" "    tlp: red"); else entries+=("$(feed_entry urlhaus abuse_ch_urlhaus urlhaus.csv)" "    tlp: amber"); fi
            done
            write_feeds "$d" "${entries[@]}"
            reset_table
            one_round "$d"
            check "$how, $order: urlhaus rows stored" 186000 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND feed = 'urlhaus'")"
            check "$how, $order: shared values whose strictest stored row is below red" 0 "$(ch "SELECT count() FROM (SELECT value, max(tlp = 'red') AS is_red FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND value IN (SELECT value FROM ostyr.shared_values) GROUP BY value) WHERE is_red = 0")"
            check "$how, $order: red urlhaus rows are the shared ones" 5000 "$(ch "SELECT count() FROM ostyr.iocs_v2 FINAL WHERE tenant = 'tenant-a' AND feed = 'urlhaus' AND tlp = 'red'")"
            check "$how, $order: peak RSS under 512 MB" 1 "$([[ "$(cat "$d/peak_mb")" -lt 512 ]] && echo 1 || echo 0)"
            if [[ "$order" == "urlhaus red" || "$how" == feedcap ]]; then left=1; else left=0; fi
            check "$how, $order: red left out by name" "$left" "$(grep -c 'intel feed failed feed="red" reason="\(round_ioc_bytes\|too_many_held_bytes\)' "$d/run.log" || true)"
        done
    done
    echo "-- one export of the last round, at the default amber ceiling"
    reader_password="rd-$RANDOM-$RANDOM-$RANDOM"
    printf '%s' "$reader_password" >"$d/reader.pw"
    ch "DROP USER IF EXISTS tlpbytes_reader" >/dev/null
    ch "CREATE USER tlpbytes_reader IDENTIFIED WITH sha256_password BY '$reader_password'" >/dev/null
    ch "GRANT SELECT ON ostyr.iocs_v2 TO tlpbytes_reader" >/dev/null
    printf 'clickhouse:\n  url: %s\n  user: tlpbytes_reader\n  password_file: %s/reader.pw\n  ca_file: /etc/ostyr-lab/ca.pem\n  database: ostyr\n  table: iocs\n  timeout_ms: 60000\n' "$url" "$d" >"$d/export.yaml"
    timeout 1800 /tmp/intel_export "$d/export.yaml" tenant-a 500 2>"$d/export.err" | cut -f2 | sort -u >"$d/export.out" || true
    tail -n 1 "$d/export.err" | cut -c1-200
    check "the export ran to its end" 1 "$(grep -c 'complete=true' "$d/export.err" || true)"
    check "the export serves every value but the shared ones" 181000 "$(wc -l <"$d/export.out")"
    check "no shared value is exported" 0 "$(sort -u "$d/shared.txt" | comm -12 - "$d/export.out" | wc -l)"
    ch "DROP USER IF EXISTS tlpbytes_reader" >/dev/null
    ch "DROP TABLE IF EXISTS ostyr.shared_values" >/dev/null
fi

echo "failures: $failures"
exit "$failures"
REMOTE
