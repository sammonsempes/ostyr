#!/usr/bin/env bash
# Runs as root in a lab VM only, never on the host: what the web firewall does to a WebSocket that lasts (the crate notes, section "WebSocket").
# Usage: live-websocket.sh <directory> <part>[:seconds]...
# Lab `waf-crowdsec`, VM `waf`; the directory holds ostyr-waf (musl release), live-websocket.py, expected-waf-routes.yaml,
# expected-waf-settings.yaml, appsec.yaml (deploy/compose/config/crowdsec) and crowdsec-mode-block.yaml, crowdsec-mode.yaml.
# Parts: idle[:660] busy[:660] nopings[:660] vanish[:1100] (these four run together) reload stall[:200] ends logs appsec h2.
# Lab `v0-pair` with the shipped stack (measure 9): `cap-upstream[:seconds]` on `server`, then `cap:<server address>` on `client`.
# LIVE_WS_MUTATE=timeout|nofilter|drop plants a fault to prove that a measure can fail. Exits 1 when a result differs from the documented one.
set -uo pipefail
WORK=$(cd "${1:?usage: live-websocket.sh <directory> <part>...}" && pwd)
shift
readonly WORK
readonly OUT="$WORK/results"
readonly PY="$WORK/live-websocket.py"
readonly ROUTES_DIR=/etc/ostyr-waf/routes
readonly ROUTES="$ROUTES_DIR/routes.yaml"
readonly SETTINGS=/var/lib/ostyr-waf/etc/settings.yaml
readonly AUDIT=/var/lib/ostyr-waf/audit/waf-audit.log
readonly SOCKET=/var/lib/ostyr-waf-admin/admin/caddy-admin.sock
readonly ACCESS_LOG=/var/log/caddy/access.log
readonly SERVER_IP=10.77.0.1
readonly CLIENT_IP=10.77.0.2
readonly NETNS=wsc
readonly LIFE=3600
readonly FLOW_BYTES=4096
readonly FLOW_SLACK_SECONDS=5
readonly MEMORY_GROWTH_KB=16384
readonly MUTATE="${LIVE_WS_MUTATE:-}"
readonly AS_CADDY=(setpriv --reuid caddy --regid caddy --init-groups --inh-caps +net_bind_service --ambient-caps +net_bind_service env "HOME=$OUT"
    XDG_DATA_HOME=/var/lib/ostyr-waf/data XDG_CONFIG_HOME=/var/lib/ostyr-waf/config)
mkdir -p "$OUT"
failures=0
pids=()

say() {
    printf '%s %s\n' "$(date +%H:%M:%S)" "$*"
}

expect() {
    local description="$1"
    shift
    if "$@"; then
        say "ok   $description"
    else
        say "FAIL $description"
        failures=$((failures + 1))
    fi
}

stop_all() {
    local pid
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || say "process $pid already gone"
    done
    for pid in "${pids[@]}"; do
        timeout 30 tail --pid="$pid" -f /dev/null || say "process $pid is still there"
    done
    pids=()
}

finish() {
    local pid
    stop_all
    for pid in $(ip netns pids "$NETNS" 2>/dev/null); do
        kill "$pid" 2>/dev/null || say "client $pid already gone"
    done
    ip link del veth-ws 2>/dev/null || say "no link to remove"
    ip netns del "$NETNS" 2>/dev/null || say "no namespace to remove"
}

start_upstream() {
    local port="$1" extra=()
    [[ "$MUTATE" == drop && "$port" == 18002 ]] && extra=(--drop-after 300)
    if [[ "$port" != 18004 ]]; then
        timeout "$LIFE" python3 "$PY" upstream "$port" "$OUT/upstream-$port.log" "$WORK/platform.crt" "$WORK/platform.key" "${extra[@]}" &
    else
        timeout "$LIFE" python3 "$PY" upstream "$port" "$OUT/upstream-$port.log" &
    fi
    pids+=($!)
    upstream_pid[$port]=$!
}

inside() {
    ip netns exec "$NETNS" "$@"
}

ws() {
    local limit="$1"
    shift
    inside timeout "$limit" python3 "$PY" client "$SERVER_IP" 9443 "$WORK/ca.crt" "$@"
}

fetch() {
    inside curl -s -o /dev/null -w '%{http_code}' --noproxy '*' -m 10 --cacert "$WORK/ca.crt" \
        --resolve "lab.example:$1:$SERVER_IP" "https://lab.example:$1$2"
}

admin() {
    curl -s --noproxy '*' -m 30 --unix-socket "$SOCKET" -H 'Host;' "$@"
}

hand_edit() {
    admin "http://localhost/config/" | python3 "$PY" edit "$1" "$2" >"$OUT/edited.json" &&
        admin -H 'Content-Type: application/json' --data-binary "@$OUT/edited.json" "http://localhost/load"
}

certificate() {
    local name="$1" file="$2"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout "$file.key" -out "$file.csr" 2>/dev/null &&
        printf 'subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$name" >"$file.ext" &&
        openssl x509 -req -in "$file.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
            -extfile "$file.ext" -out "$file.crt" 2>/dev/null
}

install_front() {
    install -m 644 -o caddy -g caddy "$WORK/front.crt" "$ROUTES_DIR/.front.crt"
    install -m 600 -o caddy -g caddy "$WORK/front.key" "$ROUTES_DIR/.front.key"
    mv "$ROUTES_DIR/.front.key" "$ROUTES_DIR/front.key"
    mv "$ROUTES_DIR/.front.crt" "$ROUTES_DIR/front.crt"
}

setup() {
    local attempt
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=ws-ca \
        -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
    certificate platform "$WORK/platform"
    certificate lab.example "$WORK/front"
    chmod 644 "$WORK/ca.crt"
    chmod 755 "$WORK" "$OUT"
    install -d -m 755 -o caddy -g caddy "$ROUTES_DIR" /var/lib/ostyr-waf /var/lib/ostyr-waf/etc /var/lib/ostyr-waf/out /var/lib/ostyr-waf/audit \
        /var/lib/ostyr-waf/data /var/lib/ostyr-waf/config /var/lib/ostyr-waf-admin
    install -d -m 700 -o caddy -g caddy /var/lib/ostyr-waf-admin/admin
    rm -f "$AUDIT" "$SOCKET" "$OUT"/upstream-*.log
    : >"$ACCESS_LOG"
    chown caddy:caddy "$ACCESS_LOG"
    install_front
    install -m 644 -o caddy -g caddy "$WORK/ca.crt" "$ROUTES_DIR/upstream-ca.crt"
    sed -e 's/"platform:8443"/"127.0.0.1:18001"/' -e 's/"web:9443"/"127.0.0.1:18002"/' -e 's/"passkeyenrol:8443"/"127.0.0.1:18003"/' \
        -e 's/"statuspage:8081"/"127.0.0.1:18004"/' "$WORK/expected-waf-routes.yaml" >"$OUT/routes.yaml"
    [[ "$(grep -c '127.0.0.1:1800' "$OUT/routes.yaml")" == 4 ]] || { say "the routes of deploy/compose changed: four backends expected"; exit 1; }
    install -m 644 -o caddy -g caddy "$OUT/routes.yaml" "$ROUTES"
    install -m 644 -o caddy -g caddy "$WORK/expected-waf-settings.yaml" "$SETTINGS"
    install -m 644 "$WORK/appsec.yaml" /etc/crowdsec/acquis.d/appsec.yaml
    appsec_mode crowdsec-mode-block.yaml
    nft insert rule inet ostyr_waf input iifname veth-ws accept
    ip netns add "$NETNS"
    ip link add veth-ws type veth peer name veth-wsc netns "$NETNS"
    ip addr add "$SERVER_IP/24" dev veth-ws
    ip link set veth-ws up
    inside ip addr add "$CLIENT_IP/24" dev veth-wsc
    inside ip link set veth-wsc up
    inside ip link set lo up
    for port in 18001 18002 18003 18004; do
        start_upstream "$port"
    done
    printf '{"admin":{"listen":"unix/%s","config":{"persist":false}}}' "$SOCKET" >"$OUT/bootstrap.json"
    "${AS_CADDY[@]}" timeout "$LIFE" /usr/bin/caddy run --config "$OUT/bootstrap.json" >"$OUT/caddy.log" 2>&1 &
    pids+=($!)
    caddy_wrapper=$!
    sleep 2
    "${AS_CADDY[@]}" timeout "$LIFE" "$WORK/ostyr-waf" "$SETTINGS" >"$OUT/ostyr-waf.log" 2>&1 &
    pids+=($!)
    waf_wrapper=$!
    for attempt in $(seq 1 60); do
        [[ "$(fetch 9443 /health)" == 200 ]] && break
        sleep 1
    done
    [[ "$(fetch 9443 /health)" == 200 ]] || { say "the firewall does not serve the route of the session: $(tail -n 3 "$OUT/ostyr-waf.log")"; exit 1; }
    say "the firewall serves the route of the session after $attempt attempts"
    say "caddy $(/usr/bin/caddy version) sha256 $(sha256sum /usr/bin/caddy | cut -d' ' -f1)"
    say "rendered: $(admin http://localhost/config/ | grep -o '"stream_[a-z_]*"' | sort | uniq -c | tr '\n' ' ')(stream_* fields)"
    case "$MUTATE" in
    timeout) hand_edit stream_timeout 60s && say "MUTANT stream_timeout 60s loaded" ;;
    nofilter) hand_edit nofilter - && say "MUTANT log filter removed" ;;
    drop) say "MUTANT the stand-in drops its client after 300 s" ;;
    esac
}

appsec_mode() {
    local attempt
    install -m 644 "$WORK/$1" /etc/crowdsec/appsec-configs/ostyr-mode.yaml
    systemctl restart crowdsec
    for attempt in $(seq 1 90); do
        ss -ltn | grep -q '172.29.75.11:7422' && break
        sleep 1
    done
    ss -ltn | grep -q '172.29.75.11:7422' || say "AppSec does not listen after $attempt s"
}

part_idle() {
    ws $((${1:-660} + 120)) "/terminal/ws?handle=idle" hold "${1:-660}"
}

part_busy() {
    ws $((${1:-660} + 120)) "/terminal/ws?handle=busy" flow "${1:-660}" "$FLOW_BYTES"
}

part_nopings() {
    ws $((${1:-660} + 120)) "/terminal/ws?ping=0" hold "${1:-660}"
}

run_long() {
    local name="$1" seconds="$2"
    "part_$name" "$seconds" >"$OUT/$name.txt" 2>&1
}

judge_long() {
    local name="$1" seconds="$2" bytes
    cat "$OUT/$name.txt"
    expect "$name: the session is alive at the end and echoes" grep -q 'result alive=True' "$OUT/$name.txt"
    case "$name" in
    idle) expect "idle: pings crossed the firewall" grep -qE 'held age=.* pings=[1-9]' "$OUT/$name.txt" ;;
    nopings) expect "nopings: no ping was sent" grep -qE 'held age=.* pings=0 ' "$OUT/$name.txt" ;;
    busy)
        bytes=$(grep -o 'flowed age=.* bytes=[0-9]*' "$OUT/$name.txt" | grep -o '[0-9]*$')
        expect "busy: the output was steady until the end" test "${bytes:-0}" -ge $(((${seconds:-660} - FLOW_SLACK_SECONDS) * FLOW_BYTES))
        ;;
    esac
}

judge_part() {
    if [[ "$1" == vanish ]]; then
        cat "$OUT/vanish.txt"
        failures=$((failures + $(grep -c ' FAIL ' "$OUT/vanish.txt")))
        expect "vanish: both clients were judged" test "$(grep -cE ' (ok  |FAIL) vanish ' "$OUT/vanish.txt")" = 2
    else
        judge_long "$1" "$2"
    fi
}

vanish_one() {
    local port="$1" query="$2" limit="$3" name="$4"
    local start attempt
    ip netns exec "$NETNS" timeout $((limit + 60)) python3 "$PY" client "$SERVER_IP" 9443 "$WORK/ca.crt" \
        "/terminal/ws?$query&who=$name" watch "$limit" --bind-port "$port" >"$OUT/vanish-$name-client.txt" 2>&1 &
    local client=$!
    sleep 5
    inside nft add rule ip gone out tcp sport "$port" drop
    inside nft add rule ip gone in tcp dport "$port" drop
    start=$(date +%s)
    say "vanish $name: packets of port $port dropped"
    local number
    number=$(grep "open target=.*who=$name " "$OUT/upstream-18002.log" | tail -1 | grep -o 'conn=[0-9]*')
    for attempt in $(seq 1 $((limit / 5))); do
        grep -q " $number .* end$" "$OUT/upstream-18002.log" && break
        sleep 5
    done
    local after=$(($(date +%s) - start))
    if grep -q " $number .* end$" "$OUT/upstream-18002.log"; then
        say "vanish $name: the upstream saw the end after about $after s"
        expect "vanish $name: the end comes between $5 and $6 s" test "$after" -ge "$5" -a "$after" -le "$6"
    else
        say "vanish $name: the upstream saw no end in $after s"
        expect "vanish $name: the upstream sees the end" false
    fi
    grep " $number " "$OUT/upstream-18002.log"
    ss -tno state established "( sport = :9443 )" | grep ":$port" || say "vanish $name: the firewall holds no connection to port $port"
    kill "$client" 2>/dev/null || say "client already gone"
}

part_vanish() {
    local limit="${1:-1100}"
    inside nft add table ip gone
    inside nft add chain ip gone out '{ type filter hook output priority 0; }'
    inside nft add chain ip gone in '{ type filter hook input priority 0; }'
    vanish_one 40001 ping=1 "$limit" with-pings 850 1100 &
    local first=$!
    sleep 8
    vanish_one 40002 ping=0 "$limit" without-pings 120 200 &
    local second=$!
    wait "$first" "$second"
}

set_interval() {
    sed "/listen_port: $1\$/,/interval_seconds/ s/interval_seconds: .*/interval_seconds: $2/" "$ROUTES" >"$OUT/routes.next"
    install -m 644 -o caddy -g caddy "$OUT/routes.next" "$ROUTES_DIR/.routes.next"
    mv "$ROUTES_DIR/.routes.next" "$ROUTES"
}

still_alive() {
    grep -q 'result age=.* ended=None' "$1" && grep -q 'ok=True' "$1" && ! grep -q 'ok=False' "$1"
}

watched() {
    local label="$1" verdict="$2"
    shift 2
    local file="$OUT/reload-$label.txt" before after
    ws 120 "/terminal/ws?case=$label" watch 45 5 >"$file" 2>&1 &
    local client=$!
    sleep 8
    before=$(wc -l <"$AUDIT")
    "$@" >/dev/null
    wait "$client"
    after=$(wc -l <"$AUDIT")
    say "$label: $(grep 'result age' "$file")"
    say "$label: audit lines added $((after - before)): $(tail -n $((after - before)) "$AUDIT" | cut -c1-220 | tr '\n' ' ')"
    case "$verdict" in
    lives) expect "$label: the session lives and still echoes" still_alive "$file" ;;
    cut) expect "$label: the session is closed with code 1001" grep -q 'result age=.* ended=close code=1001' "$file" ;;
    esac
}

new_certificate() {
    certificate lab.example "$WORK/front" && install_front
}

reload_by_signal() {
    kill -HUP "$(pgrep -P "$waf_wrapper")"
}

delayed_change() {
    hand_edit stream_close_delay 20s
    sleep 3
    set_interval 9446 13
}

part_reload() {
    watched nothing lives true
    watched other-route cut set_interval 9446 11
    watched own-route cut set_interval 9443 11
    watched certificate cut new_certificate
    local served on_disk
    served=$(echo | inside openssl s_client -connect "$SERVER_IP:9443" -servername lab.example 2>/dev/null | openssl x509 -noout -serial)
    on_disk=$(openssl x509 -in "$WORK/front.crt" -noout -serial)
    say "certificate served now: $served, on disk: $on_disk"
    expect "the new certificate is the one served" test "$served" = "$on_disk"
    watched sighup lives reload_by_signal
    watched hand-load cut hand_edit stream_close_delay 0s
    say "by hand: stream_close_delay 20s loaded, then one other route changed"
    ws 120 "/terminal/ws?case=delay" watch 60 5 >"$OUT/reload-delay.txt" 2>&1 &
    local client=$!
    sleep 3
    hand_edit stream_close_delay 20s >/dev/null
    sleep 3
    ws 120 "/terminal/ws?case=delayed" watch 60 5 >"$OUT/reload-delayed.txt" 2>&1 &
    local second=$!
    sleep 5
    set_interval 9446 12 >/dev/null
    say "route changed now; the running configuration held stream_close_delay 20s"
    wait "$client" "$second"
    say "delay, opened before the delay was loaded: $(grep 'result age' "$OUT/reload-delay.txt")"
    say "delayed, opened under stream_close_delay 20s, route changed 5 s later: $(grep 'result age' "$OUT/reload-delayed.txt")"
    expect "a session is closed by the change that loads the delay" grep -qE 'result age=[2-6]\.[0-9] ended=close code=1001' "$OUT/reload-delay.txt"
    expect "stream_close_delay 20s: the session outlives the change by about 20 s, then is cut" \
        grep -qE 'result age=(2[4-9]|3[0-9])\.[0-9] ended=close code=1001' "$OUT/reload-delayed.txt"
}

memory() {
    awk '/^VmRSS|^VmHWM/ {printf "%s%s kB ", $1, $2}' "/proc/$(pgrep -P "$caddy_wrapper")/status"
}

rss() {
    awk '/^VmRSS/ {print $2}' "/proc/$(pgrep -P "$caddy_wrapper")/status"
}

sampled() {
    local label="$1" client="$2" peak=0 attempt now down up
    for attempt in $(seq 1 200); do
        kill -0 "$client" 2>/dev/null || break
        now=$(rss)
        ((now > peak)) && peak=$now
        if ((attempt % 6 == 0)); then
            down=$(ss -tnH state established "( sport = :9443 )" | awk '{printf "[%s %s] ", $1, $2}')
            up=$(ss -tnH state established "( dport = :18002 )" | awk '{printf "[%s %s] ", $1, $2}')
            say "$label at $((attempt * 5)) s: rss $now kB; client side [Recv-Q Send-Q] $down upstream side $up"
        fi
        sleep 5
    done
    say "$label: peak rss $peak kB"
    peak_kb=$peak
}

part_stall() {
    local seconds="${1:-200}" before
    say "stall: before: $(memory)"
    before=$(rss)
    ws $((seconds + 120)) "/terminal/ws?case=stall" stall 67108864 "$seconds" >"$OUT/stall-client.txt" 2>&1 &
    local client=$!
    sampled "client stops reading" "$client"
    expect "a client that stops reading costs less than $MEMORY_GROWTH_KB kB of memory" test $((peak_kb - before)) -lt "$MEMORY_GROWTH_KB"
    cat "$OUT/stall-client.txt"
    say "stall: after: $(memory)"
    grep 'burst_done\|send_failed' "$OUT/upstream-18002.log" | tail -3
    expect "a client that stops reading for $seconds s is not cut and gets every byte" \
        grep -q 'result alive=True bytes=67108874' "$OUT/stall-client.txt"
    ws $((seconds + 120)) "/terminal/ws?case=deaf" flood_deaf 67108864 "$seconds" >"$OUT/deaf-client.txt" 2>&1 &
    client=$!
    sampled "upstream stops reading" "$client"
    expect "an upstream that stops reading costs less than $MEMORY_GROWTH_KB kB of memory" test $((peak_kb - before)) -lt "$MEMORY_GROWTH_KB"
    cat "$OUT/deaf-client.txt"
    say "stall: after: $(memory)"
    expect "an upstream that stops reading blocks the client and nobody cuts within $seconds s" \
        grep -q 'result sent=.* blocked_at.*TimeoutError' "$OUT/deaf-client.txt"
}

part_ends() {
    ws 60 "/terminal/ws?case=client-close" close 4001 >"$OUT/end-client.txt" 2>&1
    cat "$OUT/end-client.txt"
    sleep 1
    grep 'peer_close code=4001' "$OUT/upstream-18002.log"
    expect "a close of the client reaches the upstream with its code" grep -q 'peer_close code=4001' "$OUT/upstream-18002.log"
    ws 60 "/terminal/ws?case=upstream-close" ask_close 4002 >"$OUT/end-upstream.txt" 2>&1
    cat "$OUT/end-upstream.txt"
    expect "a close of the upstream reaches the client with its code" grep -q 'result ended=close code=4002' "$OUT/end-upstream.txt"
    ws 90 "/terminal/ws?case=upstream-killed" watch 60 >"$OUT/end-killed.txt" 2>&1 &
    local client=$! start
    sleep 5
    start=$(date +%s.%N)
    kill -KILL "$(pgrep -P "${upstream_pid[18002]}")"
    wait "$client"
    say "upstream killed; the client's run ended $(echo "$(date +%s.%N) - $start" | bc) s later: $(cat "$OUT/end-killed.txt" | grep result)"
    expect "a killed upstream reaches the client within seconds, without a close frame" \
        grep -qE 'result age=[4-7]\.[0-9] ended=(EOF|ConnectionReset|SSL)' "$OUT/end-killed.txt"
    start_upstream 18002
    sleep 12
}

marker() {
    tr -d - </proc/sys/kernel/random/uuid
}

where_is() {
    local value="$1" file found=""
    for file in "$OUT"/search/*; do
        grep -a -F -q "$value" "$file" && found="$found ${file##*/}"
    done
    printf '%s' "${found:- none}"
}

collect() {
    local id
    rm -rf "$OUT/search"
    mkdir -p "$OUT/search"
    cat /var/log/caddy/access*.log >"$OUT/search/caddy-access-log"
    cp "$OUT/caddy.log" "$OUT/search/caddy-stderr"
    cp "$OUT/ostyr-waf.log" "$OUT/search/ostyr-waf-stderr"
    cp "$AUDIT" "$OUT/search/ostyr-waf-audit"
    cat /var/lib/ostyr-waf/out/* >"$OUT/search/ostyr-waf-out" 2>/dev/null
    cat /var/log/crowdsec*.log >"$OUT/search/crowdsec-log" 2>/dev/null
    journalctl -u crowdsec --no-pager >"$OUT/search/crowdsec-journal"
    cscli alerts list -o json --limit 0 >"$OUT/search/crowdsec-alerts-list"
    grep -o '"id": *[0-9]*' "$OUT/search/crowdsec-alerts-list" | grep -o '[0-9]*' | sort -un | while read -r id; do
        cscli alerts inspect "$id" -d -o json
    done >"$OUT/search/crowdsec-alerts-inspect" 2>/dev/null
    cat /var/lib/crowdsec/data/crowdsec.db* >"$OUT/search/crowdsec-database"
}

marked() {
    local label="$1" path="$2" handle="$3" cookie="$4" protocol="$5" answer status
    shift 5
    answer=$(ws 60 "$path?handle=$handle" "$@" --header "Cookie: session=$cookie" --header "Sec-WebSocket-Protocol: $protocol" 2>&1 |
        grep -E 'status|refused|result' | tr '\n' ' ')
    status=$(grep -o 'status=[0-9]*' <<<"$answer" | head -1 | cut -d= -f2)
    printf '%s\n' "$answer"
    printf '%s %s %s %s %s\n' "$label" "${status:-none}" "$handle" "$cookie" "$protocol" >>"$OUT/markers.txt"
}

after_health_check() {
    local log="$OUT/upstream-$1.log" seen attempt
    seen=$(grep -c ' checked GET /health ' "$log")
    for attempt in $(seq 1 300); do
        [[ "$(grep -c ' checked GET /health ' "$log")" -gt "$seen" ]] && break
        sleep 0.1
    done
    say "the firewall checked port $1 again after $attempt waits"
}

part_logs() {
    local typed label handle cookie protocol
    : >"$OUT/markers.txt"
    typed=$(marker)
    say "upgrade served: $(marked served /terminal/ws "$(marker)" "$(marker)" "$(marker)" secret "$typed")"
    say "upgrade that AppSec refuses (/.env): $(marked refused /.env "$(marker)" "$(marker)" "$(marker)" status)"
    after_health_check 18002
    kill "${upstream_pid[18002]}"
    timeout 10 tail --pid="${upstream_pid[18002]}" -f /dev/null
    say "upgrade with the upstream just stopped: $(marked stopped /terminal/ws "$(marker)" "$(marker)" "$(marker)" status)"
    sleep 25
    say "upgrade with the upstream marked down: $(marked down /terminal/ws "$(marker)" "$(marker)" "$(marker)" status)"
    start_upstream 18002
    sleep 12
    systemctl stop crowdsec
    sleep 3
    say "upgrade with AppSec stopped: $(marked nowaf /terminal/ws "$(marker)" "$(marker)" "$(marker)" status)"
    appsec_mode crowdsec-mode.yaml
    sleep 5
    say "upgrade of /.env under the shipped detection mode: $(marked detected /.env "$(marker)" "$(marker)" "$(marker)" status)"
    sleep 20
    collect
    while read -r label _ handle cookie protocol; do
        say "$label: handle in$(where_is "$handle") | cookie in$(where_is "$cookie") | protocol in$(where_is "$protocol")"
    done <"$OUT/markers.txt"
    say "typed in the session: in$(where_is "$typed")"
    say "access log line of the served upgrade: $(grep -m1 '"status":101' "$ACCESS_LOG" | cut -c1-400)"
    expect "the access log that was searched holds the served upgrade" grep -q '"status":101' "$OUT/search/caddy-access-log"
    check_markers
    appsec_mode crowdsec-mode-block.yaml
}

check_markers() {
    local label handle cookie protocol caddy_logs="" everywhere=""
    while read -r label _ handle cookie protocol; do
        caddy_logs="$caddy_logs $(where_is "$handle" | tr ' ' '\n' | grep -E '^(caddy|ostyr)' | tr '\n' ' ')"
        everywhere="$everywhere $(where_is "$cookie") $(where_is "$protocol")"
    done <"$OUT/markers.txt"
    expect "no handle in a log of Caddy or ostyr-waf" test -z "${caddy_logs// /}"
    expect "no cookie and no subprotocol in any file" test -z "$(echo "$everywhere" | sed 's/none//g; s/ //g')"
    expect "what is typed is in no file" test "$(where_is "$typed")" = " none"
    expect "each upgrade got the status of its case" test "$(awk '{printf "%s=%s ", $1, $2}' "$OUT/markers.txt")" = \
        "served=101 refused=403 stopped=502 down=503 nowaf=500 detected=101 "
    read -r label _ handle _ < <(grep '^refused ' "$OUT/markers.txt")
    expect "CrowdSec keeps the handle of an upgrade that AppSec refuses" grep -q crowdsec <<<"$(where_is "$handle")"
}

status_of() {
    ws 60 "/terminal/ws?case=$1" status 2>&1 | grep -E 'status=|refused|result' | tr '\n' ' '
}

refused_after() {
    local start answer
    sleep "$1"
    start=$(date +%s)
    answer=$(status_of "off-$1")
    say "AppSec stopped for $1 s: refused after $(($(date +%s) - start)) s: $answer"
}

part_appsec() {
    local attempt start waiting=()
    timeout 60 python3 "$PY" sniff 7422 8 >"$OUT/sniff.txt" 2>&1 &
    local sniffer=$!
    sleep 1
    say "upgrade: $(status_of sniffed)"
    wait "$sniffer"
    cat "$OUT/sniff.txt"
    expect "the upgrade reaches AppSec with its whole URI" grep -q 'X-Crowdsec-Appsec-Uri: /terminal/ws?case=sniffed' "$OUT/sniff.txt"
    ws 200 "/terminal/ws?case=banned" watch 100 5 >"$OUT/ban-session.txt" 2>&1 &
    local client=$!
    sleep 3
    cscli decisions add --ip "$CLIENT_IP" --duration 10m >/dev/null 2>&1
    start=$(date +%s)
    for attempt in $(seq 1 45); do
        status_of after-ban | grep -q 'status=403' && break
        sleep 2
    done
    say "ban: a new upgrade is refused $(($(date +%s) - start)) s after the decision: $(status_of after-ban)"
    wait "$client"
    say "ban: the open session: $(grep -c 'ok=True' "$OUT/ban-session.txt") echoes, $(grep 'result age' "$OUT/ban-session.txt")"
    expect "a ban refuses new upgrades" grep -q 'status=403' <<<"$(status_of still-banned)"
    expect "the session opened before the ban lives on" still_alive "$OUT/ban-session.txt"
    cscli decisions delete --ip "$CLIENT_IP" >/dev/null 2>&1
    sleep 65
    say "ban lifted: $(status_of unbanned)"
    ws 200 "/terminal/ws?case=stopped" watch 110 5 >"$OUT/stopped-session.txt" 2>&1 &
    client=$!
    sleep 3
    systemctl stop crowdsec
    rm -f "$OUT"/off-*.txt
    for attempt in 0 10 35 65; do
        refused_after "$attempt" >"$OUT/off-$attempt.txt" &
        waiting+=($!)
    done
    wait "$client" "${waiting[@]}"
    cat "$OUT"/off-*.txt | tee "$OUT/off.txt"
    say "AppSec stopped: the open session: $(grep 'result age' "$OUT/stopped-session.txt")"
    expect "with AppSec stopped every new upgrade is refused 500 after about 30 s, at once and 65 s later" \
        test "$(grep -cE ' refused after (29|30|31|32) s: .*status=500' "$OUT/off.txt")" = 4
    expect "no upgrade passes while AppSec is stopped" test "$(grep -c 'status=101' "$OUT/off.txt")" = 0
    expect "the session opened before lives on with AppSec stopped" still_alive "$OUT/stopped-session.txt"
    systemctl start crowdsec
}

part_h2() {
    local answer alpn udp
    answer=$(inside curl -sv --http2 --noproxy '*' -m 10 --cacert "$WORK/ca.crt" --resolve "lab.example:9443:$SERVER_IP" \
        https://lab.example:9443/health 2>&1 |
        grep -E 'ALPN|^< HTTP|using HTTP' | tr -d '\r' | tr '\n' ' ')
    say "curl --http2: $answer"
    alpn=$(echo | inside timeout 10 openssl s_client -connect "$SERVER_IP:9443" -servername lab.example -alpn h2 2>&1 |
        grep -E 'ALPN|alert' | tr '\n' ' ')
    say "openssl -alpn h2 only: $alpn"
    udp=$(ss -lunH 'sport = :9443' | wc -l)
    say "udp listeners: $udp"
    expect "the server answers HTTP/1.1 to a client that asks for h2" grep -q '< HTTP/1.1 200' <<<"$answer"
    expect "a client that offers h2 alone gets no protocol" grep -q 'No ALPN negotiated' <<<"$alpn"
    expect "no UDP listener, so no HTTP/3" test "$udp" = 0
}

cap_upstream() {
    local seconds="${1:-600}" gateway
    routes=$(find /srv /opt /root /home -path '*secrets/waf/routes.yaml' 2>/dev/null | head -1)
    gateway=$(docker network inspect "$(docker network ls --format '{{.Name}}' | grep 'waf_status$')" --format '{{(index .IPAM.Config 0).Gateway}}')
    [[ -n "$routes" && -n "$gateway" ]] || { say "no shipped stack here (routes '$routes', gateway '$gateway')"; exit 1; }
    cp -p "$routes" "$OUT/routes.shipped"
    trap 'cp -p "$OUT/routes.shipped" "$routes"; say "shipped routes restored"' EXIT
    sed "s/\"statuspage:8081\"/\"$gateway:18004\"/" "$OUT/routes.shipped" >"$routes"
    say "route 9446 of $routes points at the stand-in $gateway:18004 for $seconds s"
    timeout "$seconds" python3 "$PY" upstream "$gateway:18004" "$OUT/upstream-cap.log" || say "stand-in ended"
}

part_cap() {
    WS_HOST="${WS_HOST:-ostyr.lab}" timeout 300 python3 "$PY" cap "${1:?cap:<server address>}" | tee "$OUT/cap.txt"
    expect "eight terminals are held and alive" grep -q 'result terminals_held=8 alive=8' "$OUT/cap.txt"
    expect "the ninth terminal is refused" grep -q 'terminal 9: refused' "$OUT/cap.txt"
    expect "pages served of six, from no terminal to eight: 6 6 6 5 4 3 2 1 0" test \
        "$(grep -o 'parallel_pages_served=[0-9]*' "$OUT/cap.txt" | cut -d= -f2 | tr '\n' ' ')" = "6 6 6 5 4 3 2 1 0 "
}

declare -A upstream_pid
caddy_wrapper=""
peak_kb=0
waf_wrapper=""
routes=""
case "${1:-}" in
cap-upstream | cap-upstream:*)
    seconds="${1#cap-upstream}"
    cap_upstream "${seconds#:}"
    ;;
cap:*) part_cap "${1#cap:}" ;;
*)
    trap finish EXIT
    trap 'exit 143' INT TERM
    setup
    long=()
    for wanted in "$@"; do
        name="${wanted%%:*}"
        value=""
        [[ "$wanted" == *:* ]] && value="${wanted#*:}"
        case "$name" in
        idle | busy | nopings)
            run_long "$name" "$value" &
            long+=("$name:$value:$!")
            ;;
        vanish)
            part_vanish "$value" >"$OUT/vanish.txt" 2>&1 &
            long+=("$name:$value:$!")
            ;;
        *)
            for one in "${long[@]}"; do
                wait "${one##*:}"
                judge_part "${one%%:*}" "$(cut -d: -f2 <<<"$one")"
            done
            long=()
            say "--- $name"
            "part_$name" "$value"
            ;;
        esac
    done
    for one in "${long[@]}"; do
        wait "${one##*:}"
        judge_part "${one%%:*}" "$(cut -d: -f2 <<<"$one")"
    done
    ;;
esac
if [[ "$failures" -ne 0 ]]; then
    say "$failures result(s) differ from the documented one"
    exit 1
fi
say "every result is the documented one"
