#!/bin/bash
# Run as root on the e2e-linux client VM, once the gateway relays the `orders` stream made with the numbers of nats-init.sh: POST /commands/av_scan with the real
# agent, gateway, NATS, ClickHouse and PostgreSQL (R02M14).
# Usage: NATS_PASSWORD=<admin password> live-scan.sh <phase>; the phases are the functions at the end, `setup` first, in the order of the case.
# /opt/scan holds ostyr-platform and ostyr-auth; the database scan_x is fresh; clamd is installed, its socket closed to all but its group by a drop-in.
# The caller stops NATS on the datastore VM before `nats-down` and starts it before `nats-back`.
set -uo pipefail
BIN=/opt/scan
WORK=/opt/scan/work
NATS=$(command -v nats || echo /usr/local/share/ostyr-lab/client/nats)
ORDERS_PASSWORD=$NATS_PASSWORD
U=http://127.0.0.1:21083
FILES=/srv/scan
PASSWORD='Lab-Admin-Pass-1'
USERPASS='Lab-User-Pass-123'
set -a
. /etc/ostyr-lab/datastore.env
set +a
umask 077
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [${3:0:1200}]"; failures=$((failures + 1)); fi; }
absent() { if [[ "$3" != *"$2"* ]]; then echo "PASS $1: no $2"; else echo "FAIL $1: unexpected [$2]"; failures=$((failures + 1)); fi; }
CH_URL="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT="$DATASTORE_CA"
sql() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d scan_x -c "$1"; }
ch() { curl -sS --fail-with-body --max-time 30 --cacert "$DATASTORE_CA" -K <(printf 'user = "%s:%s"\n' "$CLICKHOUSE_USER" "$CLICKHOUSE_PASSWORD") "$CH_URL/" --data-binary "$1"; }
N() { NATS_PASSWORD="$ORDERS_PASSWORD" "$NATS" --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca "$DATASTORE_CA" --user "$NATS_USER" "$@"; }
auth() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth.log" "$WORK/store.key" "$WORK/compromised.txt"; }
beat() { ch "INSERT INTO ostyr.events (tenant, \`@timestamp\`, \`event.dataset\`, \`package.name\`, \`package.version\`, \`agent.id\`) VALUES ('$2', now64(3), 'ostyr.agent.beat', 'ostyr-agent', '1.0.0', '$1')"; }
pub() { printf '302e020100300506032b657004220420%s' "$1" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
row() { sql "SELECT last || '/' || confirmed FROM agent_command_sequences WHERE tenant = 'lab' AND agent_id = '$1' AND class = 'sensitive'"; }
audited() { grep '"command\.' "$WORK/audit.log" | tail -n "${1:-1}"; }
stamp() { echo "--- $(date -u +%H:%M:%S) $*"; }

serve() {
    timeout 2h "$BIN/ostyr-platform" "$WORK/module.yaml" >>"$WORK/platform.log" 2>&1 &
    echo $! >"$WORK/pid"
    for _ in $(seq 1 240); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
    check serving 200 "$(curl -s -o /dev/null -w '%{http_code}' "$U/health")"
}
# token <user>: the held session, or a new one; a code serves once, so a refused login waits for the next
token() {
    local held="$WORK/token.$1" code body
    [[ -s "$held" && "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat "$held")" "$U/openapi.json")" == 200 ]] && cat "$held" && return
    for _ in 1 2 3; do
        if [[ "$1" == admin ]]; then
            code=$(auth <<<"totp $(cat "$WORK/totp")")
            body="{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"totp_code\":\"$code\"}"
        else
            body="{\"username\":\"$1\",\"password\":\"$USERPASS\"}"
        fi
        curl -s -X POST -H 'Content-Type: application/json' --data-binary "$body" "$U/auth/login" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' >"$held"
        [[ -s "$held" ]] && break
        sleep 31
    done
    cat "$held"
}
# post <user> <path> <body>: the status; the body is in $WORK/body
post() { curl -s -m 60 -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $(token "$1")" -H 'Content-Type: application/json' --data-binary "$3" "$U$2"; }
scan() { post admin /commands/av_scan "$(jq -n -c --arg agent "$1" --arg path "$2" '{agent: $agent, path: $path}')"; }
code() { jq -r '.error.code // empty' "$WORK/body"; }
kept() { cp "$WORK/body" "$WORK/order.$1"; }
# outcome <name>: the answer of the read route for the order kept under this name, waited for up to 90 s
outcome() {
    local path answer=
    path="/commands/av_scan/agent1/$(jq -r .sequence "$WORK/order.$1")/$(jq -r .issued_at "$WORK/order.$1")"
    for _ in $(seq 1 45); do
        answer=$(curl -s -H "Authorization: Bearer $(token admin)" "$U$path" | jq -r '.state + " " + (.reason // "-")')
        [[ "$answer" != outcome_unknown* ]] && break
        sleep 2
    done
    echo "$answer"
}
now_state() { curl -s -H "Authorization: Bearer $(token admin)" "$U/commands/av_scan/agent1/$(jq -r .sequence "$WORK/order.$1")/$(jq -r .issued_at "$WORK/order.$1")" | jq -r .state; }

setup() {
    mkdir -p "$WORK" && install -d -m 755 "$FILES" "$FILES/folder"
    echo 'plain text' >"$FILES/clean.txt"
    printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' >"$FILES/eicar.com"
    chmod 644 "$FILES"/*.*
    printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.password"
    printf '%s' "$ORDERS_PASSWORD" >"$WORK/nats.password"
    printf '%s' reader-password-lab >"$WORK/reader.password"
    ch "CREATE USER IF NOT EXISTS outcome_reader IDENTIFIED BY 'reader-password-lab'" >/dev/null
    ch "GRANT SELECT ON ostyr.events TO outcome_reader" >/dev/null
    local name from until entry
    for name in routine release scan; do openssl rand -hex 32 >"$WORK/$name.seed"; done
    from=$(($(date +%s) - 3600))
    until=$(($(date +%s) + 600000))
    entry='  - id: %s\n    class: %s\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: [%s]\n'
    {
        echo "keys:"
        printf "$entry" routine-1 routine "$(pub "$(cat "$WORK/routine.seed")")" "$from" "$until" "ping, collect_status"
        printf "$entry" release-1 sensitive "$(pub "$(cat "$WORK/release.seed")")" "$from" "$until" update
        printf "$entry" scan-1 sensitive "$(pub "$(cat "$WORK/scan.seed")")" "$from" "$until" av_scan
    } >"$WORK/keys.yaml"
    install -m 644 "$WORK/keys.yaml" /etc/ostyr/command-keys.yaml
    grep -q '^clamav:' /etc/ostyr/linux.yaml || printf 'clamav:\n  enabled: true\n  socket: /run/clamav/clamd.ctl\n  max_scan_bytes: 268435456\n  deadline_seconds: 300\n' >>/etc/ostyr/linux.yaml
    head -c 32 /dev/urandom >"$WORK/store.key"
    printf 'passwordpassword\n' >"$WORK/compromised.txt"
    local bootstrap session user role
    bootstrap=$(auth <<<"bootstrap admin $PASSWORD")
    awk '$1 == "secret" {print $2}' <<<"$bootstrap" >"$WORK/totp"
    coproc AP { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth.log" "$WORK/store.key" "$WORK/compromised.txt"; }
    echo "login admin $PASSWORD 127.0.0.1 $(auth <<<"totp $(cat "$WORK/totp")")" >&"${AP[1]}"
    read -r -t 30 -u "${AP[0]}" _ session
    for user in "rita responder" "alice analyst" "olga auditor" "rene reader"; do
        role=${user#* }
        echo "create $session ${user% *} $USERPASS $role" >&"${AP[1]}"
        read -r -t 30 -u "${AP[0]}" _
    done
    exec {AP[1]}>&-
    printf 'url: tls://%s:%s\ntls_first: true\nca_file: %s\nuser: %s\npassword_file: %s/nats.password\n' "$DATASTORE_DOMAIN" "$NATS_PORT" "$DATASTORE_CA" "$NATS_USER" "$WORK" >"$WORK/nats.yaml"
    printf 'host: %s\nport: %s\ndatabase: scan_x\nuser: %s\npassword_file: %s/pg.password\nca_file: %s\n' "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$POSTGRES_USER" "$WORK" "$DATASTORE_CA" >"$WORK/pg.yaml"
    printf 'url: %s\nuser: outcome_reader\npassword_file: %s/reader.password\nca_file: %s\ndatabase: ostyr\ntimeout_ms: 11000\n' "$CH_URL" "$WORK" "$DATASTORE_CA" >"$WORK/events.yaml"
    cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:21083"
settings:
  modules: "commands, events"
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  rate_max_requests: 100000
  events.settings_file: $WORK/events.yaml
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.release_seed_file: $WORK/release.seed
  commands.release_key_id: release-1
  commands.av_scan_seed_file: $WORK/scan.seed
  commands.av_scan_key_id: scan-1
EOT
    systemctl stop ostyr-linux-agent
    rm -f /var/lib/ostyr-agent/command-state
    systemctl start ostyr-linux-agent
    sleep 65
    check agent-active active "$(systemctl is-active ostyr-linux-agent)"
    stat -c '%U:%G %a %n' /run/clamav /run/clamav/clamd.ctl
    echo "a seed alone refuses the start by name"
    sed '/av_scan_key_id/d' "$WORK/module.yaml" >"$WORK/alone.yaml"
    contains seed-alone commands.av_scan_key_id "$(timeout 60 "$BIN/ostyr-platform" "$WORK/alone.yaml" 2>&1 | tail -n 2)"
    sed 's/"commands, events"/"commands"/; /release_/d' "$WORK/module.yaml" >"$WORK/alone.yaml"
    contains scan-without-events 'needs the events module' "$(timeout 60 "$BIN/ostyr-platform" "$WORK/alone.yaml" 2>&1 | tail -n 2)"
    serve
}

proof() {
    stamp "live proof 1: a clean file, then EICAR"
    check clean-201 201 "$(scan agent1 $FILES/clean.txt)"; kept clean; cat "$WORK/body"; echo
    check clean-outcome "success ok" "$(outcome clean)"
    check eicar-201 201 "$(scan agent1 $FILES/eicar.com)"; kept eicar
    check eicar-outcome "failure threat_found" "$(outcome eicar)"
    for _ in $(seq 1 30); do [[ -n "$(ch "SELECT 1 FROM ostyr.events WHERE \`event.dataset\` = 'ostyr.clamav' LIMIT 1")" ]] && break; sleep 2; done
    contains malware-event $FILES/eicar.com "$(ch "SELECT tenant, \`agent.id\`, \`event.dataset\`, \`event.action\`, toString(tuple(*)) FROM ostyr.events WHERE \`event.dataset\` = 'ostyr.clamav' FORMAT TSV")"
    ch "SELECT tenant, \`agent.id\`, \`event.dataset\`, \`event.action\`, count() FROM ostyr.events WHERE \`event.dataset\` = 'ostyr.clamav' GROUP BY 1, 2, 3, 4 FORMAT TSV"
    journalctl -u ostyr-linux-agent --no-pager -o cat --since -5min | grep 'av_scan settled' | tail -n 3 | cut -c1-250
    stamp "live proof 3: a folder"
    check folder-201 201 "$(scan agent1 $FILES/folder)"; kept folder
    check folder-outcome "failure directory_not_supported" "$(outcome folder)"
    stamp "live proof 4: the audit"
    audited 1
    contains audit-actor '"admin"' "$(audited 1)"
    contains audit-path "\"path\":\"$FILES/folder\"" "$(audited 1)"
    contains audit-sequence "\"sequence\":\"$(jq -r .sequence "$WORK/order.folder")\"" "$(audited 1)"
    absent no-path-in-the-log "$FILES" "$(cat "$WORK/platform.log")"
    absent no-seed-in-the-log "$(cat "$WORK/scan.seed")" "$(cat "$WORK/platform.log" "$WORK/audit.log")"
    stamp "who may not"
    for user in rita alice olga rene; do check "$user" "403 forbidden" "$(post $user /commands/av_scan "{\"agent\":\"agent1\",\"path\":\"$FILES/clean.txt\"}") $(code)"; done
    check no-session 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-binary "{\"agent\":\"agent1\",\"path\":\"/a\"}" "$U/commands/av_scan")"
    stamp "the same body twice"
    check again-1 201 "$(scan agent1 $FILES/clean.txt)"; kept a; check again-1-outcome "success ok" "$(outcome a)"
    check again-2 201 "$(scan agent1 $FILES/clean.txt)"; kept b; check again-2-outcome "success ok" "$(outcome b)"
    check two-numbers "$(($(jq .sequence "$WORK/order.a") + 1))" "$(jq .sequence "$WORK/order.b")"
}

busy() {
    stamp "live proof 2: clamd stopped by SIGSTOP during a scan"
    local clamd
    clamd=$(cat "$WORK/clamd.pid")
    kill -STOP "$clamd"
    ps -o stat=,etime=,cmd= -p "$clamd"
    check held-201 201 "$(scan agent1 $FILES/clean.txt)"; kept held
    sleep 5
    check second-201 201 "$(scan agent1 $FILES/eicar.com)"; kept second
    check second-outcome "failure scan_busy" "$(outcome second)"
    check held-still-unknown outcome_unknown "$(now_state held)"
    kill -CONT "$clamd"
    check held-outcome "success ok" "$(outcome held)"
    check after-201 201 "$(scan agent1 $FILES/clean.txt)"; kept after
    check after-outcome "success ok" "$(outcome after)"
}

# clamd as a program started here, so that a phase may stop it by its own number; the unit keeps the socket and starts again in the end
clamd-own() {
    mkdir -p "$WORK"
    systemctl stop clamav-daemon clamav-daemon.socket
    install -d -o clamav -m 755 /run/clamav
    timeout 2h /usr/sbin/clamd --foreground=true >"$WORK/clamd.log" 2>&1 &
    local guard=$!
    for _ in $(seq 1 60); do [[ -S /run/clamav/clamd.ctl ]] && break; sleep 1; done
    pgrep -P "$guard" >"$WORK/clamd.pid"
    check clamd-started 1 "$(wc -l <"$WORK/clamd.pid")"
    stat -c '%U:%G %a %n' /run/clamav /run/clamav/clamd.ctl
}

bad() {
    stamp "attack 1: hostile paths"
    local before path name status
    before=$(row agent1)
    while IFS=$'\t' read -r name path; do
        status=$(post admin /commands/av_scan "{\"agent\":\"agent1\",\"path\":\"$path\"}")
        check "$name" "400 invalid_payload" "$status $(code)"
    done <<'EOT'
dotdot	/srv/../etc/shadow
double-slash	/srv//a
u202e	/srv/a\u202egpj.exe
line-feed	/srv/a\nb
nul	/srv/a\u0000b
unc	\\\\server\\share\\a
device	\\\\.\\PhysicalDrive0
reserved	C:\\con
relative	srv/a
empty	
EOT
    check long-900 "201 " "$(scan agent1 "/$(printf 'a%.0s' $(seq 1 899))") $(code)"; kept long
    check long-900-outcome failure "$(outcome long | cut -d' ' -f1)"
    outcome long
    check long-1100 "413 payload_too_large" "$(scan agent1 "/$(printf 'a%.0s' $(seq 1 1099))") $(code)"
    path="C:$(printf '\\\\b%.0s' $(seq 1 300))"
    check separators-300-as-json "201 " "$(post admin /commands/av_scan "{\"agent\":\"agent1\",\"path\":\"$path\"}") $(code)"
    echo "characters $((2 + 600)), bytes of the body $(printf '%s' "{\"agent\":\"agent1\",\"path\":\"$path\"}" | wc -c)"
    path="C:$(printf '\\\\b%.0s' $(seq 1 340))"
    check separators-340-too-long "413 payload_too_large" "$(post admin /commands/av_scan "{\"agent\":\"agent1\",\"path\":\"$path\"}") $(code)"
    for body in '{"agent":"agent1","path":"/a","tenant":"b"}' '{"agent":"agent1","path":"/a","action":"ping"}' '{"agent":"agent1","path":"/a","request_id":"0"}'; do
        check "extra-field $body" "400 bad_request" "$(post admin /commands/av_scan "$body") $(code)"
    done
    check query "400 bad_request" "$(post admin '/commands/av_scan?tenant=b' '{"agent":"agent1","path":"/a"}') $(code)"
    check two-numbers-taken "$((${before%/*} + 2))" "$(row agent1 | cut -d/ -f1)"
    stamp "attack 2: another tenant's machine, an unknown one, an id with a dot"
    beat stranger other
    check other-tenant "409 machine_absent" "$(scan stranger /a) $(code)"
    check unknown "409 machine_absent" "$(scan nobody /a) $(code)"
    check dotted "400 invalid_agent" "$(scan agent1.x /a) $(code)"
    check wildcard "400 invalid_agent" "$(scan '*' /a) $(code)"
    check no-row "" "$(sql "SELECT agent_id FROM agent_command_sequences WHERE agent_id IN ('stranger', 'nobody', 'agent1.x', '*')")"
    N stream subjects orders 2>&1 | grep -a orders
}

# second <path> <body>: a post to the second platform, rd_serve, which takes the passkey proofs the lab has no key for; the status, the body in $WORK/body
second() { curl -s -m 60 -o "$WORK/body" -w '%{http_code}' -X POST -H "Authorization: Bearer $SECOND" -H 'Content-Type: application/json' --data-binary "$2" "http://127.0.0.1:21084$1"; }
# ready_update: an approved and proved update for the machine ghost, not sent yet; $UPDATE holds its body
ready_update() {
    local id sha sig
    cp "$WORK/accounts.json" "$WORK/accounts2.json"
    printf 'dual_approval_from: critical\n' >"$WORK/approval-policy.yaml"
    printf 'tenant: lab\nagents:\n  - agent_id: ghost\n    asset: web-1\n    criticality: low\n' >"$WORK/agents.yaml"
    sed 's/21083/21084/; s/accounts\.json/accounts2.json/; s/audit\.log/audit2.log/' "$WORK/module.yaml" >"$WORK/module2.yaml"
    printf '  commands.approval_policy_file: %s/approval-policy.yaml\n  commands.agent_map_file: %s/agents.yaml\n' "$WORK" "$WORK" >>"$WORK/module2.yaml"
    rm -f "$WORK/feed"
    mkfifo "$WORK/feed"
    exec {FEED}<>"$WORK/feed"
    timeout 20m "$BIN/rd_serve" "$WORK/module2.yaml" >"$WORK/platform2.log" 2>&1 <"$WORK/feed" &
    echo $! >"$WORK/pid2"
    for _ in $(seq 1 240); do curl -s -o /dev/null http://127.0.0.1:21084/health && break; sleep 0.5; done
    SECOND=
    for _ in 1 2 3; do
        SECOND=$(curl -s -X POST -H 'Content-Type: application/json' --data-binary "{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"totp_code\":\"$(auth <<<"totp $(cat "$WORK/totp")")\"}" http://127.0.0.1:21084/auth/login | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
        [[ -n "$SECOND" ]] && break
        sleep 31
    done
    sha=$(printf 'ab%.0s' $(seq 1 32))
    sig=$(printf 'cd%.0s' $(seq 1 64))
    UPDATE="{\"agent\":\"ghost\",\"version\":\"1.2.3\",\"sha256\":\"$sha\",\"size\":1000,\"release_signature\":\"$sig\"}"
    beat ghost lab
    check update-requested 201 "$(second /commands/update/requests "${UPDATE%\}},\"ticket\":\"CHG-9\"}")"
    id=$(sed -n 's/.*"request_id":"\([0-9a-f]*\)".*/\1/p' "$WORK/body")
    UPDATE="${UPDATE%\}},\"request_id\":\"$id\"}"
    sleep 6
    printf 'proof lab admin %s\n' "$id" >&"$FEED"
    for _ in $(seq 1 100); do grep -q "^seeded lab admin $id\$" "$WORK/platform2.log" && break; sleep 0.1; done
    check update-proved 1 "$(grep -c "^seeded lab admin $id\$" "$WORK/platform2.log")"
}

queue() {
    ready_update
    stamp "attack 3: 70 orders for a machine that is off, seen a moment ago"
    beat ghost lab
    beat other-1 lab
    local index words
    words=
    for index in $(seq 1 70); do words="$words $(scan ghost /srv/a)"; done
    echo "$words" | tr ' ' '\n' | sort | uniq -c
    check first-64-then-429 "64 6" "$(tr ' ' '\n' <<<"$words" | grep -c 201) $(tr ' ' '\n' <<<"$words" | grep -c 429)"
    check last-code agent_queue_full "$(code)"
    contains audited-as-failed '"command.publish_failed"' "$(audited 1)"
    contains audited-with-its-path '"path":"/srv/a"' "$(audited 1)"
    check stream-holds-64 64 "$(N stream subjects orders --json | jq -r '."orders.lab.ghost"')"
    echo "the same place for every sensitive or routine order of that machine: ping $(post alice /commands/ping '{"agent_id":"ghost"}') $(code)"
    check ping-refused-too agent_queue_full "$(code)"
    beat ghost lab
    check update-refused-too "429 agent_queue_full" "$(second /commands/update "$UPDATE") $(code)"
    grep '"command\.' "$WORK/audit2.log" | tail -n 1 | cut -c1-500
    kill -INT "$(pgrep -P "$(cat "$WORK/pid2")")"
    check another-machine 201 "$(scan other-1 /srv/a)"
    check the-real-machine 201 "$(scan agent1 $FILES/clean.txt)"; kept real
    check the-real-outcome "success ok" "$(outcome real)"
    stamp "forty orders for one machine at once"
    beat burst-1 lab
    local held running=()
    held=$(token admin)
    rm -f "$WORK"/burst.*
    for index in $(seq 1 40); do
        curl -s -m 60 -o "$WORK/burst.$index" -w '%{http_code}\n' -X POST -H "Authorization: Bearer $held" -H 'Content-Type: application/json' --data-binary '{"agent":"burst-1","path":"/srv/a"}' "$U/commands/av_scan" >"$WORK/burst.status.$index" &
        running+=($!)
    done
    echo "the events page meanwhile: $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $held" "$U/events/search")"
    wait "${running[@]}"
    cat "$WORK"/burst.status.* | sort | uniq -c
    jq -r '.error.code // "ordered"' "$WORK"/burst.[0-9]* | sort | uniq -c
    check no-number-twice "$(cat "$WORK"/burst.status.* | grep -c 201)" "$(jq -r '.sequence // empty' "$WORK"/burst.[0-9]* | sort -u | wc -l)"
    check still-up 200 "$(curl -s -o /dev/null -w '%{http_code}' "$U/health")"
    sleep 1
    check next-ping 201 "$(post alice /commands/ping '{"agent_id":"agent1"}')"
}

keyless() {
    stamp "attack 4: the machine does not list the scan key"
    python3 -I - <<'EOT'
text = open("/opt/scan/work/keys.yaml").read()
with open("/opt/scan/work/keyless.yaml", "w") as out:
    out.write(text.split("  - id: scan-1")[0])
EOT
    install -m 644 "$WORK/keyless.yaml" /etc/ostyr/command-keys.yaml
    sleep 5
    check keyless-201 201 "$(scan agent1 $FILES/eicar.com)"; kept keyless
    sleep 8
    journalctl -u ostyr-linux-agent --no-pager -o cat --since -20s | grep -i 'refused' | tail -n 2 | cut -c1-250
    contains the-agent-says-why 'unknown signing key' "$(journalctl -u ostyr-linux-agent --no-pager -o cat --since -20s | grep -i refused)"
    check keyless-no-outcome outcome_unknown "$(now_state keyless)"
    check ping-goes-on 201 "$(post alice /commands/ping '{"agent_id":"agent1"}')"
    sleep 5
    contains ping-settled 'kind="ping"' "$(journalctl -u ostyr-linux-agent --no-pager -o cat --since -12s)"
    install -m 644 "$WORK/keys.yaml" /etc/ostyr/command-keys.yaml
    sleep 40
    check back-201 201 "$(scan agent1 $FILES/clean.txt)"; kept back
    check back-outcome "success ok" "$(outcome back)"
}

seed() {
    stamp "attack 5: the seed of the updates in the place of the scan seed"
    local pid reloads
    pid=$(pgrep -P "$(cat "$WORK/pid")")
    cp "$WORK/scan.seed" "$WORK/scan.kept"
    cat "$WORK/release.seed" >"$WORK/scan.seed"
    reloads=$(grep -c '"config.reload"' "$WORK/audit.log")
    kill -HUP "$pid"
    sleep 4
    grep '"config.reload"' "$WORK/audit.log" | tail -n +$((reloads + 1)) | grep av_scan | cut -c1-700
    contains refused-and-audited '"outcome":"denied"' "$(grep '"config.reload"' "$WORK/audit.log" | tail -n +$((reloads + 1)) | grep av_scan | tail -n 1)"
    absent no-seed-text "$(cat "$WORK/release.seed")" "$(cat "$WORK/platform.log" "$WORK/audit.log")"
    check old-pair-201 201 "$(scan agent1 $FILES/clean.txt)"; kept old
    check old-pair-outcome "success ok" "$(outcome old)"
    cat "$WORK/scan.kept" >"$WORK/scan.seed"
    kill -HUP "$pid"
    sleep 2
}

absent-machine() {
    stamp "a machine that is off"
    local before
    before=$(row agent1)
    systemctl stop ostyr-linux-agent
    sleep 135
    check off "409 machine_absent" "$(scan agent1 $FILES/clean.txt) $(code)"
    check no-number "$before" "$(row agent1)"
    audited 1 | cut -c1-600
    contains off-audited '"reason":"machine_absent"' "$(audited 1)"
    check ping-still-leaves 201 "$(post alice /commands/ping '{"agent_id":"agent1"}')"
    systemctl start ostyr-linux-agent
    sleep 50
    check on-again 201 "$(scan agent1 $FILES/clean.txt)"; kept on
    check on-again-outcome "success ok" "$(outcome on)"
}

nats-down() {
    stamp "attack 6: NATS stopped"
    beat agent1 lab
    local status
    status=$(scan agent1 $FILES/clean.txt)
    echo "$status $(code)"
    contains unavailable "$status $(code)" "503 orders_unavailable 504 orders_timeout"
    audited 1 | cut -c1-700
    contains audited 'command.publish_' "$(audited 1)"
    contains audited-path "\"path\":\"$FILES/clean.txt\"" "$(audited 1)"
}
nats-back() {
    sleep 40
    check back-201 201 "$(scan agent1 $FILES/clean.txt)"; kept nats
    check back-outcome "success ok" "$(outcome nats)"
}

end() {
    kill -CONT "$(cat "$WORK/clamd.pid")" 2>/dev/null
    kill -INT "$(pgrep -P "$(cat "$WORK/pid")")"
    timeout 60 tail --pid="$(cat "$WORK/pid")" -f /dev/null
    grep -c '"level":"ERROR"' "$WORK/platform.log"
    grep '"level":"\(ERROR\|WARN\)"' "$WORK/platform.log" | sed 's/"timestamp":"[^"]*",//' | sort | uniq -c | sort -rn | cut -c1-260 | head -n 12
}

phase=${1:?usage: live-scan.sh <phase>}
case "$phase" in
setup | serve | clamd-own | proof | busy | bad | queue | keyless | seed | absent-machine | nats-down | nats-back | end) "$phase" ;;
*) echo "unknown phase $phase" && exit 2 ;;
esac
echo "=== $phase: failures $failures"
exit "$((failures > 0))"
