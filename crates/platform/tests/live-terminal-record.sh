#!/bin/bash
# Run as root on the e2e-linux client VM, never on the host: a real shell of the lab agent recorded by the platform end (R04T8B5b).
# Usage: live-terminal-record.sh <directory> <part>...; the directory holds terminal_record_probe, shell_record, rshell_request, ostyr-auth,
# live-terminal-record.py, nats.pass (the admin user), agent-ca.pem and shell.seed; the database shellrec exists, owned by the lab user. Part `start` comes first and leaves the server running for the others.
set -uo pipefail
BIN=$1
shift
WORK=$BIN/run
REC=/srv/terminal-recordings
DATABASE=shellrec
PASS="lab-quartz-harbor-77-ok"
PORT=18090
SERVER=${SERVER:-terminal_record_probe}
ASKER=alice
MACHINE=host-1
U=http://127.0.0.1:$PORT
PARTITION=/srv/terminal-recordings.img
set -a
source <(cat /etc/ostyr-lab/datastore.env)
set +a
umask 077
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
sql() { psql -X -q -tA -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" -c "$1"; }
nats_cli() { nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca /etc/ostyr-lab/ca.pem --user admin --password "$(cat "$BIN/nats.pass")" "$@"; }
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json"; }
seed() { openssl rand -hex 32; }
pub() { printf '302e020100300506032b657004220420%s' "$(cat "$1")" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
token_of() { curl -s -X POST "$U/auth/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$PASS\"}" | jq -r '.token // empty'; }
http() { curl -s -o "$WORK/body" -w '%{http_code}' -X "$1" -H "authorization: Bearer $3" -H 'content-type: application/json' ${4:+--data-binary "$4"} "$U$2"; }
order() { printf '%s\n' "$1" >"$WORK/orders.fifo"; }
seen() { for _ in $(seq 1 "$2"); do grep -q "$1" "$WORK/err.log" && break; sleep 0.25; done; grep "$1" "$WORK/err.log" || echo "not seen: $1"; }
play() { timeout "${PLAY_SECONDS:-900}" python3 "$BIN/live-terminal-record.py" "$PORT" "$(token_of "$ASKER")" "$@"; }
shells() { echo "agent processes of ostyr-shell: $(ps -u ostyr-shell --no-headers -o args 2>/dev/null | grep -vc defunct)"; }
row() { sql "SELECT close_reason, closed_at - opened_at AS seconds, recording_frames, recording_bytes, recording_file_bytes, encode(recording_hash, 'hex') FROM remote_shell_sessions WHERE session_id = '$1'"; }
verify() { "$BIN/shell_record" verify "$REC/$(ls "$REC" | grep "$1")" 2>&1 | cut -c1-300 | head -3; }

# One approved request of $ASKER, ready to open; its id is in $ID and the answer to its approval in $APPROVED.
approve_session() {
    local created
    created=$("$BIN/rshell_request" "$WORK/pg.yaml" lab create "$ASKER" shell "$MACHINE" INC-7 "$(date +%s)")
    ID=$(grep -o '[0-9a-f]\{32\}' <<<"$created" | head -1)
    APPROVED=$(http POST "/access-requests/shell/$ID/approve" "$(token_of bob)" '')
    sleep "${PROOF_WAIT:-0}"
    order "proof lab $ASKER $ID"
    seen "seeded lab $ASKER $ID" 40 >/dev/null
}

# One approved and opened session of $ASKER. Nothing redeems a ticket here, and a user has two at most for 30 s: a 429 is tried again.
open_session() {
    local status answer=429
    approve_session
    for _ in $(seq 1 6); do
        [[ "$answer" == 429 ]] && { answer=$(http POST /remote-shell/sessions "$(token_of "$ASKER")" "{\"request_id\":\"$ID\"}"); [[ "$answer" == 429 ]] && sleep 7; }
    done
    status="$APPROVED $answer"
    [[ "$status" == "200 201" ]] || echo "open $ID: approve and open answered $status $(cat "$WORK/body")"
}

# What is left of session $ID: the server's own words, the row, the file against it, the agent.
report() {
    seen "recorded $ID" "${1:-120}"
    seen "pump $ID" 80
    echo "row: $(row "$ID")"
    echo "file: $(verify "$ID")"
    sleep 1
    shells
}

part_start() {
    [[ -s "$WORK/pid" ]] && part_stop
    rm -rf "$WORK"
    mkdir -p "$WORK"
    umount "$REC" 2>/dev/null
    mkdir -p "$REC"
    chmod 700 "$REC"
    chown root:root "$REC"
    sql "DROP SCHEMA public CASCADE" 2>/dev/null
    sql "CREATE SCHEMA public"
    nats_cli stream rm orders -f >/dev/null 2>&1
    nats_cli stream add orders --subjects 'orders.>' --storage file --retention limits --discard new --max-msgs-per-subject 100 --max-age=330s --allow-direct --replicas 1 --defaults >"$WORK/stream.log" 2>&1
    echo "stream created: $?"
    printf 'passwordpassword\n' >"$WORK/compromised.txt"
    head -c 32 /dev/urandom >"$WORK/store.key"
    echo '[{"name":"shell-requester","permissions":["remote_shell.open"]},{"name":"shell-approver","permissions":["remote_shell.approve"]}]' >"$WORK/roles.json"
    printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
    local secret code login token user number
    secret=$(tool <<<"bootstrap admin $PASS" | awk '$1 == "secret" {print $2}')
    code=$(tool <<<"totp $secret")
    coproc AUTH { tool; }
    printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code" >&"${AUTH[1]}"
    read -r -u "${AUTH[0]}" login
    token="${login##* }"
    for user in alice carol dave erin eve; do printf 'create %s %s %s shell-requester\n' "$token" "$user" "$PASS" >&"${AUTH[1]}"; done
    printf 'create %s bob %s shell-approver\n' "$token" "$PASS" >&"${AUTH[1]}"
    for _ in 1 2 3 4 5 6; do read -r -u "${AUTH[0]}" login && echo "${login:0:60}"; done
    kill "$AUTH_PID"
    seed >"$WORK/routine.seed"
    cat >"$WORK/keys.yaml" <<EOT
keys:
  - id: routine-1
    class: routine
    public_key: $(pub "$WORK/routine.seed")
    not_before: 0
    not_after: 4000000000
    actions: [ping, collect_status]
  - id: shell-1
    class: sensitive
    public_key: $(pub "$BIN/shell.seed")
    not_before: 0
    not_after: 4000000000
    actions: [open_shell]
EOT
    printf 'host: %s\nport: %s\ndatabase: %s\nuser: %s\npassword_file: %s\nca_file: /etc/ostyr-lab/ca.pem\n' \
        "$DATASTORE_DOMAIN" "$POSTGRES_PORT" "$DATABASE" "$POSTGRES_USER" "$WORK/pg.pass" >"$WORK/pg.yaml"
    printf '%s' "$POSTGRES_PASSWORD" >"$WORK/pg.pass"
    printf 'url: nats://%s:%s\ntls_first: true\nca_file: /etc/ostyr-lab/ca.pem\nuser: admin\npassword_file: %s\nconnect_timeout_ms: 5000\npublish_timeout_ms: 5000\n' \
        "$DATASTORE_DOMAIN" "$NATS_PORT" "$BIN/nats.pass" >"$WORK/nats.yaml"
    { printf 'tenant: lab\nagents:\n'; for number in $(seq 1 "${AGENTS:-1}"); do printf '  - agent_id: agent%s\n    asset: host-%s\n' "$number" "$number"; done; } >"$WORK/agents.yaml"
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 300\n' >"$WORK/policy.yaml"
    printf 'revoked_serials: []\n' >"$WORK/revoked.yaml"
    chmod 600 "$BIN/shell.seed" "$BIN/nats.pass"
    cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:$PORT"
settings:
  modules: "remote_shell, commands"
  log_level: debug
  pg_settings: $WORK/pg.yaml
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  rate_max_requests: 100000
  commands.nats_file: $WORK/nats.yaml
  commands.keys_file: $WORK/keys.yaml
  commands.routine_seed_file: $WORK/routine.seed
  commands.key_id: routine-1
  commands.shell_seed_file: $BIN/shell.seed
  commands.shell_key_id: shell-1
  remote_shell.agents_file: $WORK/agents.yaml
  remote_shell.policy_file: $WORK/policy.yaml
  remote_shell.agent_ca_file: $BIN/agent-ca.pem
  remote_shell.revocation_file: $WORK/revoked.yaml
  remote_shell.recordings_dir: $REC
EOT
    part_serve
    SPENT=$(awk '{print $4}' /var/lib/ostyr-agent/command-state)
    sql "INSERT INTO agent_command_sequences (tenant, agent_id, class, last, confirmed) VALUES ('lab', 'agent1', 'sensitive', ${SPENT:-0}, ${SPENT:-0})"
    for number in $(seq 2 "${AGENTS:-1}"); do
        SPENT=$(awk '{print $4}' "/var/lib/ostyr-agent-$number/command-state")
        sql "INSERT INTO agent_command_sequences (tenant, agent_id, class, last, confirmed) VALUES ('lab', 'agent$number', 'sensitive', ${SPENT:-0}, ${SPENT:-0})"
    done
}

part_serve() {
    [[ -s "$WORK/pid" && -n "$(server_pid)" ]] && part_stop
    rm -f "$WORK/orders.fifo"
    mkfifo "$WORK/orders.fifo"
    : >"$WORK/err.log"
    setsid timeout 10800 "$BIN/$SERVER" "$WORK/module.yaml" <>"$WORK/orders.fifo" >>"$WORK/app.log" 2>>"$WORK/err.log" &
    echo $! >"$WORK/pid"
    for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
    echo "health $(curl -s -o /dev/null -w '%{http_code}' "$U/health") $(cat "$WORK/err.log" | head -3)"
}

server_pid() { ps -o pid= --ppid "$(cat "$WORK/pid")" | tr -d ' '; }

part_stop() {
    kill "$(server_pid)"
    for _ in $(seq 1 "${STOP_POLLS:-40}"); do [[ -z "$(server_pid)" ]] && break; sleep 0.25; done
    echo "servers left: $(ps -C "$SERVER" --no-headers | wc -l)"
}

# Back to the disk of the VM after an attack on a small one.
part_whole() {
    part_stop
    umount "$REC" 2>/dev/null
    part_serve
}

part_shell() {
    open_session
    play "$ID" shell
    report
}

part_idle() {
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 15\n' >"$WORK/policy.yaml"
    sleep 3
    open_session
    play "$ID" idle
    report
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 300\nmax_duration_seconds: 30\n' >"$WORK/policy.yaml"
    sleep 3
    open_session
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 300\n' >"$WORK/policy.yaml"
    sleep 3
    echo "the maximum is raised after the signature of 30 s"
    play "$ID" typing
    report
}

# The input of the recording of session $1: the setup line, then the paste of $2 bytes whose digest is printed.
recorded_digest() {
    python3 - "$REC/$(ls "$REC" | grep "$1")" "$2" <<'PYTHON'
import hashlib, struct, sys
data, place, typed = open(sys.argv[1], "rb").read(), 0, b""
while place + 4 <= len(data):
    size = struct.unpack("<I", data[place : place + 4])[0]
    body = data[place + 4 : place + 4 + size]
    if body[0] == 1 and body[49] == 0:
        typed += body[50:]
    place += 4 + size
start = typed.index(b"\n") + 1
paste = typed[start : start + int(sys.argv[2])]
print(f"sha256 recorded {hashlib.sha256(paste).hexdigest()} of {len(paste)} bytes")
PYTHON
}

part_paste() {
    for kind in ${PASTES:-large large large small small small}; do
        rm -f /home/ostyr-shell/paste.bin
        open_session
        SENT="$WORK/sent.bin" play "$ID" "paste-$kind"
        report
        echo "sha256 written  $(sha256sum /home/ostyr-shell/paste.bin 2>/dev/null | cut -d' ' -f1)"
        recorded_digest "$ID" "$(stat -c %s "$WORK/sent.bin")"
        verdict="not whole"
        cmp -s "$WORK/sent.bin" /home/ostyr-shell/paste.bin && verdict=whole
        echo "RESULT paste-$kind $verdict: the program received $(stat -c %s /home/ostyr-shell/paste.bin 2>/dev/null || echo 0) of $(stat -c %s "$WORK/sent.bin") bytes, row $(row "$ID" | cut -d'|' -f1)"
    done
}

# Any scenario of the client, in order: KINDS="keys echoing sleeping resizing leave-paste".
part_play() {
    for kind in ${KINDS:-keys echoing}; do
        open_session
        play "$ID" "$kind"
        report
        echo "RESULT $kind row $(row "$ID" | cut -d'|' -f1)"
    done
}

part_leave() {
    local step
    for step in at-join at-reserve at-header mid close; do
        open_session
        play "$ID" "leave-$step"
        echo "left: $step"
        report
    done
}

small_disk() {
    umount "$REC" 2>/dev/null
    dmsetup remove slowrec 2>/dev/null
    rm -f "$PARTITION"
    truncate -s 16M "$PARTITION"
    mkfs.ext4 -q "$PARTITION"
    if [[ "${1:-}" == mapped ]]; then
        LOOP=$(losetup --find --show "$PARTITION")
        dmsetup create slowrec --table "0 32768 linear $LOOP 0"
        mount /dev/mapper/slowrec "$REC"
    else
        mount -o loop,errors=remount-ro "$PARTITION" "$REC"
    fi
    chmod 700 "$REC"
}

other_disk() {
    part_stop
    [[ -n "${1:-}" ]] && small_disk "$1"
    part_serve
}

part_full() {
    other_disk plain
    open_session
    play "$ID" flood-output &
    local player=$!
    sleep 3
    echo "free while the session writes: $(df --output=avail "$REC" | tail -1) KiB"
    wait "$player"
    report
    echo "a second session on the full disk"
    open_session
    play "$ID" shell | tail -2
    report
}

part_readonly() {
    other_disk plain
    open_session
    play "$ID" slow-typing &
    local player=$!
    sleep 6
    echo 1 >"/sys/fs/ext4/$(basename "$(findmnt -n -o SOURCE "$REC")")/trigger_fs_error"
    echo "mounted $(findmnt -n -o OPTIONS "$REC" | cut -c1-20), a write answers: $(touch "$REC/probe" 2>&1)"
    wait "$player"
    report
    echo "a second session on the read-only disk"
    open_session
    play "$ID" shell | tail -2
    report
}

part_removed() {
    part_whole
    open_session
    play "$ID" slow-typing &
    local player=$!
    sleep 6
    rm -rf "$REC"
    echo "the directory is gone while the session runs"
    wait "$player"
    report
    echo "a second session without a directory"
    open_session
    play "$ID" shell | tail -2
    report
    mkdir -p "$REC"
    chmod 700 "$REC"
}

part_frozen() {
    other_disk mapped
    open_session
    play "$ID" slow-typing &
    local player=$!
    sleep 6
    dmsetup suspend --nolockfs slowrec
    echo "disk frozen at $(date +%T)"
    seen "pump $ID" 200
    echo "the client was told at $(date +%T)"
    shells
    echo "health $(curl -s -m 5 -o /dev/null -w '%{http_code} in %{time_total}' "$U/health"), login $(token_of alice | wc -c)"
    seen "recorded $ID" 200
    echo "row while frozen: $(row "$ID")"
    dmsetup resume slowrec
    wait "$player"
    sleep 2
    echo "row after: $(row "$ID")"
}

# A row is evidence and is never deleted, so each load takes new ids, from FIRST on.
load_rows() { sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at) SELECT 'load' || (n / 8), lpad(to_hex(n), 32, '0'), 'user' || n, 'host-1', 'INC-7', extract(epoch FROM now())::bigint FROM generate_series($FIRST, $FIRST + 63) n"; }
load_state() { sql "SELECT close_reason, count(*), count(recording_hash) FROM remote_shell_sessions WHERE tenant LIKE 'load%' AND opened_at > extract(epoch FROM now())::bigint - 300 GROUP BY 1"; }
memory() { grep -E 'VmRSS|VmHWM|Threads' "/proc/$(server_pid)/status" | tr '\n\t' '  '; }

part_database() {
    FIRST=$(($(date +%s) / 8 * 8))
    load_rows
    echo "memory before: $(memory)"
    order "load $FIRST 64"
    sleep 10
    echo "memory with 64: $(memory)"
    echo "ready for PostgreSQL to stop"
}

part_ending() {
    order stop
    sleep "${ENDING_SECONDS:-8}"
    echo "recorders returned while PostgreSQL is away: $(grep -c 'recorded 0000' "$WORK/err.log")"
}

part_ended() {
    for _ in $(seq 1 120); do [[ $(grep -c 'recorded 0000' "$WORK/err.log") -ge 64 ]] && break; sleep 0.5; done
    echo "recorders returned: $(grep -c 'recorded 0000' "$WORK/err.log")"
    grep 'recorded 0000' "$WORK/err.log" | sed 's/recorded [0-9a-f]* //; s/after.*//' | sort | uniq -c
    grep 'recorded 0000' "$WORK/err.log" | sed 's/.*after //' | sort -n | tail -1
    load_state
    echo "close_unrecorded in the audit: $(grep -c shell.close_unrecorded "$WORK/audit.log")"
}

part_hung() {
    other_disk mapped
    part_database
    open_session
    dmsetup suspend --nolockfs slowrec
    echo "disk frozen under 64 recorders: $(memory)"
    for _ in $(seq 1 5); do
        echo "health $(curl -s -m 5 -o /dev/null -w '%{http_code} in %{time_total}' "$U/health"), login $(token_of alice | wc -c), access requests from PostgreSQL $(http GET /access-requests/shell/pending "$(token_of bob)")"
        sleep 3
    done
    part_ended
    dmsetup resume slowrec
    sleep 3
    echo "after the disk came back: $(memory)"
}

# Empties the journal and the caches of the small disk: a file whose metadata is still in memory is created even on a frozen disk.
cold() {
    fsfreeze -f "$REC"
    fsfreeze -u "$REC"
    echo 3 >/proc/sys/vm/drop_caches
}

# The disk is frozen before the client joins; every answer but the last two lines is read before it comes back.
part_frozenopen() {
    rm -f /tmp/blind-ran
    other_disk mapped
    open_session
    cold
    dmsetup suspend --nolockfs slowrec
    play "$ID" typeblind &
    local player=$!
    sleep 12
    echo "12 s after a join on a frozen disk: row $(row "$ID"), $(shells), $(memory)"
    grep "$ID" "$WORK/err.log"
    wait "$player"
    echo "the client is gone: row $(row "$ID"), $(shells), typed bytes that ran: $(ls /tmp/blind-ran 2>/dev/null | wc -l)"
    grep -a "$ID" "$WORK/audit.log" | grep -a -o '"action":"shell.recording_refused".*' | cut -c1-200
    dmsetup resume slowrec
    sleep 3
    echo "after the disk came back: files of the session $(ls "$REC" | grep -c "$ID"), $(memory)"
    echo "row after: $(row "$ID")"
}

# Rows of the load whose first id is $FIRST, by their reason.
round_state() { sql "SELECT coalesce(close_reason, 'open'), count(*), count(recording_file_bytes) FROM remote_shell_sessions WHERE session_id BETWEEN lpad(to_hex($FIRST), 32, '0') AND lpad(to_hex($FIRST + 63), 32, '0') GROUP BY 1"; }

# Three loads of 64 on a frozen disk pass the 128 recorder slots only if each one gives its own back.
part_hungopen() {
    local round
    other_disk mapped
    for round in 1 2 3; do
        FIRST=$(($(date +%s) / 8 * 8 + round * 4096))
        load_rows
        cold
        dmsetup suspend --nolockfs slowrec
        order "load $FIRST 64"
        sleep 2
        echo "round $round, 64 recorders starting on a frozen disk: $(memory)"
        for _ in 1 2 3; do
            echo "health $(curl -s -m 5 -o /dev/null -w '%{http_code} in %{time_total}' "$U/health"), login $(token_of alice | wc -c), pending $(http GET /access-requests/shell/pending "$(token_of bob)")"
            sleep 3
        done
        echo "rows while frozen: $(round_state | tr '\n' ' '), $(memory)"
        dmsetup resume slowrec
        order stop
        sleep 4
        echo "after the disk came back: files $(ls "$REC" | grep -c "^0000"), $(memory)"
        grep 'recorded 0000' "$WORK/err.log" | sed 's/recorded [0-9a-f]* //; s/after.*//' | sort | uniq -c
        grep 'recorded 0000' "$WORK/err.log" | sed 's/.*after //' | sort -n | tail -1
    done
}

part_forged() {
    local subject kind
    for kind in ${FORGED:-end random large replay}; do
        open_session
        subject=shell.out.lab.agent1.$ID
        timeout 60 nats --server "tls://$DATASTORE_DOMAIN:$NATS_PORT" --tlsfirst --tlsca /etc/ostyr-lab/ca.pem --user admin --password "$(cat "$BIN/nats.pass")" sub "$subject" --count 4 --raw --dump "$WORK/dump-$kind" >/dev/null 2>&1 &
        play "$ID" slow-typing &
        local player=$!
        for _ in $(seq 1 80); do [[ -s "$WORK/dump-$kind/4.json" ]] && break; sleep 0.25; done
        echo "forged: $kind, $(shells)"
        case $kind in
            end) printf '\002' >"$WORK/forged" ;;
            random) { printf '\001'; head -c 60 /dev/urandom; } >"$WORK/forged" ;;
            large) { printf '\001'; head -c 200000 /dev/urandom; } >"$WORK/forged" ;;
            replay) jq -r .Data "$WORK/dump-$kind/2.json" | base64 -d >"$WORK/forged" ;;
        esac
        echo "sent $(stat -c %s "$WORK/forged") bytes, first $(head -c 2 "$WORK/forged" | xxd -p)"
        nats_cli pub "$subject" --force-stdin <"$WORK/forged" >/dev/null 2>&1
        wait "$player"
        report
        sleep 8
        echo "8 s later: $(shells)"
    done
}

# A session is joined once; one that nobody joins is closed as abandoned, and nobody joins it late.
part_joins() {
    open_session
    play "$ID" slow-typing | tail -3 &
    local player=$!
    sleep 6
    echo "a second client on the live session:"
    play "$ID" shell
    wait "$player"
    report
    echo "a client after the end:"
    play "$ID" shell
    open_session
    sleep 45
    echo "never joined: $(row "$ID")"
    play "$ID" shell
    shells
}

part_markers() {
    open_session
    play "$ID" markers
    report
    echo "typed marker and printed marker in the recording: $(grep -c -a typed-marker-7731 "$REC/$(ls "$REC" | grep "$ID")") $(grep -c -a printed-marker-7731 "$REC/$(ls "$REC" | grep "$ID")")"
    for file in app.log err.log audit.log; do echo "$file: $(grep -c 'marker-7731' "$WORK/$file") lines with a marker of $(wc -l <"$WORK/$file")"; done
    echo "log lines at debug: $(grep -c '"level":"DEBUG"' "$WORK/app.log")"
}

# Puts the wall clock back to where the uptime says it would be had nothing stepped it, then the time service.
uptime_seconds() { cut -d. -f1 /proc/uptime; }
stop_the_clock_service() {
    timedatectl set-ntp false
    BOOTED=$(($(date +%s) - $(uptime_seconds)))
    trap restore_clock EXIT
}
restore_clock() {
    date -s "@$((BOOTED + $(uptime_seconds)))" >/dev/null
    timedatectl set-ntp true
    trap - EXIT
    echo "clock restored: $(date -u +%T), time service $(timedatectl show -p NTP --value)"
}
step_clock() { date -s "@$(($(date +%s) + $1))" >/dev/null; }

waiting_locks() { sql "SELECT count(*) FROM pg_locks WHERE relation = 'remote_shell_sessions'::regclass AND $1"; }
wait_locks() { for _ in $(seq 1 40); do [[ "$(waiting_locks "$1")" != 0 ]] && break; sleep 0.1; done; echo "$2: $(waiting_locks "$1")"; }

# Opens one session of alice whose time is read, then whose row waits on a lock while the wall clock moves by $1 seconds.
open_over_a_step() {
    local holder opener
    approve_session
    rm -f "$WORK/lock.fifo"
    mkfifo "$WORK/lock.fifo"
    psql -X -q -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DATABASE" <"$WORK/lock.fifo" >/dev/null &
    holder=$!
    exec 9>"$WORK/lock.fifo"
    echo 'BEGIN; LOCK TABLE remote_shell_sessions IN EXCLUSIVE MODE;' >&9
    wait_locks "mode = 'ExclusiveLock' AND granted" "locks held"
    curl -s -o "$WORK/opened" -w '%{http_code} after %{time_total} s' -X POST -H "authorization: Bearer $(token_of alice)" -H 'content-type: application/json' \
        --data-binary "{\"request_id\":\"$ID\"}" "$U/remote-shell/sessions" >"$WORK/opened.code" 9>&- &
    opener=$!
    wait_locks "NOT granted" "opens waiting on the lock"
    step_clock "$1"
    echo 'COMMIT;' >&9
    exec 9>&-
    wait "$holder" "$opener"
    echo "clock moved by $1 s; approve $APPROVED, open $(cat "$WORK/opened.code") $(grep -o '"code":"[a-z_]*"' "$WORK/opened")"
}
said() { grep "$ID\|terminal_row_close_failed" "$WORK/app.log" | grep -o '"level":"[A-Z]*"\|terminal_row[a-z_]*":"[^"]*"\|close_unrecorded[^,}]*' | tail -4 | tr '\n' ' '; }

# The wall clock steps back by STEP seconds between the open of a session and its bridge: nobody joins the first session, a client joins the second.
part_clockopen() {
    stop_the_clock_service
    : >"$WORK/app.log"
    open_over_a_step "-${STEP:-120}"
    sleep 50
    restore_clock
    echo "never joined: row [$(row "$ID")], log: $(said)"
    sleep 5
    stop_the_clock_service
    : >"$WORK/app.log"
    open_over_a_step "-${STEP:-120}"
    play "$ID" typing
    report
    restore_clock
    echo "joined: row [$(row "$ID")], log: $(said)"
}

# The wall clock steps an hour back, then an hour ahead, in the middle of a session of at most 30 s.
part_clock() {
    local hour player
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 300\nmax_duration_seconds: 30\n' >"$WORK/policy.yaml"
    sleep 3
    for hour in -3600 3600; do
        open_session
        play "$ID" typing &
        player=$!
        for _ in $(seq 1 100); do [[ "$(sql "SELECT count(claimed_at) FROM remote_shell_sessions WHERE session_id = '$ID'")" == 1 ]] && break; sleep 0.2; done
        sleep 4
        stop_the_clock_service
        step_clock "$hour"
        echo "clock moved by $hour s"
        wait "$player"
        report
        restore_clock
        echo "after the step: row [$(row "$ID")]"
    done
    printf 'dual_approval_from: critical\nidle_timeout_seconds: 300\n' >"$WORK/policy.yaml"
    sleep 3
}

for part in "$@"; do
    echo "=== $part"
    "part_$part"
done
