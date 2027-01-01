#!/bin/bash
# Run as root on the e2e-linux client VM, never on the host: the two sweeps of the terminals (R04T8C3B) in the platform as its binary runs it.
# Usage: SERVER=rd_serve AGENTS=2 live-terminal-sweeps.sh <directory> <part>...; the directory is the one of live-terminal-record.sh; `start` comes first.
source "$1/live-terminal.sh" "$1"
shift
VOLUME=/srv/terminal-volume.img
MAPPED=sweeps
DAY=86400
TURN=300

# The recordings directory on its own volume, through the device mapper, so that it can be frozen.
volume_on() {
    findmnt -n "$REC" >/dev/null && return
    if [[ ! -e /dev/mapper/$MAPPED ]]; then
        [[ -f "$VOLUME" ]] || { truncate -s 2G "$VOLUME"; mkfs.ext4 -q "$VOLUME"; }
        dmsetup create "$MAPPED" --table "0 4194304 linear $(losetup --find --show "$VOLUME") 0"
    fi
    mount "/dev/mapper/$MAPPED" "$REC"
    chmod 700 "$REC"
}
volume_off() { umount "$REC"; chmod 700 "$REC"; }

app_lines() { grep -a "$1" "$WORK/app.log" | cut -c1-"${2:-260}"; }
count_audit() { grep -a "\"action\":\"$1\"" "$WORK/audit.log" 2>/dev/null | grep -a -c "$2"; }
open_count() { sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'lab' AND closed_at IS NULL"; }
id_of() { printf '%032x' "$1"; }

# Rows closed $4 days ago with a file each, from number $1 to $2, of tenant $3.
plant_closed() {
    local at=$(($(date +%s) - $4 * DAY)) number
    sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_file_bytes)
        SELECT '$3', lpad(to_hex(n), 32, '0'), 'alice', 'host-9', 'INC-9', $at - 60, $at, 'user_close', 4096 FROM generate_series($1, $2) n"
    for number in $(seq "$1" "$2"); do printf 'old recording %s\n' "$number" >"$REC/$(id_of "$number").rec"; touch -d "@$at" "$REC/$(id_of "$number").rec"; done
}

# Rows left open $4 days ago, never signed, of tenant $3.
plant_open() {
    sql "INSERT INTO remote_shell_sessions (tenant, session_id, requester, asset, ticket, opened_at)
        SELECT '$3', lpad(to_hex(n), 32, '0'), 'alice', 'host-9', 'INC-9', $(($(date +%s) - $4 * DAY)) FROM generate_series($1, $2) n"
}

files_between() { local number n=0; for number in $(seq "$1" "$2"); do [[ -e "$REC/$(id_of "$number").rec" ]] && n=$((n + 1)); done; echo "$n"; }
marked() { sql "SELECT count(*) FROM remote_shell_sessions WHERE recording_deleted_at IS NOT NULL AND session_id BETWEEN '$(id_of "$1")' AND '$(id_of "$2")'"; }
closed_as() { sql "SELECT coalesce(close_reason, 'open'), count(*) FROM remote_shell_sessions WHERE tenant = '$3' AND session_id BETWEEN '$(id_of "$1")' AND '$(id_of "$2")' GROUP BY 1" | tr '\n' ' '; }

# Waits at most $2 seconds for a query to answer $3.
until_sql() { local n; for n in $(seq 1 "$2"); do [[ "$(sql "$1")" == "$3" ]] && break; sleep 1; done; echo "after $n s: $(sql "$1")"; }
serve() { volume_on; part_serve; SERVED=$(date +%s); }

part_mounted() { part_stop; serve; findmnt -n -o SOURCE,FSTYPE "$REC"; }

# Two terminals open, the platform killed: their rows wait for their deadline, then one turn closes them.
part_killed() {
    local one two
    policy_of 300 60
    open_ticket; one=$ID; play "$one" slow-typing >/dev/null &
    ASKER=carol MACHINE=host-2
    open_ticket; two=$ID; play "$two" slow-typing >/dev/null &
    ASKER=alice MACHINE=host-1
    sleep 6
    echo "live: $(shells), rows open $(open_count)"
    kill -9 "$(server_pid)"; sleep 1
    serve; sleep 5
    echo "5 s after the restart: rows open $(open_count), shell.close $(count_audit shell.close abandoned)"
    until_sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'lab' AND closed_at IS NULL" 700 0
    echo "$(($(date +%s) - SERVED)) s after the restart"
    for ID in "$one" "$two"; do echo "row $(row "$ID")"; echo "file $(verify "$ID" | head -c 200)"; audit_of "$ID"; done
    shells
    policy_of 300 3600
}

# The stream takes the order and never confirms it: nobody closes the row before the sweep.
part_unconfirmed() {
    policy_of 300 60
    nats_cli stream rm orders -f >/dev/null 2>&1
    nats_cli stream add orders --subjects 'orders.>' --storage file --retention limits --discard new --max-msgs-per-subject 100 --max-age=330s --allow-direct --replicas 1 --no-ack --defaults >/dev/null 2>&1
    approve_session
    echo "open answered $(http POST /remote-shell/sessions "$(token_of alice)" "{\"request_id\":\"$ID\"}") $(cat "$WORK/body")"
    local opened; opened=$(date +%s)
    echo "row just after: $(row "$ID")"
    nats_cli stream rm orders -f >/dev/null 2>&1
    nats_cli stream add orders --subjects 'orders.>' --storage file --retention limits --discard new --max-msgs-per-subject 100 --max-age=330s --allow-direct --replicas 1 --defaults >/dev/null 2>&1
    until_sql "SELECT count(*) FROM remote_shell_sessions WHERE closed_at IS NULL AND session_id = '$ID'" 700 0
    echo "closed $(($(date +%s) - opened)) s after the order: $(row "$ID")"; audit_of "$ID"
    policy_of 300 3600
}

# Without its volume nothing is touched, however many turns; with it, the same rows are swept at once.
part_without() {
    part_stop; volume_on
    plant_open 4096 4098 lab 2; plant_closed 4112 4113 lab 91
    volume_off; part_serve; sleep "${WITHOUT_SECONDS:-330}"
    echo "without the volume: open rows [$(closed_as 4096 4098 lab)], marked $(marked 4112 4113)"
    app_lines 'terminal_recordings_not_mounted\|terminal_stale'
    part_stop; serve; sleep 5
    echo "with it: rows [$(closed_as 4096 4098 lab)], marked $(marked 4112 4113), files left $(files_between 4112 4113)"
    app_lines 'terminal_recordings_not_mounted\|terminal_stale\|recording_sweep'
}

part_retention() {
    part_stop; volume_on
    plant_closed 8192 8192 lab 91; plant_closed 8193 8193 lab 89
    serve; sleep 5
    echo "91 days: file $(files_between 8192 8192), marked $(marked 8192 8192); 89 days: file $(files_between 8193 8193), marked $(marked 8193 8193)"
    grep -a "$(id_of 8192)\|$(id_of 8193)" "$WORK/audit.log" | cut -c1-400
}

# Three turns with a live session: it types, no clock is touched.
part_living() {
    part_stop; serve
    open_ticket; PLAY_SECONDS=1000 KEYS=930 KEY_PAUSE=1 play "$ID" keys >/dev/null &
    sleep "${LIVING_SECONDS:-920}"
    echo "$(($(date +%s) - SERVED)) s after the start: row [$(row "$ID")], open $(open_count), $(shells)"
    told "ended by its user"
}

# The clock jumps 13 hours just before a turn while a session lives: it ends by its own rule, never as abandoned. Then back.
part_clock() {
    part_stop; serve
    open_ticket; KEYS=400 KEY_PAUSE=1 play "$ID" keys >/dev/null &
    sleep $((TURN - 3 - $(date +%s) + SERVED))
    echo "row before: $(row "$ID" | cut -d'|' -f1), $(shells)"
    stop_the_clock_service
    step_clock $((13 * 3600))
    sleep 8
    echo "8 s after the jump, the turn is over: row [$(row "$ID" | cut -d'|' -f1)], abandoned $(count_audit shell.close "$ID.*abandoned")"
    told "clock forward"
    audit_of "$ID"
    restore_clock
    app_lines 'terminal_stale\|terminal_revoked\|terminal_retention'
}

# A thousand rows left open and a thousand old recordings.
part_thousand() {
    part_stop; volume_on
    plant_open 65536 66535 lab 2; plant_closed 69632 70631 lab 91
    serve
    until_sql "SELECT count(*) FROM remote_shell_sessions WHERE tenant = 'lab' AND closed_at IS NULL" 240 0
    until_sql "SELECT count(*) >= 500 FROM remote_shell_sessions WHERE recording_deleted_at IS NOT NULL AND session_id BETWEEN '$(id_of 69632)' AND '$(id_of 70631)'" 240 t
    sleep 3
    echo "first turn, $(($(date +%s) - SERVED)) s: abandoned records $(count_audit shell.close abandoned), files left $(files_between 69632 70631), marked $(marked 69632 70631)"
    part_stop; serve; sleep 30
    echo "second start: files left $(files_between 69632 70631), marked $(marked 69632 70631), abandoned records $(count_audit shell.close abandoned)"
    app_lines 'terminal_stale\|recording_sweep' 200 | tail -n 4
}

# An old recording replaced by a link to a file outside, a FIFO, a folder.
part_replaced() {
    part_stop; volume_on
    plant_closed 12288 12290 lab 91
    echo "not to be deleted" >/srv/outside.txt
    rm -f "$REC/$(id_of 12288).rec" "$REC/$(id_of 12289).rec" "$REC/$(id_of 12290).rec"
    ln -s /srv/outside.txt "$REC/$(id_of 12288).rec"; mkfifo "$REC/$(id_of 12289).rec"; mkdir "$REC/$(id_of 12290).rec"; echo inside >"$REC/$(id_of 12290).rec/kept"
    serve; sleep 5
    echo "outside: $(cat /srv/outside.txt); left: $(ls -la "$REC" | grep "0000300[012]")"
    echo "marked $(marked 12288 12290); inside the folder: $(cat "$REC/$(id_of 12290).rec/kept" 2>&1)"
    app_lines 'recording' 220 | tail -n 6
    rm -rf "$REC/$(id_of 12290).rec"
}

# Rows of another tenant, open and old: not one is touched.
part_tenant() {
    part_stop; volume_on
    plant_open 16384 16386 umbrella 2; plant_closed 16400 16401 umbrella 91; plant_open 16416 16416 lab 2
    serve; sleep 5
    echo "umbrella: open [$(closed_as 16384 16386 umbrella)], files left $(files_between 16400 16401), marked $(marked 16400 16401); lab [$(closed_as 16416 16416 lab)]"
}

# Seconds the first of 500 old files takes to go after the platform starts.
first_gone() { local n; for n in $(seq 1 400); do [[ "$(ls "$REC" | wc -l)" -lt "$1" ]] && break; sleep 0.05; done; }

part_stopsweep() {
    local before
    part_stop; volume_on
    plant_closed 20480 20979 lab 91
    before=$(ls "$REC" | wc -l)
    serve & first_gone "$before"; signal TERM; gone_within 100; wait
    echo "stopped inside the retention: files left $(files_between 20480 20979), marked $(marked 20480 20979)"
    sleep 1; serve; sleep 20
    echo "after a restart: files left $(files_between 20480 20979), marked $(marked 20480 20979), second records with the file absent $(grep -a -c '"entry":"absent"' "$WORK/audit.log")"
}

# The disk stops answering inside the retention for longer than a turn; then a stop is asked while it is frozen.
part_frozen() {
    local before
    part_stop; volume_on
    plant_closed 24576 25075 lab 91
    before=$(ls "$REC" | wc -l)
    serve & first_gone "$before"; dmsetup suspend --nolockfs "$MAPPED"; wait; SERVED=$(date +%s)
    sleep "${FROZEN_SECONDS:-640}"
    echo "frozen $(($(date +%s) - SERVED)) s: health $(curl -s -m 5 -o /dev/null -w '%{http_code}' "$U/health"), blocked threads $(ps -L -o stat= -p "$(server_pid)" | grep -c D)"
    app_lines 'terminal_sweep_stuck\|terminal_sweep_lost'
    signal TERM; ( sleep 20; dmsetup resume "$MAPPED" ) &
    gone_within 200
    serve; sleep 20
    echo "after the disk is back and a restart: files left $(files_between 24576 25075), marked $(marked 24576 25075)"
}

# PostgreSQL out of reach inside a turn: refused, then silent. A row is never deleted, so each round has its own numbers.
part_database() {
    local round=0 block before began open old
    for block in "REJECT --reject-with tcp-reset" DROP; do
        round=$((round + 1)); open=$((round * 262144)); old=$((open + 4096))
        part_stop; volume_on
        plant_open $open $((open + 99)) lab 2; plant_closed $old $((old + 499)) lab 91
        before=$(ls "$REC" | wc -l)
        serve & first_gone "$before"
        iptables -I OUTPUT -p tcp --dport "$POSTGRES_PORT" -j $block; began=$(date +%s); wait
        sleep "${OUTAGE_SECONDS:-60}"
        echo "$block for $(($(date +%s) - began)) s: health $(curl -s -m 5 -o /dev/null -w '%{http_code}' "$U/health"), files left $(files_between $old $((old + 499)))"
        iptables -D OUTPUT -p tcp --dport "$POSTGRES_PORT" -j $block
        app_lines 'terminal_stale\|recording_sweep\|terminal_retention\|terminal_sweep' 240 | tail -n 5
        echo "errors a row: $(grep -a -c 'recording_delete_failed\|stale_close_failed\|retention' "$WORK/app.log"), marked $(marked $old $((old + 499))), open [$(closed_as $open $((open + 99)) lab)]"
        part_stop; serve; sleep 20
        echo "after: files left $(files_between $old $((old + 499))), marked $(marked $old $((old + 499))), open [$(closed_as $open $((open + 99)) lab)]"
    done
}

# What the backup does: the process is frozen inside the retention, then wakes.
part_paused() {
    local before
    part_stop; volume_on
    plant_closed 36864 37363 lab 91
    before=$(ls "$REC" | wc -l)
    serve & first_gone "$before"
    mkdir -p /sys/fs/cgroup/paused; server_pid >/sys/fs/cgroup/paused/cgroup.procs
    echo 1 >/sys/fs/cgroup/paused/cgroup.freeze; sleep 1
    echo "paused: files left $(files_between 36864 37363), marked $(marked 36864 37363)"
    sleep "${PAUSE:-60}"
    echo "still: files left $(files_between 36864 37363)"
    echo 0 >/sys/fs/cgroup/paused/cgroup.freeze; wait; sleep 20
    echo "awake: files left $(files_between 36864 37363), marked $(marked 36864 37363), servers $(server_pid | wc -w)"
    app_lines 'recording_sweep\|terminal_sweep' 240 | tail -n 3
}

for part in "$@"; do
    echo "== $part $(date +%H:%M:%S)"
    "part_$part"
done
