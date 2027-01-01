#!/bin/bash
# Run as root on the e2e-linux client VM, never on the host: a real shell of the lab agent through GET /terminal/ws, with its ticket (R04T8B6b).
# The parts of the stop (`stopping`, `chain`) need SERVER=rd_serve, which runs the platform as its binary does; PID_ONE=1 makes it process 1, as in a container.
# Usage: live-terminal.sh <directory> <part>...; the directory is the one of live-terminal-record.sh, whose part `start` this script uses; `start` comes first and `stop` last.
source "$1/live-terminal-record.sh" "$1"
shift

# One approved and opened session of alice; its id is in $ID and its ticket in $TICKET.
open_ticket() {
    open_session
    TICKET=$(jq -r '.attach_ticket // empty' "$WORK/body")
    export TICKET
    [[ ${#TICKET} == 43 ]] || echo "no ticket for $ID"
}

audit_of() { grep -a "$1" "$WORK/audit.log" | grep -a '"action":"shell\.\(attach\|close\)"' | jq -c '[.action, .outcome, .actor_id, .target, .parameters]' 2>/dev/null; }

closed_once() {
    for _ in $(seq 1 120); do audit_of "$ID" | grep -q shell.close && break; sleep 0.25; done
    echo "row: $(row "$ID")"
    echo "file: $(verify "$ID")"
    audit_of "$ID"
    shells
}

part_session() {
    open_ticket
    play "$ID" shell
    closed_once
    echo "the same ticket again:"
    play "$ID" shell
    echo "log lines with the ticket: $(cat "$WORK/app.log" "$WORK/err.log" "$WORK/audit.log" | grep -c -F "$TICKET")"
}

# rd_serve says on its standard output what the probe says on its error output, dates its proofs 5 s back, and may run in a process namespace of its own.
if [[ "$SERVER" == rd_serve ]]; then
    PROOF_WAIT=6
    STOP_POLLS=720
    seen() { for _ in $(seq 1 "$2"); do grep -a -q "$1" "$WORK/app.log" && break; sleep 0.25; done; grep -a "$1" "$WORK/app.log" || echo "not seen: $1"; }
    server_pid() { ps -C rd_serve -o pid= | tr -d ' '; }
    part_serve() {
        [[ -n "$(server_pid)" ]] && part_stop
        rm -f "$WORK/orders.fifo"
        mkfifo "$WORK/orders.fifo"
        : >"$WORK/app.log"
        : >"$WORK/err.log"
        setsid ${PID_ONE:+unshare --pid --fork --kill-child} "$BIN/rd_serve" "$WORK/module.yaml" <>"$WORK/orders.fifo" >>"$WORK/app.log" 2>>"$WORK/err.log" &
        echo $! >"$WORK/pid"
        for _ in $(seq 1 120); do curl -s -o /dev/null "$U/health" && break; sleep 0.5; done
        echo "health $(curl -s -o /dev/null -w '%{http_code}' "$U/health") $(head -3 "$WORK/err.log")"
    }
fi

# Seconds with a tenth since the signal, once the server is gone or after $1 seconds.
gone_within() {
    for _ in $(seq 1 $(($1 * 10))); do [[ -z "$(server_pid)" ]] && break; sleep 0.1; done
    echo "server left: $(server_pid | wc -w), $(($(date +%s%N) / 100000000 - STOPPED)) tenths of a second after the signal"
}
signal() { STOPPED=$(($(date +%s%N) / 100000000)); kill "-$1" "$(server_pid)"; }

what_is_left() {
    sleep "${SETTLE:-3}"
    for ID in "$@"; do
        echo "-- $ID row: $(row "$ID") file: $(verify "$ID")"
        audit_of "$ID" | cut -c1-260
    done
    shells
    grep -a 'platform_stopping\|terminal_drain\|terminals_stopped\|"level":"ERROR"\|left_open' "$WORK/app.log" | cut -c1-260 | tail -"${LINES_SHOWN:-12}"
}

# One session waits for its client, two are recorded, one of them in a flood of output; then the server gets a signal. A machine has one shell at a time: AGENTS=3.
part_stopping() {
    local waiting typing flooding
    open_ticket; typing=$ID
    play "$typing" slow-typing >"$WORK/typing.out" &
    ASKER=carol MACHINE=host-2
    open_ticket; flooding=$ID
    play "$flooding" flood-output >"$WORK/flooding.out" &
    ASKER=alice MACHINE=host-3
    open_ticket; waiting=$ID
    MACHINE=host-1
    sleep "${LIVE_SECONDS:-4}"
    echo "live: $(shells), rows open $(sql "SELECT count(*) FROM remote_shell_sessions WHERE closed_at IS NULL")"
    signal "${SIG:-TERM}"
    [[ -n "${AGAIN:-}" ]] && { sleep 0.3; kill "-$AGAIN" "$(server_pid)"; echo "a second signal: $AGAIN"; }
    gone_within "${LIMIT:-100}"
    what_is_left "$waiting" "$typing" "$flooding"
    tail -n 2 "$WORK/typing.out" "$WORK/flooding.out"
}

# The reason in the last frame of the file, beside the row and the audit.
file_reason() { tail -c 100 "$REC/$(ls "$REC" | grep "$1")" | grep -a -o '[a-z]*_[a-z]*' | tail -1; }
told() {
    for _ in $(seq 1 240); do audit_of "$ID" | grep -q shell.close && break; sleep 0.25; done
    echo "RESULT $1: row $(row "$ID" | cut -d'|' -f1,2), file $(file_reason "$ID") ($(verify "$ID" | cut -c1-20)), audit $(audit_of "$ID" | grep shell.close | grep -o '"reason":"[a-z_]*"\|"row":"[a-z]*"' | tr '\n' ' '), $(shells)"
}
policy_of() { printf 'dual_approval_from: critical\nidle_timeout_seconds: %s\nmax_duration_seconds: %s\n' "$1" "$2" >"$WORK/policy.yaml"; sleep 3; }

# Every end the client VM can make by itself; `gateway` and `nats` are restarted by the caller while the part `outside` runs.
part_chain() {
    local player
    open_ticket; play "$ID" shell >/dev/null; told "normal exit"
    open_ticket; play "$ID" closing >/dev/null; told "client close"
    policy_of 15 3600; open_ticket; play "$ID" idle >/dev/null; told "idle 15 s"
    policy_of 300 30; open_ticket; play "$ID" typing >/dev/null; told "maximum 30 s"
    policy_of 300 3600
    echo "before a flood: $(memory)"
    open_ticket; play "$ID" yes; told "yes | head -c 1000000"
    echo "after it: $(memory)"
    open_ticket
    play "$ID" slow-typing >/dev/null &
    player=$!
    sleep 5
    systemctl stop ostyr-linux-agent
    wait "$player"
    told "agent stopped"
    systemctl start ostyr-linux-agent
}

part_outside() {
    open_ticket
    echo "ready"
    play "$ID" slow-typing | tail -n 3
    told "${OUTSIDE:-restarted from outside}"
}

for part in "$@"; do
    echo "== $part"
    "part_$part"
done
