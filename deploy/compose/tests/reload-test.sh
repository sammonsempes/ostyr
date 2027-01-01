#!/usr/bin/env bash
# Usage: deploy/compose/tests/reload-test.sh            (as root: runs reload.sh in a scratch directory under target/ against a stub docker, a directory standing for /proc and a `kill` that only writes its arguments)
#        deploy/compose/tests/reload-test.sh mutants    (each mutated copy of reload.sh must fail the check named for it, run alone; RELOAD_TEST_ONLY=<regex on the mutant name> runs some)
# No signal is ever sent and Docker is never called: the real ones are in tests/reload-proof.sh.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${RELOAD_TEST_SCRIPT:-$COMPOSE_DIR/reload.sh}"
readonly HANG_GUARD_SECONDS=60
readonly HANG_SECONDS=90
readonly LONG_BOUND=50
readonly SHORT_BOUND=5
readonly VULN_ID=1111111111111111111111111111111111111111111111111111111111111111
readonly SLA_ID=2222222222222222222222222222222222222222222222222222222222222222
readonly VULN_PID=4101
readonly SLA_PID=4202
readonly STARTED=2026-12-24T10:00:00.123456789Z
readonly NO_SIGNAL='no signal was sent'
failures=0

expect() {
    local description="$1"
    shift
    [[ -z "${RELOAD_TEST_CHECK:-}" || "$description" == "$RELOAD_TEST_CHECK" ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

write_stub() {
    cat >"$work/docker" <<'STUB'
#!/bin/bash
here="$(cd "$(dirname "$0")" && pwd)/case"
printf '%s\n' "$*" >>"$here/docker.log"
pwd -P >"$here/docker.cwd"
env >"$here/docker.env"
readlink /proc/$$/fd/0 >"$here/docker.stdin"
stall() {
    if [ -e "$here/hang.$1" ]; then trap '' TERM; exec /usr/bin/sleep "$(cat "$here/hang.$1")"; fi
    if [ -e "$here/fail.$1" ]; then echo "Cannot connect to the Docker daemon" >&2; exit 1; fi
}
last="${!#}"
case "$1" in
compose)
    stall ps
    if [ "$*" = "compose --profile passkey ps -q $last" ]; then cat "$here/ids/$last" 2>/dev/null; else exit 1; fi
    ;;
inspect)
    moment=before
    if [ -e "$here/inspected.$last" ]; then moment=after; fi
    touch "$here/inspected.$last"
    stall "$moment"
    { read -r status; read -r pid; read -r started; read -r restarts; } <"$here/$moment/$last"
    format=""
    while [ $# -gt 1 ]; do
        if [ "$1" = --format ]; then format="$2"; fi
        shift
    done
    format="${format//'{{.State.Status}}'/$status}"
    format="${format//'{{.State.Pid}}'/$pid}"
    format="${format//'{{.State.StartedAt}}'/$started}"
    printf '%s\n' "${format//'{{.RestartCount}}'/$restarts}"
    ;;
esac
STUB
    chmod 0755 "$work/docker"
}

# render <seconds>: the script under test with its stubs; `kill` becomes a function, so no copy, mutated or not, signals a process of this host.
render() {
    sed -e "s|^readonly DOCKER=.*|readonly DOCKER=$work/docker|" -e "s|^readonly PROC_DIR=.*|readonly PROC_DIR=$case_dir/proc|" \
        -e "s|^readonly DOCKER_SECONDS=.*|readonly DOCKER_SECONDS=$1|" -e "s|^readonly SETTLE_SECONDS=.*|readonly SETTLE_SECONDS=0|" \
        -e "s|^export LC_ALL=C\$|&\\nkill() { printf '%s\\\\n' \"\$*\" >>$case_dir/kill.log; [ ! -e $case_dir/kill.refused ]; }|" "$SCRIPT_UNDER_TEST" >"$work/compose/reload.sh"
    chmod 0755 "$work/compose/reload.sh"
    grep -qF "kill() {" "$work/compose/reload.sh" && grep -qxF "readonly DOCKER=$work/docker" "$work/compose/reload.sh" && grep -qxF "readonly PROC_DIR=$case_dir/proc" "$work/compose/reload.sh"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/reload-test.XXXXXX")"
    case_dir="$work/case"
    mkdir "$work/compose"
    printf 'name: ostyr\n' >"$work/compose/compose.yaml"
    write_stub
}

# container <service> <id> <pid>: a running container whose state does not change.
container() {
    printf '%s\n' "$2" >"$case_dir/ids/$1"
    printf 'running\n%s\n%s\n0\n' "$3" "$STARTED" >"$case_dir/before/$2"
    cp "$case_dir/before/$2" "$case_dir/after/$2"
    mkdir -p "$case_dir/proc/$3"
    printf '0::/system.slice/docker-%s.scope\n' "$2" >"$case_dir/proc/$3/cgroup"
}

fresh() {
    rm -rf -- "${work:?}/case"
    mkdir -p "$case_dir/ids" "$case_dir/before" "$case_dir/after" "$case_dir/proc"
    render "${1:-$LONG_BOUND}" || return 1
    container vuln "$VULN_ID" "$VULN_PID"
    container sla "$SLA_ID" "$SLA_PID"
}

run_script() {
    local status=0
    timeout -s KILL "$HANG_GUARD_SECONDS" "$@" >"$work/out.log" 2>"$work/err.log" </dev/null || status=$?
    printf '%s' "$status"
}

run_reload() {
    run_script "$work/compose/reload.sh" "$@"
}

signals() {
    cat "$case_dir/kill.log" 2>/dev/null || true
}

docker_was_asked() {
    [[ -e "$case_dir/docker.log" ]]
}

# refused_quietly <message> <argument>...: exit 1, the message, no signal.
refused_quietly() {
    local message="$1" status
    shift
    status="$(run_reload "$@")"
    if [[ "$status" != 1 || -n "$(signals)" ]] || ! grep -qF -- "$message" "$work/err.log"; then
        printf 'not refused as expected (status %s, signals "%s"): %q\n' "$status" "$(signals)" "$*" >&2
        return 1
    fi
}

good_reload() {
    fresh || return 1
    [[ "$(run_reload vuln)" == 0 && "$(signals)" == "-HUP $VULN_PID" ]] \
        && grep -qF 'SIGHUP sent to vuln, still running' "$work/out.log" && [[ ! -s "$work/err.log" ]] \
        && [[ "$(grep -c '' "$case_dir/docker.log")" == 3 && "$(head -n 1 "$case_dir/docker.log")" == 'compose --profile passkey ps -q vuln' ]] \
        && [[ "$(grep -c "^inspect --type container --format .* $VULN_ID\$" "$case_dir/docker.log")" == 2 ]] \
        && [[ "$(cat "$case_dir/docker.cwd")" == "$work/compose" && "$(cat "$case_dir/docker.stdin")" == /dev/null ]]
}

odd_names_are_refused() {
    local name
    fresh || return 1
    for name in nosuch postgres clickhouse nats waf waflogkeep crowdsecinit chschema 'siem sla' 'vuln web' '*' vul vulnx VULN -x --help -- '' ../vuln ./vuln config/vuln.yaml $'vuln\n' $'vuln\nweb' $'\e[31mvuln' "$(printf 'a%.0s' {1..65})"; do
        refused_quietly 'nothing was reloaded' "$name" || return 1
        ! docker_was_asked && ! grep -q $'\e' "$work/err.log" && [[ "$(grep -c '' "$work/err.log")" == 1 ]] || return 1
    done
    for name in postgres nosuch -x; do
        refused_quietly 'nothing was reloaded' vuln "$name" && ! docker_was_asked || return 1
    done
}

caller_is_checked() {
    fresh || return 1
    refused_quietly 'usage: reload.sh' || return 1
    [[ "$(run_script env COMPOSE_FILE=/x COMPOSE_PROJECT_NAME=x DOCKER_HOST=tcp://x BASH_ENV=/x PATH=/x "$work/compose/reload.sh" vuln)" == 0 ]] || return 1
    ! grep -qE '^(COMPOSE_|DOCKER_|BASH_ENV)' "$case_dir/docker.env" && grep -qx 'PATH=/usr/bin:/bin' "$case_dir/docker.env" || return 1
    fresh || return 1
    sed -i 's/id -u/echo 1000/' "$work/compose/reload.sh"
    refused_quietly 'run as root' vuln && ! docker_was_asked
}

stopped_services_are_refused() {
    local state
    fresh || return 1
    : >"$case_dir/ids/vuln"
    refused_quietly "vuln has no running container: $NO_SIGNAL" vuln || return 1
    for state in exited paused restarting created dead removing; do
        fresh || return 1
        sed -i "1s/.*/$state/" "$case_dir/before/$VULN_ID" "$case_dir/after/$VULN_ID"
        refused_quietly "vuln is not running ($state): $NO_SIGNAL" vuln || return 1
    done
    fresh || return 1
    printf '%s\n%s\n' "$VULN_ID" "$SLA_ID" >"$case_dir/ids/vuln"
    refused_quietly "vuln has no single container: $NO_SIGNAL" vuln
}

odd_ids_are_refused() {
    local id
    for id in "${VULN_ID:0:12}" "${VULN_ID//1/g}"; do
        fresh || return 1
        container vuln "$id" "$VULN_PID"
        refused_quietly "vuln has no single container: $NO_SIGNAL" vuln || return 1
    done
}

odd_pids_are_refused() {
    local pid
    for pid in 0 1 01 -1 -4101 abc '4101;id' 99999999999; do
        fresh || return 1
        sed -i "2s/.*/$pid/" "$case_dir/before/$VULN_ID" "$case_dir/after/$VULN_ID"
        mkdir -p "$case_dir/proc/$pid"
        printf '0::/system.slice/docker-%s.scope\n' "$VULN_ID" >"$case_dir/proc/$pid/cgroup"
        refused_quietly "vuln has no usable process id: $NO_SIGNAL" vuln || return 1
    done
}

other_processes_are_refused() {
    local text
    for text in "0::/system.slice/docker-$SLA_ID.scope" '0::/' '0::/system.slice/ssh.service' "0::/system.slice/docker-${VULN_ID:0:12}.scope" ''; do
        fresh || return 1
        printf '%s\n' "$text" >"$case_dir/proc/$VULN_PID/cgroup"
        refused_quietly "process $VULN_PID is not in its container: $NO_SIGNAL" vuln || return 1
    done
    fresh || return 1
    rm "$case_dir/proc/$VULN_PID/cgroup"
    refused_quietly "process $VULN_PID is not in its container: $NO_SIGNAL" vuln
}

silent_docker_is_bounded() {
    fresh "$SHORT_BOUND" || return 1
    printf '%s\n' "$HANG_SECONDS" >"$case_dir/hang.ps"
    refused_quietly "vuln: docker compose gave no answer: $NO_SIGNAL" vuln || return 1
    fresh "$SHORT_BOUND" || return 1
    printf '%s\n' "$HANG_SECONDS" >"$case_dir/hang.before"
    refused_quietly "vuln: its container cannot be read: $NO_SIGNAL" vuln || return 1
    fresh "$SHORT_BOUND" || return 1
    printf '%s\n' "$HANG_SECONDS" >"$case_dir/hang.after"
    [[ "$(run_reload vuln)" == 1 && "$(signals)" == "-HUP $VULN_PID" ]] && grep -qF 'its container cannot be read any more' "$work/err.log"
}

failing_docker_is_named() {
    fresh || return 1
    touch "$case_dir/fail.ps"
    refused_quietly "vuln: docker compose gave no answer: $NO_SIGNAL" vuln || return 1
    fresh || return 1
    touch "$case_dir/fail.before"
    refused_quietly "vuln: its container cannot be read: $NO_SIGNAL" vuln || return 1
    fresh || return 1
    touch "$case_dir/fail.after"
    [[ "$(run_reload vuln)" == 1 && "$(signals)" == "-HUP $VULN_PID" ]] && grep -qF 'its container cannot be read any more' "$work/err.log" || return 1
    fresh || return 1
    touch "$case_dir/kill.refused"
    [[ "$(run_reload vuln)" == 1 ]] && grep -qF "SIGHUP could not be sent to process $VULN_PID" "$work/err.log"
}

changed_state_is_named() {
    local line
    for line in 1s/.*/exited/ 2s/.*/4999/ 3s/.*/2026-12-24T10:00:09Z/ 4s/.*/1/; do
        fresh || return 1
        sed -i "$line" "$case_dir/after/$VULN_ID"
        [[ "$(run_reload vuln)" == 1 && "$(signals)" == "-HUP $VULN_PID" ]] && grep -qF 'vuln stopped or started again after the SIGHUP' "$work/err.log" && [[ ! -s "$work/out.log" ]] || return 1
    done
}

one_refusal_leaves_the_others() {
    fresh || return 1
    : >"$case_dir/ids/vuln"
    [[ "$(run_reload vuln sla)" == 1 && "$(signals)" == "-HUP $SLA_PID" ]] || return 1
    grep -qF "vuln has no running container: $NO_SIGNAL" "$work/err.log" && grep -qF 'SIGHUP sent to sla' "$work/out.log"
}

link_uses_the_real_directory() {
    fresh || return 1
    mkdir -p "$work/elsewhere"
    printf 'name: other\n' >"$work/elsewhere/compose.yaml"
    ln -sfn "$work/compose/reload.sh" "$work/elsewhere/reload-ostyr"
    [[ "$(run_script "$work/elsewhere/reload-ostyr" vuln)" == 0 && "$(cat "$case_dir/docker.cwd")" == "$work/compose" ]] || return 1
    fresh || return 1
    cp "$work/compose/reload.sh" "$work/alone.sh"
    [[ "$(run_script "$work/alone.sh" vuln)" == 1 && -z "$(signals)" ]] && grep -qF 'no compose.yaml beside' "$work/err.log" && ! docker_was_asked
}

readonly GOOD="a running service gets one SIGHUP, on the process id Docker gives, and is read again after it"
readonly NAMES="a name outside the list is refused before any Docker call, alone or beside a good one, and never printed back"
readonly CALLER="no argument, a caller who is not root and the caller's Docker variables are refused or dropped"
readonly STOPPED="a service that does not run, or has two containers, gets no signal"
readonly IDS="a container id that is short or not hexadecimal gets no signal, even when the process's cgroup holds it"
readonly PIDS="a process id of 0, 1 or no plain number gets no signal"
readonly CGROUP="a process outside the container gets no signal"
readonly BOUNDED="a Docker that never answers ends the reload by name"
readonly FAILED="a failing Docker and a failed signal are named"
readonly CHANGED="a state, process, start time or restart count that changed after the signal is a failure"
readonly OTHERS="a refused service does not stop the reload of the others, and the exit status is 1"
readonly LINKED="a symbolic link to the script uses the compose.yaml beside the real file, and a lone copy is refused"

run_checks() {
    setup
    expect "$GOOD" good_reload
    expect "$NAMES" odd_names_are_refused
    expect "$CALLER" caller_is_checked
    expect "$STOPPED" stopped_services_are_refused
    expect "$IDS" odd_ids_are_refused
    expect "$PIDS" odd_pids_are_refused
    expect "$CGROUP" other_processes_are_refused
    expect "$BOUNDED" silent_docker_is_bounded
    expect "$FAILED" failing_docker_is_named
    expect "$CHANGED" changed_state_is_named
    expect "$OTHERS" one_refusal_leaves_the_others
    expect "$LINKED" link_uses_the_real_directory
    rm -rf -- "${work:?}"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${RELOAD_TEST_ONLY:-}" || "$name" =~ $RELOAD_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$(mktemp "$COMPOSE_DIR/../../target/reload-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$SCRIPT_UNDER_TEST" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif RELOAD_TEST_CHECK="$check" RELOAD_TEST_SCRIPT="$mutated" "$TESTS_DIR/reload-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s\n' "$name" "$check"
    fi
    rm -f -- "$mutated" "$mutated.log"
}

run_mutants() {
    local count=0
    local first_id="id=\"\${id%%\$'\\n'*}\" ||"
    mkdir -p "$COMPOSE_DIR/../../target"
    run_mutant signal_through_docker "$GOOD" 'kill -HUP "$pid" ||' 'docker_bounded compose kill -s HUP "$service" ||'
    run_mutant other_signal "$GOOD" 'kill -HUP "$pid"' 'kill -TERM "$pid"'
    run_mutant no_signal "$GOOD" 'kill -HUP "$pid"' 'true'
    run_mutant passkey_profile_dropped "$GOOD" 'compose --profile passkey ps' 'compose ps'
    run_mutant caller_input_kept "$GOOD" '"$DOCKER" "$@" </dev/null' '"$DOCKER" "$@" <"$SELF"'
    run_mutant not_read_after "$GOOD" 'after="$(container_state "$id")"' 'after="$before"'
    run_mutant grammar_dropped "$NAMES" '[[ "$1" =~ $NAME_RE ]] ||' 'true ||'
    run_mutant list_dropped "$NAMES" 'is_reloadable "$1" ||' 'true ||'
    run_mutant list_prefix "$NAMES" '[[ "$entry" != "$1" ]]' '[[ "$entry" != "$1"* ]]'
    run_mutant names_checked_late "$NAMES" $'    check_name "$name" || exit 1\ndone' $'    check_name "$name" || exit 1; cd -- "$COMPOSE_DIR"; reload_service "$name" || true\ndone'
    run_mutant root_unchecked "$CALLER" '[ "$(id -u)" -eq 0 ] ||' 'true ||'
    run_mutant environment_kept "$CALLER" '/usr/bin/env -i ' '/usr/bin/env '
    run_mutant no_argument_accepted "$CALLER" '[ $# -ge 1 ] ||' 'true ||'
    run_mutant absent_accepted "$STOPPED" '[[ -n "$id" ]] ||' 'true ||'
    run_mutant two_containers_accepted "$STOPPED" '[[ "$id" =~ $CONTAINER_ID_RE ]] ||' "$first_id"
    run_mutant any_status_accepted "$STOPPED" '[[ "$status" == running ]] ||' 'true ||'
    run_mutant id_short_accepted "$IDS" "readonly CONTAINER_ID_RE='^[0-9a-f]{64}\$'" "readonly CONTAINER_ID_RE='^[0-9a-f]+\$'"
    run_mutant id_not_hex_accepted "$IDS" "readonly CONTAINER_ID_RE='^[0-9a-f]{64}\$'" "readonly CONTAINER_ID_RE='^.{64}\$'"
    run_mutant docker_term_only "$BOUNDED" '"$TIMEOUT" -s KILL' '"$TIMEOUT" -s TERM'
    run_mutant pid_unchecked "$PIDS" '[[ "$pid" =~ $PID_RE ]] && (( pid > 1 )) ||' 'true ||'
    run_mutant pid_one_accepted "$PIDS" ' && (( pid > 1 )) ||' ' ||'
    run_mutant pid_grammar_loosened "$PIDS" "readonly PID_RE='^[1-9][0-9]{0,9}\$'" "readonly PID_RE='^-?[0-9]+'"
    run_mutant cgroup_unchecked "$CGROUP" 'process_is_in_container "$pid" "$id" ||' 'true ||'
    run_mutant cgroup_absent_accepted "$CGROUP" '/cgroup" || return 1' '/cgroup" || return 0'
    run_mutant cgroup_short_id "$CGROUP" '*"$2"*' '*"${2:0:12}"*'
    run_mutant docker_unbounded "$BOUNDED" '"$TIMEOUT" -s KILL "$DOCKER_SECONDS" "$DOCKER"' '"$DOCKER"'
    run_mutant compose_failure_ignored "$FAILED" 'ps -q "$service")" || {' 'ps -q "$service")" || true || {'
    run_mutant failed_signal_ignored "$FAILED" 'kill -HUP "$pid" || {' 'kill -HUP "$pid" || true || {'
    run_mutant change_ignored "$CHANGED" '[[ "$after" == "$before" ]] ||' 'true ||'
    run_mutant process_not_compared "$CHANGED" '[[ "$after" == "$before" ]]' '[[ "${after%% *}${after#* * }" == "${before%% *}${before#* * }" ]]'
    run_mutant status_not_compared "$CHANGED" '[[ "$after" == "$before" ]]' '[[ "${after#* }" == "${before#* }" ]]'
    run_mutant start_time_not_read "$CHANGED" ' {{.State.StartedAt}}' ''
    run_mutant restart_count_not_read "$CHANGED" ' {{.RestartCount}}' ''
    run_mutant failure_forgotten "$OTHERS" 'reload_service "$name" || failures=1' 'reload_service "$name" || true'
    run_mutant first_failure_ends "$OTHERS" 'reload_service "$name" || failures=1' 'reload_service "$name" || exit 1'
    run_mutant link_not_resolved "$LINKED" 'SELF="$(/usr/bin/readlink -f -- "${BASH_SOURCE[0]}")"' 'SELF="$(cd "$(/usr/bin/dirname "${BASH_SOURCE[0]}")" && pwd -P)/${BASH_SOURCE[0]##*/}"'
    run_mutant lone_copy_accepted "$LINKED" '[ -f compose.yaml ] ||' 'true ||'
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
