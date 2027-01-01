#!/usr/bin/env bash
# Usage: deploy/compose/tests/feeds-timer-test.sh            (as root in a lab VM only: refused elsewhere; runs feeds-timer.sh in a scratch clone under target/ against a stub systemctl)
#        deploy/compose/tests/feeds-timer-test.sh mutants    (each mutated copy of feeds-timer.sh must fail the check named for it, run alone; FEEDS_TIMER_TEST_ONLY=<regex on the mutant name> runs some)
# The stub systemctl loads the unit files at daemon-reload and answers show like systemd 255; a start that waits for the end of the run does not come back.
set -euo pipefail
export LC_ALL=C
umask 022

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${FEEDS_TIMER_TEST_SCRIPT:-$COMPOSE_DIR/feeds-timer.sh}"
readonly OLD_DATE='2020-01-02 03:04:05'
readonly NOT_PROVED='the feeds are not proved to be fetched each day'
readonly LAST_LINE='feeds-timer: the feeds are fetched each day after 5:00, and a first run is in progress: journalctl -fu ostyr-feeds.service'
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ -z "${FEEDS_TIMER_TEST_CHECK:-}" || "$description" == "$FEEDS_TIMER_TEST_CHECK" ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

because() {
    printf '     %s\n' "$*" >&2
    return 1
}

write_stub() {
    cat >"$work/systemctl-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
echo "systemctl $*" >>"$here/order.log"
env >"$here/systemctl.env"
mode="$(cat "$here/mode" 2>/dev/null || true)"
state() { cat "$here/sys/$1" 2>/dev/null || echo "$2"; }
case "$1" in
stop)
    [ -e "$here/units/$2" ] || { echo "Failed to stop $2: Unit $2 not loaded." >&2; exit 5; }
    [ "$mode" != stuck ] || exit 1
    echo inactive >"$here/sys/active.$2"
    if [ "$mode" = killed ]; then
        parent="$PPID"
        for _ in 1 2 3 4; do
            if tr '\0' ' ' <"/proc/$parent/cmdline" | grep -q 'feeds-timer\.sh'; then script="$parent"; fi
            parent="$(awk '/^PPid:/ {print $2}' "/proc/$parent/status")"
        done
        kill -TERM "$script"
    fi ;;
reset-failed) [ -e "$here/sys/loaded.service" ] || exit 1 ;;
daemon-reload) [ "$mode" != reload ] || exit 1; cp "$here/units/ostyr-feeds.service" "$here/sys/loaded.service" ;;
start) [ "$mode" != norun ] || exit 1; [ "$2" = --no-block ] || exec sleep 60; [ -e "$here/sys/loaded.service" ] || exit 5; touch "$here/begun" ;;
enable)
    [ -e "$here/units/${!#}" ] || exit 1
    [ "$mode" = disabled ] || echo enabled >"$here/sys/enabled"
    [ "$mode" = inactive ] || echo active >"$here/sys/active.${!#}" ;;
is-enabled) state enabled disabled ;;
is-active) state "active.$2" inactive ;;
show)
    case "$*" in
    'show -p ActiveState --value '*) state "active.$5" inactive ;;
    'show -p ExecStart '*)
        command="$(sed -n 's/^ExecStart=//p' "$here/sys/loaded.service")"
        [ "$mode" != dropin ] || command=/usr/bin/true
        echo "ExecStart={ path=${command%% *} ; argv[]=$command ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }" ;;
    *) echo "stub: $*" >&2; exit 1 ;;
    esac ;;
*) echo "stub: $*" >&2; exit 1 ;;
esac
STUB
    chmod 0755 "$work/systemctl-stub"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/feedstimer.XXXXXX")"
    chmod 0755 "$work"
    clone="$work/ostyr/deploy/compose"
    mkdir -p "$clone/config" "$work/units" "$work/run-systemd" "$work/sys"
    install -m 0644 "$COMPOSE_DIR/config/intel-feeds.yaml" "$clone/config/intel-feeds.yaml"
    install -m 0755 "$COMPOSE_DIR/fetch-feeds.sh" "$clone/fetch-feeds.sh"
    write_stub
    sed -e "s|^readonly UNIT_DIR=/etc/systemd/system\$|readonly UNIT_DIR=$work/units|" -e "s|^readonly SYSTEMCTL=/usr/bin/systemctl\$|readonly SYSTEMCTL=$work/systemctl-stub|" \
        -e "s|^readonly SYSTEMD_RUN_DIR=/run/systemd/system\$|readonly SYSTEMD_RUN_DIR=$work/run-systemd|" -e 's|^readonly SYSTEMCTL_TIMEOUT_SECONDS=180$|readonly SYSTEMCTL_TIMEOUT_SECONDS=2|' \
        "$SCRIPT_UNDER_TEST" >"$clone/feeds-timer.sh"
    chmod 0755 "$clone/feeds-timer.sh"
    [[ "$(grep -c "$work" "$clone/feeds-timer.sh")" -eq 3 ]] || because "the script was not rendered"
}

fresh() {
    rm -rf -- "${work:?}"
    setup
}

run_timer() {
    log="$("$clone/feeds-timer.sh" "$@" 2>&1)"
}

files_are_installed() {
    local name
    for name in ostyr-feeds.service ostyr-feeds.timer; do
        cmp -s "$TESTS_DIR/expected/$name" <(sed "s|$work/ostyr|/srv/ostyr|g" "$work/units/$name") && [[ "$(stat -c %u:%g:%a:%h "$work/units/$name")" == 0:0:644:1 ]] || because "$name is not the expected one" || return 1
    done
    [[ "$(find "$work/units" -mindepth 1 | wc -l)" -eq 2 ]] || because "another file is in the directory of the units"
}

timer_is_on() {
    [[ "$(cat "$work/sys/enabled")" == enabled && "$(cat "$work/sys/active.ostyr-feeds.timer")" == active ]] || because "the timer is not on"
}

changing_calls() {
    grep -vE '^systemctl (show|is-enabled|is-active|reset-failed) ' "$work/order.log" | tr '\n' ';'
}

first_run() {
    fresh && run_timer || because "failed: $log" || return 1
    [[ "$(tail -n 1 <<<"$log")" == "$LAST_LINE" ]] && files_are_installed && timer_is_on && [[ -e "$work/begun" ]] || return 1
    [[ "$(changing_calls)" == 'systemctl stop ostyr-feeds.timer;systemctl daemon-reload;systemctl enable --quiet --now ostyr-feeds.timer;systemctl start --no-block ostyr-feeds.service;' ]] || because "calls: $(changing_calls)"
}

rerun_rewrites_nothing() {
    local before
    fresh && run_timer || return 1
    find "$work/units" -exec touch -d "$OLD_DATE" {} +
    before="$(find "$work/units" -printf '%p %m %i %T@\n' | sort)"
    run_timer && [[ "$(find "$work/units" -printf '%p %m %i %T@\n' | sort)" == "$before" ]] && files_are_installed && timer_is_on || because "a rerun changed a file" || return 1
    echo 'ExecStartPost=/bin/true' >>"$work/units/ostyr-feeds.service"
    run_timer && files_are_installed || because "a changed unit is kept"
}

snapshot() {
    find "$work/units" "$work/ostyr" -printf '%p %y %m %u %s %i %T@ %l\n' | sort
}

unsafe_places_are_refused() {
    local name fragment before argument
    fresh && before="$(snapshot)" && run_timer --check && [[ "$(snapshot)" == "$before" && ! -e "$work/order.log" ]] || because "--check: $log" || return 1
    for name in parent config settings settingsmissing script scriptmissing systemd unitdir service timer; do
        fresh || return 1
        case "$name" in
        parent) chmod 0775 "$work/ostyr/deploy"; fragment='/deploy must be owned by root' ;;
        config) chmod 0777 "$clone/config"; fragment='/config must be owned by root' ;;
        settings) chown 65534 "$clone/config/intel-feeds.yaml"; fragment='/intel-feeds.yaml must be a file owned by root' ;;
        settingsmissing) rm "$clone/config/intel-feeds.yaml"; fragment='/intel-feeds.yaml is missing' ;;
        script) chmod 0775 "$clone/fetch-feeds.sh"; fragment='/fetch-feeds.sh must be a file owned by root' ;;
        scriptmissing) rm "$clone/fetch-feeds.sh"; fragment='/fetch-feeds.sh is missing' ;;
        systemd) rmdir "$work/run-systemd"; fragment='does not run systemd' ;;
        unitdir) chmod 0775 "$work/units"; fragment='/units must be owned by root' ;;
        service) ln -s /dev/null "$work/units/ostyr-feeds.service"; fragment='.service exists and is not a regular file' ;;
        timer) ln -s /dev/null "$work/units/ostyr-feeds.timer"; fragment='.timer exists and is not a regular file' ;;
        esac
        before="$(snapshot)"
        for argument in --check ''; do
            ! run_timer ${argument:+"$argument"} || because "accepted: $name $argument" || return 1
            grep -qF -- "$fragment" <<<"$log" && grep -qxF 'feeds-timer: refused: nothing was changed' <<<"$log" || because "not named: $name: $log" || return 1
        done
        [[ "$(snapshot)" == "$before" && ! -e "$work/order.log" ]] || because "something changed: $name" || return 1
    done
    fresh && mv "$work/ostyr" "$work/a%b" || return 1
    ! log="$("$work/a%b/deploy/compose/feeds-timer.sh" 2>&1)" && grep -qF 'must hold only letters' <<<"$log" || because "a path with % is accepted"
}

caller_is_checked() {
    fresh && ! run_timer --other && grep -qF 'usage: feeds-timer.sh [--check]' <<<"$log" || return 1
    ! log="$(setpriv --reuid 65534 --regid 65534 --clear-groups "$clone/feeds-timer.sh" 2>&1)" && grep -qxF 'feeds-timer: run as root' <<<"$log" && [[ ! -e "$work/order.log" ]] || return 1
    SYSTEMD_COLORS=1 BASH_ENV=/hostile "$clone/feeds-timer.sh" >/dev/null 2>&1 && ! grep -qE 'hostile|SYSTEMD_COLORS' "$work/systemctl.env" || because "the environment of the caller is kept"
}

# fails_with <mode> <text> <timer on: yes or no> <begun: yes or no>
fails_with() {
    fresh && run_timer || return 1
    rm -f "$work/begun"
    echo "$1" >"$work/mode"
    ! run_timer || because "accepted: $1" || return 1
    grep -qF -- "$2" <<<"$log" || because "not named: $1: $log" || return 1
    [[ "$3" == no ]] || timer_is_on || return 1
    [[ ! -e "$work/begun" ]] || because "a run was started: $1"
}

failures_are_named() {
    fails_with reload 'daemon-reload failed' yes && grep -qF "$NOT_PROVED" <<<"$log" && fails_with dropin 'does not run exactly the installed command' yes && fails_with stuck 'cannot be stopped (it is active)' yes \
        && fails_with norun 'the first run cannot be started' yes || return 1
    fresh && echo disabled >"$work/mode" && ! run_timer && grep -qF 'reads back disabled and active' <<<"$log" || because "a disabled timer: $log" || return 1
    fresh && echo inactive >"$work/mode" && ! run_timer && grep -qF 'reads back enabled and inactive' <<<"$log" || because "an inactive timer: $log"
}

interrupted_run_leaves_the_timer_on() {
    fails_with killed '' yes
}

production_values_are_pinned() {
    local line
    for line in 'readonly UNIT_DIR=/etc/systemd/system' 'readonly SYSTEMCTL=/usr/bin/systemctl' 'readonly SYSTEMD_RUN_DIR=/run/systemd/system' 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180' \
        'readonly TIMEOUT_BIN=/usr/bin/timeout' 'readonly SYSTEMCTL_KILL_SECONDS=10' '    refuse_unsafe_directory / || return 1'; do
        [[ "$(grep -cxF -- "$line" "$SCRIPT_UNDER_TEST")" -eq 1 ]] || because "changed: $line" || return 1
    done
    [[ "$(grep -c '"\$SYSTEMCTL"' "$SCRIPT_UNDER_TEST")" -eq 1 ]] || because "a call of systemctl without a limit"
}

run_checks() {
    setup
    expect first first_run
    expect rerun rerun_rewrites_nothing
    expect places unsafe_places_are_refused
    expect caller caller_is_checked
    expect named failures_are_named
    expect interrupted interrupted_run_leaves_the_timer_on
    expect pinned production_values_are_pinned
    rm -rf -- "${work:?}"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${FEEDS_TIMER_TEST_ONLY:-}" || "$name" =~ $FEEDS_TIMER_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$(mktemp "$COMPOSE_DIR/../../target/feedstimer-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$COMPOSE_DIR/feeds-timer.sh" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif FEEDS_TIMER_TEST_CHECK="$check" FEEDS_TIMER_TEST_SCRIPT="$mutated" "$TESTS_DIR/feeds-timer-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s (%s)\n' "$name" "$check" "$(grep -m 1 '^     ' "$mutated.log" | cut -c 6-150)"
    fi
    rm -f -- "$mutated" "$mutated.log"
}

run_mutants() {
    local count=0
    run_mutant waits_for_the_run first 'start --no-block' 'start'
    run_mutant run_not_begun first $'begin_run || fail' $'true || fail'
    run_mutant run_before_the_timer first $'set_up_units || outcome=1\n' $'set_up_units || outcome=1\nbegin_run\n'
    run_mutant unit_limit_lowered first 'readonly UNIT_START_SECONDS=14400' 'readonly UNIT_START_SECONDS=1440'
    run_mutant persistent_dropped first $'Persistent=true\n' ''
    run_mutant hour_of_the_backup first '05:00:00' '03:00:00'
    run_mutant protective_line_added first $'Type=oneshot\n' $'Type=oneshot\nProtectSystem=strict\n'
    run_mutant files_always_written rerun 'if [ -f "$destination" ] && "$@" 2>/dev/null | cmp' 'if false && "$@" | cmp'
    run_mutant files_never_replaced rerun '"$@" 2>/dev/null | cmp -s - "$destination" &&' 'true &&'
    run_mutant check_goes_on places 'if [ "$check_only" -eq 1 ]; then' 'if false; then'
    run_mutant clone_unchecked places 'check_clone && check_host || fail' 'check_host || fail'
    run_mutant host_unchecked places 'check_clone && check_host || fail' 'check_clone || fail'
    run_mutant script_unchecked places 'refuse_unsafe_destination "$EXEC_COMMAND" &&' 'true &&'
    run_mutant path_unchecked places 'if [[ ! $COMPOSE_DIR =~ $PATH_RE ]]; then' 'if false; then'
    run_mutant no_root caller '[ "$(id -u)" -eq 0 ] || fail "run as root"' 'true'
    run_mutant environment_kept caller 'exec /usr/bin/env -i ' 'exec /usr/bin/env '
    run_mutant command_unread named ' && reload_units && read_back_command' ' && reload_units'
    run_mutant reload_ignored named ' && reload_units && ' ' && { reload_units || true; } && '
    run_mutant stop_unread named 'if [ "$state" != inactive ] && [ "$state" != failed ]; then' 'if false; then'
    run_mutant timer_unread named 'read_back_timer || outcome=1' 'true'
    run_mutant failure_forgotten named $'set_up_units || outcome=1\n' $'set_up_units || true\n'
    run_mutant start_failure_forgotten named 'begin_run || fail' 'begin_run || true || fail'
    run_mutant trap_removed interrupted $'trap enable_timer EXIT\n' $'\n'
    run_mutant start_unbounded pinned 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180' 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180000'
    run_mutant root_unchecked pinned $'    refuse_unsafe_directory / || return 1\n' ''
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
