#!/usr/bin/env bash
# Usage: deploy/compose/tests/stack-watch-test.sh            (as root: runs stack-watch.sh in a scratch clone under target/ against a stub systemctl)
#        deploy/compose/tests/stack-watch-test.sh mutants    (each mutated copy of stack-watch.sh must fail the check named for it, run alone; STACK_WATCH_TEST_ONLY=<regex on the mutant name> runs some)
# The stub systemctl loads the unit files at daemon-reload, runs a model of the program at start (it reads the settings file and writes the state file) and answers show like systemd 255.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${STACK_WATCH_TEST_SCRIPT:-$COMPOSE_DIR/stack-watch.sh}"
readonly EXPECTED_DIR="$TESTS_DIR/expected"
readonly OLD_DATE='2020-01-02 03:04:05'
readonly NO_WEBHOOK_LINE='stack-watch: running, but no webhook is set: nobody is told (see README, Discord alerts)'
readonly NO_WEBHOOK_WORDS='The watch works, but it can tell nobody: no Discord channel is set. Follow "Discord alerts" in deploy/compose/README.md.
La surveillance marche, mais elle ne peut prévenir personne : aucun salon Discord n'"'"'est réglé. Suivez « Discord alerts » dans deploy/compose/README.md.'
readonly NOT_SENT_LINE='stack-watch: running, but a message could not be sent: it is tried again (see journalctl -u ostyr-stack-watch.service)'
readonly NOT_PROVED='the watch is not proved to work'
readonly NOT_PROVED_WORDS='The watch of Ostyr did not start: a failure would not be reported. The cause is above, or in "journalctl -u ostyr-stack-watch.service".
La surveillance d'"'"'Ostyr n'"'"'a pas démarré : une panne ne serait pas signalée. La cause est au-dessus ou dans « journalctl -u ostyr-stack-watch.service ».'
failures=0

expect() {
    local description="$1"
    shift
    [[ -z "${STACK_WATCH_TEST_CHECK:-}" || "$description" == "$STACK_WATCH_TEST_CHECK" ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

write_stub() {
    cat >"$work/systemctl-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
echo "systemctl $*" >>"$here/order.log"
env >"$here/systemctl.env"
mode="$(cat "$here/mode" 2>/dev/null || true)"
read_fact() { cat "$here/sys/$1" 2>/dev/null || printf '%s' "$2"; }
fact() { printf '%s' "$2" >"$here/sys/$1"; }
finish() { fact result "$1"; fact code "$2"; fact status "$3"; }
job_failed() {
    echo "Job for ostyr-stack-watch.service failed because the control process exited with error code." >&2
    echo 'See "systemctl status ostyr-stack-watch.service" and "journalctl -xeu ostyr-stack-watch.service" for details.' >&2
    exit 1
}
kill_script() {
    local parent="$PPID" script=""
    for _ in 1 2 3 4; do
        if tr '\0' ' ' <"/proc/$parent/cmdline" | grep -q 'stack-watch\.sh'; then script="$parent"; fi
        parent="$(awk '/^PPid:/ {print $2}' "/proc/$parent/status")"
    done
    touch "$here/killed"
    kill -TERM "$script"
    exit 1
}
run_program() {
    local settings accepted="" serving=null
    settings="$(sed -n 's/^ExecStart=[^ ]* \([^ ]*\) .*/\1/p' "$here/sys/loaded.service")"
    if [ -f "$here/run/state.json" ]; then accepted="$(sed -n 's/.*"accepted":\(.*\),"started_sent".*/\1/p' "$here/run/state.json")"; fi
    if grep -qx 'expected: \[\]' "$settings"; then
        accepted='{"expected":[],"ignored":[],"unhealthy_after_seconds":600}' serving=497
    elif grep -qx 'expected:' "$settings" && ! grep -q broken "$settings"; then
        accepted='{"expected":["postgres","platform"],"ignored":[],"unhealthy_after_seconds":600}' serving=497
    fi
    printf '{"records":{"(docker)":{"container":null,"serving_since":497,"settled":false},"(settings)":{"container":null,"restarts":0,"not_serving_since":null,"unhealthy_since":null,"serving_since":%s,"reported_at":null,"settled":false},"postgres":{"container":"a","serving_since":497,"settled":false}},"accepted":%s,"started_sent":true,"send_tries":0,"last_try":0}' \
        "$serving" "${accepted:-null}" >"$here/run/state.json"
}
case "$1" in
stop)
    file="$here/units/$2"
    [ -e "$file" ] || { echo "Failed to stop $2: Unit $2 not loaded." >&2; exit 5; }
    [ "$mode:$2" != stuck:ostyr-stack-watch.service ] || exit 1
    [ "$mode:$2" != stucktimer:ostyr-stack-watch.timer ] || exit 1
    fact "active.$2" inactive
    [ "$mode:$2" != racecopy:ostyr-stack-watch.service ] || { rm -f "$here/bin/ostyr-stack-watch"; mkdir "$here/bin/ostyr-stack-watch"; }
    ;;
reset-failed)
    [ -e "$here/sys/loaded.service" ] || { echo "Failed to reset failed state of unit $2: Unit $2 not loaded." >&2; exit 1; }
    if [ "$2" = ostyr-stack-watch.timer ]; then fact timer_starts 0; else fact result success; fi
    ;;
daemon-reload)
    [ "$mode" != reload ] || exit 1
    cp "$here/units/ostyr-stack-watch.service" "$here/sys/loaded.service"
    ;;
start)
    [ "$(read_fact active.ostyr-stack-watch.service inactive)" != activating ] || { fact active.ostyr-stack-watch.service inactive; exit 0; }
    case "$mode" in
    hang) exec sleep 60 ;;
    norun) echo "Failed to start ostyr-stack-watch.service: Unit is refused." >&2; exit 1 ;;
    killed) kill_script ;;
    esac
    [ "$mode" = nostate ] || run_program
    case "$mode" in
    code1 | code3 | code4 | code5) finish exit-code 1 "${mode#code}"; job_failed ;;
    code243) finish exit-code 1 243; job_failed ;;
    timeout) finish timeout 2 15; job_failed ;;
    signal3) finish signal 2 3; job_failed ;;
    esac
    finish success 1 0
    ;;
enable)
    [ "$mode" != enablefails ] || exit 1
    [ "$mode" != killedenable ] || [ -e "$here/killed" ] || kill_script
    unit="${!#}"
    [ -e "$here/units/$unit" ] || { echo "Failed to enable unit: Unit file $unit does not exist." >&2; exit 1; }
    before="$(read_fact enabled disabled)"
    [ "$mode" = disabled ] || fact enabled enabled
    [ "$before" = enabled ] || [ "$2" = --quiet ] || echo "Created symlink /etc/systemd/system/timers.target.wants/$unit -> /etc/systemd/system/$unit." >&2
    fact timer_starts "$(($(read_fact timer_starts 0) + 1))"
    [ "$(read_fact timer_starts 0)" -le 5 ] || { fact "active.$unit" failed; echo 'Job failed. See "journalctl -xe" for details.' >&2; exit 1; }
    [ "$mode" = inactive ] || fact "active.$unit" active
    ;;
is-enabled) state="$(read_fact enabled disabled)"; echo "$state"; [ "$state" = enabled ] ;;
is-active) state="$(read_fact "active.$2" inactive)"; echo "$state"; [ "$state" = active ] || exit 3 ;;
show)
    case "$*" in
    'show -p ActiveState --value '*) read_fact "active.$5" inactive; echo ;;
    'show -p ExecStart '*)
        commands="$(sed -n 's/^ExecStart=//p' "$here/sys/loaded.service")"
        ignore=no
        case "$mode" in
        dropinother) commands=/usr/bin/true ;;
        dropinsecond) commands+=$'\n'/usr/bin/true ;;
        dropinignore) ignore=yes ;;
        dropinargument) commands+=x ;;
        esac
        while IFS= read -r command; do
            echo "ExecStart={ path=${command%% *} ; argv[]=$command ; ignore_errors=$ignore ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        done <<<"$commands"
        ;;
    'show -p Result -p ExecMainCode -p ExecMainStatus '*) printf 'Result=%s\nExecMainCode=%s\nExecMainStatus=%s\n' "$(read_fact result success)" "$(read_fact code 0)" "$(read_fact status 0)" ;;
    *) echo "stub: unknown show $*" >&2; exit 1 ;;
    esac
    ;;
*) echo "stub: unknown command $*" >&2; exit 1 ;;
esac
STUB
    chmod 0755 "$work/systemctl-stub"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/stackwatch.XXXXXX")"
    chmod 0755 "$work"
    work="$(cd "$work" && pwd -P)"
    clone="$work/ostyr/deploy/compose"
    built="$work/ostyr/target/deploy-compose/host/ostyr-stack-watch"
    install -d -m 0755 "$work/ostyr" "$work/ostyr/deploy" "$clone" "$clone/config" "$work/ostyr/target" "$work/ostyr/target/deploy-compose" "${built%/*}" "$work/bin" "$work/units" "$work/run" \
        "$work/run-systemd" "$work/sys"
    install -m 0644 "$COMPOSE_DIR/config/stack-watch.yaml" "$clone/config/stack-watch.yaml"
    printf 'the built program\n' >"$built"
    chmod 0755 "$built"
    write_stub
    sed -e "s|^readonly BIN_DIR=/usr/local/bin\$|readonly BIN_DIR=$work/bin|" -e "s|^readonly INSTALLED_BIN=/usr/local/bin/ostyr-stack-watch\$|readonly INSTALLED_BIN=$work/bin/ostyr-stack-watch|" \
        -e "s|^readonly UNIT_DIR=/etc/systemd/system\$|readonly UNIT_DIR=$work/units|" -e "s|^readonly STATE_FILE=/run/ostyr-stack-watch/state.json\$|readonly STATE_FILE=$work/run/state.json|" \
        -e "s|^readonly SYSTEMCTL=/usr/bin/systemctl\$|readonly SYSTEMCTL=$work/systemctl-stub|" -e "s|^readonly SYSTEMD_RUN_DIR=/run/systemd/system\$|readonly SYSTEMD_RUN_DIR=$work/run-systemd|" \
        -e 's|^readonly SYSTEMCTL_TIMEOUT_SECONDS=180$|readonly SYSTEMCTL_TIMEOUT_SECONDS=2|' \
        -e "s|^readonly RESTORE_MARKER=/var/lib/ostyr-restore/started\$|readonly RESTORE_MARKER=$work/restore-marker|" "$SCRIPT_UNDER_TEST" >"$clone/stack-watch.sh"
    chmod 0755 "$clone/stack-watch.sh"
}

fresh() {
    rm -rf "$work"
    setup
}

run_watch() {
    "$clone/stack-watch.sh" "$@" 2>&1
}

production_view() {
    sed -e "s|$work/ostyr|/srv/ostyr|g" -e "s|$work/bin/|/usr/local/bin/|g" -e "s|$work/run/|/run/ostyr-stack-watch/|g" -e "s|$work/restore-marker|/var/lib/ostyr-restore/started|g" "$1"
}

files_are_installed() {
    local ok=0 name
    cmp -s "$built" "$work/bin/ostyr-stack-watch" && [[ "$(stat -c %u:%g:%a:%h "$work/bin/ostyr-stack-watch")" == 0:0:755:1 ]] || ok=1
    for name in ostyr-stack-watch.service ostyr-stack-watch.timer; do
        cmp -s "$EXPECTED_DIR/$name" <(production_view "$work/units/$name") || ok=1
        [[ "$(stat -c %u:%g:%a:%h "$work/units/$name")" == 0:0:644:1 ]] || ok=1
    done
    [[ "$(ls -A "$work/bin")" == ostyr-stack-watch && "$(ls -A "$work/units" | tr '\n' ' ')" == 'ostyr-stack-watch.service ostyr-stack-watch.timer ' ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

timer_is_on() {
    [[ "$(cat "$work/sys/enabled")" == enabled && "$(cat "$work/sys/active.ostyr-stack-watch.timer")" == active ]]
}

changing_calls() {
    grep -vE '^systemctl (show|is-enabled|is-active|reset-failed) ' "$work/order.log" | tr '\n' ';'
}

readonly EXPECTED_CALLS='systemctl stop ostyr-stack-watch.timer;systemctl stop ostyr-stack-watch.service;systemctl daemon-reload;systemctl start ostyr-stack-watch.service;systemctl enable --quiet --now ostyr-stack-watch.timer;'

first_run() {
    local ok=0 log
    fresh
    log="$(run_watch)" || ok=1
    [[ "$(tail -n 1 <<<"$log")" == 'stack-watch: running' ]] || ok=1
    files_are_installed || ok=1
    [[ "$(changing_calls)" == "$EXPECTED_CALLS" ]] || ok=1
    timer_is_on || ok=1
    [[ "$ok" -eq 0 ]]
}

tree_snapshot() {
    find "$work/bin" "$work/units" "$work/ostyr" "$work/run" -printf '%p %y %m %u %s %i %T@ %l\n' 2>&1 | sort
}

second_run_writes_nothing() {
    local ok=0 before
    fresh
    run_watch >/dev/null || return 1
    find "$work/bin" "$work/units" -exec touch -d "$OLD_DATE" {} +
    before="$(find "$work/bin" "$work/units" -printf '%p %m %i %T@\n' | sort)"
    run_watch >/dev/null || ok=1
    [[ "$(find "$work/bin" "$work/units" -printf '%p %m %i %T@\n' | sort)" == "$before" ]] || ok=1
    files_are_installed && timer_is_on || ok=1
    [[ "$ok" -eq 0 ]]
}

reruns_in_a_row_keep_the_timer() {
    local ok=0 i
    fresh
    for i in 1 2 3 4 5 6 7; do
        [[ "$(run_watch | tail -n 1)" == 'stack-watch: running' ]] || ok=1
        timer_is_on || ok=1
    done
    [[ "$ok" -eq 0 && "$i" -eq 7 ]]
}

changed_files_are_replaced() {
    local ok=0 name log
    fresh
    run_watch >/dev/null || return 1
    for name in bin/ostyr-stack-watch units/ostyr-stack-watch.service units/ostyr-stack-watch.timer; do
        printf 'Requires=docker.service\n' >>"$work/$name"
        log="$(run_watch)" || ok=1
        files_are_installed || { printf 'not replaced: %s\n' "$name" >&2; ok=1; }
        chmod 0600 "$work/$name"
        log="$(run_watch)" || ok=1
        files_are_installed || { printf 'mode kept: %s\n' "$name" >&2; ok=1; }
    done
    printf 'a newer program\n' >"$built"
    run_watch >/dev/null || ok=1
    files_are_installed || ok=1
    head -c 1000000 /dev/zero >"$built"
    log="$(trap '' PIPE; run_watch 2>&1)" && files_are_installed && [[ "$log" != *"write error"* ]] || { printf 'words of the comparison: %s\n' "$log" >&2; ok=1; }
    [[ "$ok" -eq 0 ]]
}

break_clone() {
    local bin="$work/bin/ostyr-stack-watch" service="$work/units/ostyr-stack-watch.service" timer="$work/units/ostyr-stack-watch.timer" settings="$clone/config/stack-watch.yaml"
    case "$1" in
    stickyparent) chmod 1777 "$work/ostyr" ;;
    parentgroup) chmod 0775 "$work/ostyr/deploy" ;;
    parentowner) chown 65534 "$work/ostyr" ;;
    clonegroup) chmod 0775 "$clone" ;;
    configlink) mv "$clone/config" "$work/ostyr/config" && ln -s "$work/ostyr/config" "$clone/config" ;;
    configgroup) chmod 0775 "$clone/config" ;;
    configsticky) chmod 1777 "$clone/config" ;;
    configowner) chown 65534 "$clone/config" ;;
    configmissing) rm -r "$clone/config" ;;
    settingsmissing) rm "$settings" ;;
    settingslink) mv "$settings" "$settings.real" && ln -s "$settings.real" "$settings" ;;
    settingsgroup) chmod 0664 "$settings" ;;
    settingsother) chmod 0646 "$settings" ;;
    settingsowner) chown 65534 "$settings" ;;
    targetgroup) chmod 0775 "$work/ostyr/target" ;;
    deploygroup) chmod 0775 "$work/ostyr/target/deploy-compose" ;;
    hostowner) chown 65534 "${built%/*}" ;;
    nosystemd) rmdir "$work/run-systemd" ;;
    bindirmissing) rmdir "$work/bin" ;;
    bindirgroup) chmod 0775 "$work/bin" ;;
    unitdirmissing) rmdir "$work/units" ;;
    unitdirlink) rmdir "$work/units" && mkdir "$work/ostyr/units" && ln -s "$work/ostyr/units" "$work/units" ;;
    binlink) ln -s /etc/hostname "$bin" ;;
    bingroup) printf old >"$bin" && chmod 0775 "$bin" ;;
    servicelink) ln -s /dev/null "$service" ;;
    servicegroup) printf old >"$service" && chmod 0664 "$service" ;;
    timerlink) ln -s /dev/null "$timer" ;;
    timerowner) printf old >"$timer" && chown 65534 "$timer" ;;
    esac
}

unsafe_places_are_refused() {
    local ok=0 entry case_name fragment log before argument
    local -a cases=(
        'stickyparent@@/ostyr must be owned by root with no group or other write (it is 0:1777)' 'parentgroup@@/deploy must be owned by root with no group or other write'
        'parentowner@@/ostyr must be owned by root' 'clonegroup@@/compose must be owned by root with no group'
        'configlink@@/config exists and is not a real directory' 'configgroup@@/config must be owned by root with no group' 'configsticky@@/config must be owned by root with no group'
        'configowner@@/config must be owned by root' 'configmissing@@/config is missing'
        'settingsmissing@@/stack-watch.yaml is missing' 'settingslink@@/stack-watch.yaml exists and is not a regular file' 'settingsgroup@@/stack-watch.yaml must be a file owned by root'
        'settingsother@@/stack-watch.yaml must be a file owned by root' 'settingsowner@@/stack-watch.yaml must be a file owned by root'
        'targetgroup@@/target must be owned by root' 'deploygroup@@/deploy-compose must be owned by root' 'hostowner@@/host must be owned by root'
        'nosystemd@@does not run systemd' 'bindirmissing@@/bin is missing' 'bindirgroup@@/bin must be owned by root' 'unitdirmissing@@/units is missing' 'unitdirlink@@/units exists and is not a real directory'
        'binlink@@/bin/ostyr-stack-watch exists and is not a regular file' 'bingroup@@/bin/ostyr-stack-watch must be a file owned by root'
        'servicelink@@.service exists and is not a regular file' 'servicegroup@@.service must be a file owned by root'
        'timerlink@@.timer exists and is not a regular file' 'timerowner@@.timer must be a file owned by root'
    )
    for entry in "${cases[@]}"; do
        case_name="${entry%%@@*}"
        fragment="${entry#*@@}"
        fresh
        break_clone "$case_name"
        before="$(tree_snapshot)"
        for argument in --check ''; do
            log="$(run_watch ${argument:+"$argument"})" && { printf 'accepted: %s %s\n' "$case_name" "$argument" >&2; ok=1; }
            grep -qF -- "$fragment" <<<"$log" || { printf 'no "%s" for %s\n' "$fragment" "$case_name" >&2; ok=1; }
            grep -qxF 'stack-watch: refused: nothing was changed' <<<"$log" || ok=1
        done
        [[ "$(tree_snapshot)" == "$before" && ! -e "$work/order.log" ]] || { printf 'something changed for %s\n' "$case_name" >&2; ok=1; }
    done
    [[ "$ok" -eq 0 ]]
}

odd_paths_are_refused() {
    local ok=0 name log argument newline_clone
    for name in 'a b' 'a%hb' 'a@b' 'a+b' $'a\nb' $'ab\n' 'a"b' 'a$b' 'é'; do
        fresh
        mkdir -p "$work/$name/deploy"
        cp -a "$clone" "$work/$name/deploy/compose"
        for argument in --check ''; do
            log="$("$work/$name/deploy/compose/stack-watch.sh" ${argument:+"$argument"} 2>&1)" && ok=1
            grep -qF 'the path of this directory must hold only letters' <<<"$log" || { printf 'not named: %q\n' "$name" >&2; ok=1; }
        done
        [[ ! -e "$work/order.log" && -z "$(find "$work/bin" "$work/units" -type f)" ]] || ok=1
    done
    fresh
    newline_clone="$clone"$'\n'
    mv "$clone" "$newline_clone"
    log="$("$newline_clone/stack-watch.sh" 2>&1)" && ok=1
    grep -qF 'the path of this directory must hold only letters' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

symlinked_clone_uses_the_physical_path() {
    local ok=0 log
    fresh
    ln -s "$work/ostyr" "$work/current"
    log="$("$work/current/deploy/compose/stack-watch.sh" 2>&1)" || ok=1
    files_are_installed || ok=1
    ! grep -rq current "$work/units" || ok=1
    fresh
    log="$(cd "$clone" && /bin/bash stack-watch.sh 2>&1)" || ok=1
    files_are_installed || ok=1
    [[ "$ok" -eq 0 ]]
}

binary_is_asked_for() {
    local ok=0 log
    fresh
    rm "$built"
    log="$(run_watch)" && ok=1
    grep -qxF 'stack-watch: run build.sh first: nothing was changed' <<<"$log" || ok=1
    [[ ! -e "$work/order.log" && -z "$(find "$work/bin" "$work/units" -type f)" ]] || ok=1
    log="$(run_watch --check)" || ok=1
    ln -s /bin/true "$built"
    log="$(run_watch)" && ok=1
    grep -qF 'host/ostyr-stack-watch exists and is not a regular file' <<<"$log" || ok=1
    rm "$built"
    printf x >"$built" && chmod 0775 "$built"
    log="$(run_watch)" && ok=1
    grep -qF 'host/ostyr-stack-watch must be a file owned by root' <<<"$log" || ok=1
    [[ ! -e "$work/order.log" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

check_writes_nothing() {
    local ok=0 before log
    fresh
    before="$(tree_snapshot)"
    log="$(run_watch --check)" || ok=1
    [[ "$log" == 'stack-watch: this clone can be watched' && "$(tree_snapshot)" == "$before" && ! -e "$work/order.log" ]] || ok=1
    rm -r "$work/ostyr/target"
    run_watch --check >/dev/null || ok=1
    [[ "$ok" -eq 0 ]]
}

unfinished_restore_is_refused() {
    local ok=0 before log kind
    for kind in file link; do
        fresh
        if [[ "$kind" == file ]]; then echo x >"$work/restore-marker"; else ln -s /none "$work/restore-marker"; fi
        before="$(tree_snapshot)"
        log="$(run_watch)" && ok=1
        [[ "$log" == 'stack-watch: a restore was begun here and is not finished: run restore.sh --start or restore.sh --discard-failed-restore, nothing was changed' ]] || ok=1
        [[ "$(tree_snapshot)" == "$before" && ! -e "$work/order.log" ]] || ok=1
        run_watch --check >/dev/null || ok=1
    done
    rm -f -- "$work/restore-marker"
    [[ "$ok" -eq 0 ]]
}

arguments_and_caller_are_checked() {
    local ok=0 log
    fresh
    log="$(run_watch --other)" && ok=1
    grep -qxF 'stack-watch: usage: stack-watch.sh [--check]' <<<"$log" || ok=1
    log="$(run_watch --check --check)" && ok=1
    grep -qxF 'stack-watch: usage: stack-watch.sh [--check]' <<<"$log" || ok=1
    log="$(setpriv --reuid 65534 --regid 65534 --clear-groups "$clone/stack-watch.sh" 2>&1)" && ok=1
    grep -qxF 'stack-watch: run as root' <<<"$log" || ok=1
    [[ ! -e "$work/order.log" ]] || ok=1
    log="$(CDPATH=/hostile PATH=/hostile:$PATH SYSTEMD_COLORS=1 DISCORD_WEBHOOK=1/hostile BASH_ENV=/hostile "$clone/stack-watch.sh" 2>&1)" || ok=1
    ! grep -qE 'hostile|SYSTEMD_COLORS' "$work/systemctl.env" || ok=1
    [[ "$ok" -eq 0 ]]
}

fails_with_the_timer_on() {
    local mode="$1" fragment="$2" log
    printf '%s' "$mode" >"$work/mode"
    log="$(run_watch)" && { printf 'accepted: %s\n' "$mode" >&2; return 1; }
    grep -qF -- "$fragment" <<<"$log" || { printf 'no "%s" for %s: %s\n' "$fragment" "$mode" "$log" >&2; return 1; }
    grep -qF "$NOT_PROVED" <<<"$(tail -n 3 <<<"$log" | head -n 1)" && [[ "$(tail -n 2 <<<"$log")" == "$NOT_PROVED_WORDS" ]] || return 1
    timer_is_on || { printf 'the timer is off after %s\n' "$mode" >&2; return 1; }
}

tolerated_results() {
    local ok=0 log
    fresh
    printf code3 >"$work/mode"
    log="$(run_watch)" || ok=1
    [[ "$log" == "$NO_WEBHOOK_LINE"$'\n'"$NO_WEBHOOK_WORDS" ]] && timer_is_on || ok=1
    fresh
    printf code4 >"$work/mode"
    log="$(run_watch)" || ok=1
    [[ "$log" == "$NOT_SENT_LINE" ]] && timer_is_on || ok=1
    [[ "$ok" -eq 0 ]]
}

other_results_fail() {
    local ok=0 entry
    for entry in 'code1@@ExecMainStatus=1 ' 'code5@@ExecMainStatus=5 ' 'code243@@ExecMainStatus=243 ' 'timeout@@Result=timeout ' 'signal3@@Result=signal ' 'hang@@systemctl start: 124'; do
        fresh
        fails_with_the_timer_on "${entry%%@@*}" "${entry#*@@}" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

failed_reload_is_named() {
    local ok=0
    fresh
    fails_with_the_timer_on reload 'systemctl daemon-reload failed' || ok=1
    fresh
    run_watch >/dev/null || return 1
    sed -i '/^NoNewPrivileges=/d' "$work/units/ostyr-stack-watch.service" "$work/sys/loaded.service"
    fails_with_the_timer_on reload 'systemctl daemon-reload failed' || ok=1
    files_are_installed || ok=1
    ! grep -q '^NoNewPrivileges=' "$work/sys/loaded.service" || ok=1
    [[ "$ok" -eq 0 ]]
}

run_without_a_reader() {
    local writer reader status=0
    mkfifo "$work/closed"
    exec {reader}<>"$work/closed"
    exec {writer}>"$work/closed"
    exec {reader}>&-
    env --default-signal=PIPE "$clone/stack-watch.sh" >&"$writer" 2>&1 {writer}>&- || status=$?
    exec {writer}>&-
    rm "$work/closed"
    printf '%s' "$status" >"$work/closed.status"
}

closed_output_leaves_the_timer_on() {
    local ok=0
    fresh
    run_without_a_reader
    timer_is_on && files_are_installed || { printf 'the timer is off after a first run nobody reads\n' >&2; ok=1; }
    [[ "$(cat "$work/closed.status")" -eq 141 ]] || ok=1
    fresh
    printf 'broken: 1\n' >>"$clone/config/stack-watch.yaml"
    run_without_a_reader
    timer_is_on || { printf 'the timer is off after a failure nobody reads\n' >&2; ok=1; }
    [[ "$(cat "$work/closed.status")" -eq 141 ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

stale_result_is_not_read() {
    local ok=0
    for mode_after in norun hang; do
        fresh
        printf code3 >"$work/mode"
        run_watch >/dev/null || ok=1
        fails_with_the_timer_on "$mode_after" 'the first run failed' || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

command_is_read_back() {
    local ok=0 mode
    for mode in dropinother dropinsecond dropinignore dropinargument; do
        fresh
        fails_with_the_timer_on "$mode" 'does not run exactly the installed command' || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

timer_is_read_back() {
    local ok=0 log entry mode
    for entry in 'inactive@@reads back enabled and inactive' 'disabled@@reads back disabled and active' 'enablefails@@reads back disabled and inactive'; do
        fresh
        mode="${entry%%@@*}"
        printf '%s' "$mode" >"$work/mode"
        log="$(run_watch)" && ok=1
        grep -qF -- "${entry#*@@}" <<<"$log" || ok=1
        ! grep -qF 'stack-watch: running' <<<"$log" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

settings_are_proved_accepted() {
    local ok=0
    fresh
    printf 'broken: 1\n' >>"$clone/config/stack-watch.yaml"
    fails_with_the_timer_on refused 'the settings file is refused' || ok=1
    fresh
    run_watch >/dev/null || ok=1
    grep -qF '"accepted":{"expected":["' "$work/run/state.json" || ok=1
    printf 'broken: 1\n' >>"$clone/config/stack-watch.yaml"
    fails_with_the_timer_on refused 'the settings file is refused' || ok=1
    grep -qF '"accepted":{"expected":["' "$work/run/state.json" || ok=1
    fresh
    sed -i -e '/^  - /d' -e 's/^expected:$/expected: []/' "$clone/config/stack-watch.yaml"
    fails_with_the_timer_on empty 'expected is empty: no missing service would be reported' || ok=1
    fresh
    fails_with_the_timer_on nostate 'state.json is missing' || ok=1
    [[ "$ok" -eq 0 ]]
}

running_service_is_stopped_first() {
    local ok=0
    fresh
    run_watch >/dev/null || return 1
    printf 'broken: 1\n' >>"$clone/config/stack-watch.yaml"
    printf activating >"$work/sys/active.ostyr-stack-watch.service"
    fails_with_the_timer_on refused 'the settings file is refused' || ok=1
    fresh
    run_watch >/dev/null || return 1
    printf active >"$work/sys/active.ostyr-stack-watch.service"
    fails_with_the_timer_on stuck 'ostyr-stack-watch.service cannot be stopped (it is active)' || ok=1
    fails_with_the_timer_on stucktimer 'ostyr-stack-watch.timer cannot be stopped (it is active)' || ok=1
    [[ "$ok" -eq 0 ]]
}

interrupted_run_leaves_the_timer_on() {
    local ok=0 log
    fresh
    run_watch >/dev/null || return 1
    printf killed >"$work/mode"
    log="$(run_watch)" && ok=1
    [[ -e "$work/killed" ]] && ! grep -qF -e 'stack-watch: running' -e "$NOT_PROVED" <<<"$log" || ok=1
    timer_is_on || ok=1
    fresh
    printf killedenable >"$work/mode"
    log="$(run_watch)" && ok=1
    [[ -e "$work/killed" ]] && ! grep -qF -e 'stack-watch: running' -e "$NOT_PROVED" <<<"$log" || ok=1
    timer_is_on || { printf 'the timer is off after a run ended while it enables the timer\n' >&2; ok=1; }
    fresh
    run_watch >/dev/null || return 1
    printf 'a newer program\n' >"$built"
    fails_with_the_timer_on racecopy 'ostyr-stack-watch could not be written' || ok=1
    [[ -z "$(find "$work/bin" "$work/units" -name '.ostyr-stage.*')" && -z "$(ls -A "$work/bin/ostyr-stack-watch")" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

production_values_are_pinned() {
    local line
    for line in 'readonly BIN_DIR=/usr/local/bin' 'readonly INSTALLED_BIN=/usr/local/bin/ostyr-stack-watch' 'readonly UNIT_DIR=/etc/systemd/system' 'readonly STATE_FILE=/run/ostyr-stack-watch/state.json' \
        'readonly SYSTEMCTL=/usr/bin/systemctl' 'readonly SYSTEMD_RUN_DIR=/run/systemd/system' 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180' 'readonly TIMEOUT_BIN=/usr/bin/timeout' \
        'readonly SYSTEMCTL_KILL_SECONDS=10' '    "$TIMEOUT_BIN" --kill-after="$SYSTEMCTL_KILL_SECONDS" "$SYSTEMCTL_TIMEOUT_SECONDS" "$SYSTEMCTL" "$@"' '    refuse_unsafe_directory / || return 1' \
        'readonly RESTORE_MARKER=/var/lib/ostyr-restore/started'; do
        [[ "$(grep -cxF -- "$line" "$SCRIPT_UNDER_TEST")" -eq 1 ]] || return 1
    done
    [[ "$(grep -c '"\$SYSTEMCTL"' "$SCRIPT_UNDER_TEST")" -eq 1 ]]
}

readonly FIRST="the first run stops, installs, reloads, starts and enables in this order, and the two units are byte for byte the expected ones"
readonly SECOND="a second run writes nothing"
readonly REPLACED="a changed binary, unit or mode is replaced"
readonly PLACES="an unsafe directory, settings file, build directory or destination is refused by name before anything is written, by --check too"
readonly PATHS="a path that would change the meaning of a unit is refused before anything is written"
readonly PHYSICAL="a clone reached through a symlink gives units with the physical path"
readonly BINARY="a missing binary names build.sh, an unsafe one is refused, and --check asks for none"
readonly RESTORING="an unfinished restore is refused by name before anything is written, and --check does not ask"
readonly CHECK_ONLY="--check accepts a good clone and writes nothing"
readonly CALLER="other arguments and a non-root caller are refused and the environment of the caller is dropped"
readonly TOLERATED="exit codes 3 and 4 succeed, each with its own line"
readonly OTHERS="every other result of the first run fails and leaves the timer on"
readonly RERUNS="seven runs in a row leave the timer on in spite of the start limit of systemd"
readonly STALE="the result of an earlier run is never read as the result of this one"
readonly COMMAND="a drop-in that changes the command fails"
readonly TIMER_ON="a timer that is not enabled and active fails"
readonly SETTINGS="a refused settings file and an empty expected list fail, over an older good state too"
readonly STOPPED="a run of the old settings is stopped first, and a unit that cannot be stopped fails"
readonly INTERRUPTED="an interrupted run and a failed write leave the timer on and no temporary file"
readonly RELOAD="a failed daemon-reload is named, on a first run and on an upgrade"
readonly UNREAD="a run whose output nobody reads leaves the timer on, after a failure too"
readonly PINNED="the production paths, the time limits and the check of / are pinned"

run_checks() {
    setup
    expect "$FIRST" first_run
    expect "$SECOND" second_run_writes_nothing
    expect "$REPLACED" changed_files_are_replaced
    expect "$PLACES" unsafe_places_are_refused
    expect "$PATHS" odd_paths_are_refused
    expect "$PHYSICAL" symlinked_clone_uses_the_physical_path
    expect "$BINARY" binary_is_asked_for
    expect "$CHECK_ONLY" check_writes_nothing
    expect "$RESTORING" unfinished_restore_is_refused
    expect "$CALLER" arguments_and_caller_are_checked
    expect "$TOLERATED" tolerated_results
    expect "$OTHERS" other_results_fail
    expect "$RELOAD" failed_reload_is_named
    expect "$UNREAD" closed_output_leaves_the_timer_on
    expect "$RERUNS" reruns_in_a_row_keep_the_timer
    expect "$STALE" stale_result_is_not_read
    expect "$COMMAND" command_is_read_back
    expect "$TIMER_ON" timer_is_read_back
    expect "$SETTINGS" settings_are_proved_accepted
    expect "$STOPPED" running_service_is_stopped_first
    expect "$INTERRUPTED" interrupted_run_leaves_the_timer_on
    expect "$PINNED" production_values_are_pinned
    rm -rf "$work"
}

run_mutant() {
    local name="$1" check="$2" old="$3" new="$4" mutated
    [[ -z "${STACK_WATCH_TEST_ONLY:-}" || "$name" =~ $STACK_WATCH_TEST_ONLY ]] || return 0
    count=$((count + 1))
    mutated="$(mktemp "$COMPOSE_DIR/../../target/stackwatch-mutant.XXXXXX")"
    if ! python3 -I "$TESTS_DIR/replace-once.py" "$SCRIPT_UNDER_TEST" "$mutated" "$old" "$new"; then
        printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
        failures=$((failures + 1))
    elif STACK_WATCH_TEST_CHECK="$check" STACK_WATCH_TEST_SCRIPT="$mutated" "$TESTS_DIR/stack-watch-test.sh" >"$mutated.log" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        failures=$((failures + 1))
    elif ! grep -qxF -- "FAIL $check" "$mutated.log"; then
        printf 'FAIL mutant %s: the check did not run to its end: %s\n' "$name" "$(tail -n 1 "$mutated.log")"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s refused by: %s\n' "$name" "$check"
    fi
    rm -f "$mutated" "$mutated.log"
}

run_mutants() {
    local count=0 line
    local type_line=$'Type=oneshot\nExecStart'
    mkdir -p "$COMPOSE_DIR/../../target"
    while IFS= read -r line; do
        run_mutant "unit_line_removed_${line%%=*}" "$FIRST" $'\n'"$line"$'\n' $'\n'
    done < <(sed -n '/^RuntimeDirectory=/,$p' "$EXPECTED_DIR/ostyr-stack-watch.service")
    run_mutant unit_requires_docker "$FIRST" "$type_line" $'Requires=docker.service\n'"$type_line"
    run_mutant unit_after_docker "$FIRST" $'!$RESTORE_MARKER\n\n[Service]' $'!$RESTORE_MARKER\nAfter=docker.service\n\n[Service]'
    run_mutant unit_after_network "$FIRST" $'!$RESTORE_MARKER\n\n[Service]' $'!$RESTORE_MARKER\nAfter=network-online.target\n\n[Service]'
    run_mutant unit_wants_network "$FIRST" $'!$RESTORE_MARKER\n\n[Service]' $'!$RESTORE_MARKER\nWants=network-online.target\n\n[Service]'
    run_mutant unit_timeout_longer "$FIRST" 'TimeoutStartSec=150' 'TimeoutStartSec=150000'
    run_mutant unit_timeout_as_before "$FIRST" 'TimeoutStartSec=150' 'TimeoutStartSec=90'
    run_mutant unit_runs_in_a_restore "$FIRST" $'ConditionPathExists=!$RESTORE_MARKER\n' ''
    run_mutant restore_unseen "$RESTORING" 'if [ -e "$RESTORE_MARKER" ] || [ -L "$RESTORE_MARKER" ]; then' 'if false; then'
    run_mutant restore_link_unseen "$RESTORING" ' || [ -L "$RESTORE_MARKER" ]; then' '; then'
    run_mutant unit_other_credential "$FIRST" 'LoadCredential=discord:$WEBHOOK_FILE' 'LoadCredential=discord:$COMPOSE_DIR/secrets/store.key'
    run_mutant unit_credential_removed "$FIRST" $'LoadCredential=discord:$WEBHOOK_FILE\n' ''
    run_mutant timer_slower "$FIRST" 'OnCalendar=minutely' 'OnCalendar=hourly'
    run_mutant timer_accuracy_dropped "$FIRST" $'AccuracySec=5s\n' ''
    run_mutant order_start_before_reload "$FIRST" 'reload_units && read_back_command && run_once && read_back_state' 'run_once && reload_units && read_back_command && read_back_state'
    run_mutant order_enable_first "$FIRST" $'refresh_and_run || outcome=1\n' $'enable_timer || true\nrefresh_and_run || outcome=1\n'
    run_mutant binary_mode_wide "$FIRST" 'install_file "$INSTALLED_BIN" 755' 'install_file "$INSTALLED_BIN" 777'
    run_mutant identical_rewritten "$SECOND" 'if [ -f "$destination" ] && "$@" 2>/dev/null | cmp' 'if false && "$@" | cmp'
    run_mutant comparison_not_quiet "$REPLACED" '"$@" 2>/dev/null | cmp' '"$@" | cmp'
    run_mutant identical_always "$REPLACED" '"$@" 2>/dev/null | cmp -s - "$destination" &&' 'true &&'
    run_mutant mode_not_compared "$REPLACED" ' && [ "$(stat -c %u:%g:%a "$destination")" = "0:0:$mode" ]; then' '; then'
    run_mutant root_directory_only "$PLACES" 'require_present "$path" && refuse_unsafe_directory "$path" || return 1' 'require_present "$path" || return 1'
    run_mutant config_left_out "$PLACES" '"${COMPOSE_DIR#/}/config"' '"${COMPOSE_DIR#/}"'
    run_mutant sticky_exempted "$PLACES" 'if [ "${owner_mode%%:*}" != 0 ] ||' 'if [[ "$owner_mode" == 0:1777 ]]; then return 0; fi; if [ "${owner_mode%%:*}" != 0 ] ||'
    run_mutant settings_unchecked "$PLACES" 'require_present "$SETTINGS_FILE" && refuse_unsafe_destination "$SETTINGS_FILE"' 'require_present "$SETTINGS_FILE"'
    run_mutant settings_may_be_missing "$PLACES" 'require_present "$SETTINGS_FILE" && refuse_unsafe_destination' 'refuse_unsafe_destination'
    run_mutant directory_may_be_missing "$PLACES" 'require_present "$path" && refuse_unsafe_directory "$path"' 'refuse_unsafe_directory "$path"'
    run_mutant target_unchecked "$PLACES" 'refuse_unsafe_directory "$REPO_DIR/target" &&' 'true &&'
    run_mutant deploy_compose_unchecked "$PLACES" 'refuse_unsafe_directory "$REPO_DIR/target/deploy-compose" &&' 'true &&'
    run_mutant host_dir_unchecked "$PLACES" 'refuse_unsafe_directory "${BUILT_BIN%/*}"' 'true'
    run_mutant systemd_unchecked "$PLACES" 'if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then' 'if false; then'
    run_mutant bin_dir_may_be_missing "$PLACES" 'require_present "$BIN_DIR" &&' 'true &&'
    run_mutant bin_dir_unchecked "$PLACES" 'refuse_unsafe_directory "$BIN_DIR" &&' 'true &&'
    run_mutant unit_dir_may_be_missing "$PLACES" 'require_present "$UNIT_DIR" &&' 'true &&'
    run_mutant unit_dir_unchecked "$PLACES" 'refuse_unsafe_directory "$UNIT_DIR" \' 'true \'
    run_mutant binary_destination_unchecked "$PLACES" 'refuse_unsafe_destination "$INSTALLED_BIN" &&' 'true &&'
    run_mutant service_destination_unchecked "$PLACES" 'refuse_unsafe_destination "$UNIT_DIR/$SERVICE" &&' 'true &&'
    run_mutant timer_destination_unchecked "$PLACES" 'refuse_unsafe_destination "$UNIT_DIR/$TIMER"' 'true'
    run_mutant path_grammar_removed "$PATHS" 'if [[ ! $COMPOSE_DIR =~ $PATH_RE ]]; then' 'if false; then'
    run_mutant path_grammar_unanchored "$PATHS" "readonly PATH_RE='^/[A-Za-z0-9._/-]+\$'" "readonly PATH_RE='^/[A-Za-z0-9._/-]+'"
    run_mutant path_grammar_percent "$PATHS" "readonly PATH_RE='^/[A-Za-z0-9._/-]+\$'" "readonly PATH_RE='^/[A-Za-z0-9._/%-]+\$'"
    run_mutant logical_path "$PHYSICAL" 'cd -P --' 'cd -L --'
    run_mutant binary_not_asked_for "$BINARY" 'require_present "$BUILT_BIN" || fail' 'true || fail'
    run_mutant binary_unchecked "$BINARY" 'refuse_unsafe_destination "$BUILT_BIN" || fail' 'true || fail'
    run_mutant check_goes_on "$CHECK_ONLY" 'if [ "$check_only" -eq 1 ]; then' 'if false; then'
    run_mutant no_root "$CALLER" '[ "$(id -u)" -eq 0 ] || fail "run as root"' 'true'
    run_mutant environment_kept "$CALLER" 'exec /usr/bin/env -i ' 'exec /usr/bin/env '
    run_mutant no_webhook_silent "$TOLERATED" ', but no webhook is set: nobody is told (see README, Discord alerts)' ''
    run_mutant no_webhook_words_dropped "$TOLERATED" $'    echo "La surveillance marche, mais elle ne peut prévenir personne : aucun salon Discord n\'est réglé. Suivez « Discord alerts » dans deploy/compose/README.md."\n' ''
    run_mutant not_proved_words_dropped "$OTHERS" $'    echo "The watch of Ostyr did not start: a failure would not be reported. The cause is above, or in \\"journalctl -u $SERVICE\\"." >&2\n' ''
    run_mutant not_proved_exits_0 "$OTHERS" $'dans « journalctl -u $SERVICE »." >&2\n    exit 1' $'dans « journalctl -u $SERVICE »." >&2\n    exit 0'
    run_mutant not_sent_silent "$TOLERATED" ', but a message could not be sent: it is tried again (see journalctl -u $SERVICE)' ''
    run_mutant not_sent_fails "$TOLERATED" 'for watch_status in "$WEBHOOK_STATUS" "$UNSENT_STATUS"; do' 'for watch_status in "$WEBHOOK_STATUS"; do'
    run_mutant every_code_accepted "$OTHERS" 'if grep -qx "ExecMainStatus=$watch_status" <<<"$facts"; then' 'if true; then'
    run_mutant code_prefix_accepted "$OTHERS" 'grep -qx "ExecMainStatus=$watch_status"' 'grep -q "ExecMainStatus=.*$watch_status"'
    run_mutant signal_accepted "$OTHERS" "grep -qx 'Result=exit-code' <<<\"\$facts\" && grep -qx 'ExecMainCode=1' <<<\"\$facts\"" 'true'
    run_mutant start_unbounded "$PINNED" 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180' 'readonly SYSTEMCTL_TIMEOUT_SECONDS=180000'
    run_mutant kill_after_removed "$PINNED" ' --kill-after="$SYSTEMCTL_KILL_SECONDS"' ''
    run_mutant kill_after_longer "$PINNED" 'readonly SYSTEMCTL_KILL_SECONDS=10' 'readonly SYSTEMCTL_KILL_SECONDS=10000'
    run_mutant root_unchecked "$PINNED" $'    refuse_unsafe_directory / || return 1\n' ''
    run_mutant reload_failure_ignored "$RELOAD" 'reload_units && read_back_command' '{ reload_units || true; } && read_back_command'
    run_mutant reload_failure_unnamed "$RELOAD" $'        say "systemctl daemon-reload failed: systemd would still run the units of the earlier installation"\n' ''
    run_mutant enable_prints "$UNREAD" 'enable --quiet --now' 'enable --now'
    run_mutant unread_failure_without_trap "$UNREAD" $'trap enable_timer EXIT\n' $'\n'
    run_mutant start_failure_ignored "$OTHERS" '|| start_status=$?' '|| true'
    run_mutant timer_limit_kept "$RERUNS" 'systemctl_bounded reset-failed "$TIMER" 2>/dev/null || true' 'true'
    run_mutant stale_result_kept "$STALE" 'systemctl_bounded reset-failed "$SERVICE" 2>/dev/null || true' 'true'
    run_mutant timed_out_start_read "$STALE" 'if [ "$start_status" -eq 1 ] && grep -qx '"'Result=exit-code'"' <<<"$facts" && ' 'if '
    run_mutant command_not_read_back "$COMMAND" ' && read_back_command && run_once' ' && run_once'
    run_mutant command_count_unchecked "$COMMAND" 'if [ "$(wc -l <<<"$shown")" -ne 1 ] || ' 'if '
    run_mutant command_text_unchecked "$COMMAND" ' || [[ $shown != "$EXEC_TEXT"* ]]; then' '; then'
    run_mutant timer_not_read_back "$TIMER_ON" 'read_back_timer || outcome=1' 'true'
    run_mutant timer_enabled_unread "$TIMER_ON" 'if [ "$enabled" != enabled ] || ' 'if '
    run_mutant timer_active_unread "$TIMER_ON" ' || [ "$active" != active ]; then' '; then'
    run_mutant state_not_read "$SETTINGS" 'run_once && read_back_state' 'run_once'
    run_mutant accepted_read_alone "$SETTINGS" 'if [[ ! $state =~ $SETTINGS_ACCEPTED_RE ]]; then' 'if false; then'
    run_mutant expected_unread "$SETTINGS" 'if [[ ! $state =~ $EXPECTED_NAMES_RE ]]; then' 'if false; then'
    run_mutant state_other_record "$SETTINGS" "'\"\\(settings\\)\":\\{[^}]*\"serving_since\"" "'\"\\(settings\\)\":\\{.*\"serving_since\""
    run_mutant service_not_stopped "$STOPPED" 'stop_unit "$TIMER" && stop_unit "$SERVICE" || return 1' 'stop_unit "$TIMER" || return 1'
    run_mutant timer_not_stopped "$FIRST" 'stop_unit "$TIMER" && stop_unit "$SERVICE" || return 1' 'stop_unit "$SERVICE" || return 1'
    run_mutant stop_not_read_back "$STOPPED" 'if [ "$state" != inactive ] && [ "$state" != failed ]; then' 'if false; then'
    run_mutant no_trap "$INTERRUPTED" $'trap enable_timer EXIT\n' $'\n'
    run_mutant trap_removed_before_enable "$INTERRUPTED" $'enable_timer || outcome=1\ntrap - EXIT\n' $'trap - EXIT\nenable_timer || outcome=1\n'
    run_mutant move_into_a_directory "$INTERRUPTED" 'mv -T "$staged" "$destination"' 'mv "$staged" "$destination"'
    run_mutant stage_left_behind "$INTERRUPTED" $'        rm -f "$staged"\n' ''
    run_mutant timer_off_after_a_failure "$OTHERS" $'refresh_and_run || outcome=1\n' $'refresh_and_run || { trap - EXIT; fail "the watch is not proved to work"; }\n'
    run_mutant failure_forgotten "$OTHERS" $'refresh_and_run || outcome=1\n' $'refresh_and_run || true\n'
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
