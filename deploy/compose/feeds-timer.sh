#!/bin/bash -p
# Usage: sudo deploy/compose/feeds-timer.sh            (root, on the server, with the stack up)
#        sudo deploy/compose/feeds-timer.sh --check    (only the refusals: writes nothing)
# Installs or refreshes ostyr-feeds.service and ostyr-feeds.timer (an identical file is left alone), leaves the timer enabled and active, after a failure too, and begins one run of fetch-feeds.sh
# without waiting for it: one archive may take an hour. A run that is under way is left alone.
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_FEEDS_TIMER_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_FEEDS_TIMER_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 022

readonly SETTINGS_FILE="$COMPOSE_DIR/config/intel-feeds.yaml"
readonly UNIT_DIR=/etc/systemd/system
readonly SERVICE=ostyr-feeds.service
readonly TIMER=ostyr-feeds.timer
readonly SYSTEMCTL=/usr/bin/systemctl
readonly TIMEOUT_BIN=/usr/bin/timeout
readonly SYSTEMD_RUN_DIR=/run/systemd/system
readonly SYSTEMCTL_TIMEOUT_SECONDS=180
readonly SYSTEMCTL_KILL_SECONDS=10
readonly STAGE_TEMPLATE=.ostyr-stage.XXXXXX
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly EXEC_COMMAND="$COMPOSE_DIR/fetch-feeds.sh"
readonly EXEC_TEXT="ExecStart={ path=$EXEC_COMMAND ; argv[]=$EXEC_COMMAND ; ignore_errors=no ; "
# Above every limit of fetch-feeds.sh together (tests/static-test.sh adds them up).
readonly UNIT_START_SECONDS=14400
readonly CHECK_FLAG=--check

fail() {
    echo "feeds-timer: $1" >&2
    exit 1
}

say() {
    echo "feeds-timer: $1" >&2
}

check_only=0
if [ $# -eq 1 ] && [ "$1" = "$CHECK_FLAG" ]; then
    check_only=1
elif [ $# -ne 0 ]; then
    fail "usage: feeds-timer.sh [$CHECK_FLAG]"
fi
readonly check_only
[ "$(id -u)" -eq 0 ] || fail "run as root"

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "feeds-timer: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "feeds-timer: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "feeds-timer: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "feeds-timer: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

require_present() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        say "$1 is missing"
        return 1
    fi
}

check_clone() {
    local path="" part
    local -a parts
    if [[ ! $COMPOSE_DIR =~ $PATH_RE ]]; then
        say "the path of this directory must hold only letters, digits, '.', '_', '-' and '/': anything else changes the meaning of a unit file"
        return 1
    fi
    refuse_unsafe_directory / || return 1
    IFS=/ read -r -a parts <<<"${COMPOSE_DIR#/}/config"
    for part in "${parts[@]}"; do
        path="$path/$part"
        require_present "$path" && refuse_unsafe_directory "$path" || return 1
    done
    require_present "$SETTINGS_FILE" && refuse_unsafe_destination "$SETTINGS_FILE"
}

check_host() {
    if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then
        say "$SYSTEMD_RUN_DIR is not a directory: this host does not run systemd"
        return 1
    fi
    require_present "$EXEC_COMMAND" && refuse_unsafe_destination "$EXEC_COMMAND" && require_present "$UNIT_DIR" && refuse_unsafe_directory "$UNIT_DIR" \
        && refuse_unsafe_destination "$UNIT_DIR/$SERVICE" && refuse_unsafe_destination "$UNIT_DIR/$TIMER"
}

render_service() {
    cat <<UNIT
[Unit]
Description=Ostyr feeds of known vulnerabilities and threats

[Service]
Type=oneshot
ExecStart=$EXEC_COMMAND
TimeoutStartSec=$UNIT_START_SECONDS
UNIT
}

render_timer() {
    cat <<'UNIT'
[Unit]
Description=Ostyr feeds of known vulnerabilities and threats, every day

[Timer]
OnCalendar=*-*-* 05:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT
}

install_file() {
    local destination="$1" mode="$2" staged
    shift 2
    if [ -f "$destination" ] && "$@" 2>/dev/null | cmp -s - "$destination" && [ "$(stat -c %u:%g:%a "$destination")" = "0:0:$mode" ]; then
        return 0
    fi
    staged="$(mktemp "${destination%/*}/$STAGE_TEMPLATE")" || return 1
    "$@" >"$staged" && chown root:root "$staged" && chmod "$mode" "$staged" && mv -T "$staged" "$destination" || {
        rm -f "$staged"
        say "$destination could not be written"
        return 1
    }
}

systemctl_bounded() {
    "$TIMEOUT_BIN" --kill-after="$SYSTEMCTL_KILL_SECONDS" "$SYSTEMCTL_TIMEOUT_SECONDS" "$SYSTEMCTL" "$@"
}

stop_unit() {
    local state
    systemctl_bounded stop "$1" 2>/dev/null || true
    state="$(systemctl_bounded show -p ActiveState --value "$1")" || return 1
    if [ "$state" != inactive ] && [ "$state" != failed ]; then
        say "$1 cannot be stopped (it is $state)"
        return 1
    fi
}

read_back_command() {
    local shown
    shown="$(systemctl_bounded show -p ExecStart "$SERVICE")" || return 1
    if [ "$(wc -l <<<"$shown")" -ne 1 ] || [[ $shown != "$EXEC_TEXT"* ]]; then
        say "$SERVICE does not run exactly the installed command (a drop-in changes ExecStart: systemctl cat $SERVICE)"
        return 1
    fi
}

reload_units() {
    systemctl_bounded daemon-reload || {
        say "systemctl daemon-reload failed: systemd would still run the units of the earlier installation"
        return 1
    }
}

set_up_units() {
    stop_unit "$TIMER" && install_file "$UNIT_DIR/$SERVICE" 644 render_service && install_file "$UNIT_DIR/$TIMER" 644 render_timer && reload_units && read_back_command
}

begin_run() {
    systemctl_bounded reset-failed "$SERVICE" 2>/dev/null || true
    systemctl_bounded start --no-block "$SERVICE"
}

enable_timer() {
    systemctl_bounded reset-failed "$TIMER" 2>/dev/null || true
    systemctl_bounded enable --quiet --now "$TIMER"
}

read_back_timer() {
    local enabled active
    enabled="$(systemctl_bounded is-enabled "$TIMER")" || true
    active="$(systemctl_bounded is-active "$TIMER")" || true
    if [ "$enabled" != enabled ] || [ "$active" != active ]; then
        say "$TIMER reads back $enabled and $active, not enabled and active"
        return 1
    fi
}

check_clone && check_host || fail "refused: nothing was changed"
if [ "$check_only" -eq 1 ]; then
    echo "feeds-timer: this clone can fetch its feeds each day"
    exit 0
fi

outcome=0
trap enable_timer EXIT
set_up_units || outcome=1
enable_timer || outcome=1
trap - EXIT
read_back_timer || outcome=1
[ "$outcome" -eq 0 ] || fail "the feeds are not proved to be fetched each day: see the lines above and journalctl -u $SERVICE"
begin_run || fail "the first run cannot be started: see journalctl -u $SERVICE"
echo "feeds-timer: the feeds are fetched each day after 5:00, and a first run is in progress: journalctl -fu $SERVICE"
