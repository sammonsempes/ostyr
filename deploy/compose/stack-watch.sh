#!/bin/bash -p
# Usage: sudo deploy/compose/stack-watch.sh            (root, on the server, after build.sh and with the stack up)
#        sudo deploy/compose/stack-watch.sh --check    (only the refusals: writes nothing, does not ask for the binary)
# Installs or refreshes /usr/local/bin/ostyr-stack-watch, ostyr-stack-watch.service and ostyr-stack-watch.timer (an identical file is left alone), runs the watch once,
# reads its result back and leaves the timer enabled and active, after a failure too. The settings are config/stack-watch.yaml, the webhook secrets/oncall_discord_webhook.
set -euo pipefail
PATH=/usr/bin:/bin
unset CDPATH
source_path="${BASH_SOURCE[0]}"
[[ $source_path == */* ]] || source_path="./$source_path"
cd -P -- "${source_path%/*}/"
COMPOSE_DIR="$PWD"
readonly COMPOSE_DIR
if [ "${OSTYR_STACK_WATCH_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_STACK_WATCH_CLEAN=1 /bin/bash -p "$COMPOSE_DIR/${source_path##*/}" "$@"
fi
export LC_ALL=C
umask 022

readonly SETTINGS_FILE="$COMPOSE_DIR/config/stack-watch.yaml"
readonly WEBHOOK_FILE="$COMPOSE_DIR/secrets/oncall_discord_webhook"
readonly REPO_DIR="${COMPOSE_DIR%/*/*}"
readonly BUILT_BIN="$REPO_DIR/target/deploy-compose/host/ostyr-stack-watch"
readonly BIN_DIR=/usr/local/bin
readonly INSTALLED_BIN=/usr/local/bin/ostyr-stack-watch
readonly UNIT_DIR=/etc/systemd/system
readonly SERVICE=ostyr-stack-watch.service
readonly TIMER=ostyr-stack-watch.timer
readonly STATE_FILE=/run/ostyr-stack-watch/state.json
readonly CREDENTIALS_DIR=/run/credentials/ostyr-stack-watch.service
readonly SYSTEMCTL=/usr/bin/systemctl
readonly TIMEOUT_BIN=/usr/bin/timeout
readonly SYSTEMD_RUN_DIR=/run/systemd/system
readonly SYSTEMCTL_TIMEOUT_SECONDS=180
readonly SYSTEMCTL_KILL_SECONDS=10
readonly STAGE_TEMPLATE=.ostyr-stage.XXXXXX
readonly GROUP_OTHER_WRITE=$((8#022))
readonly PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly WEBHOOK_STATUS=3
readonly UNSENT_STATUS=4
readonly EXEC_COMMAND="$INSTALLED_BIN $SETTINGS_FILE $STATE_FILE $CREDENTIALS_DIR"
readonly EXEC_TEXT="ExecStart={ path=$INSTALLED_BIN ; argv[]=$EXEC_COMMAND ; ignore_errors=no ; "
readonly SETTINGS_ACCEPTED_RE='"\(settings\)":\{[^}]*"serving_since":[0-9]+[,}]'
readonly EXPECTED_NAMES_RE='"accepted":\{"expected":\["'
readonly CHECK_FLAG=--check
readonly RESTORE_MARKER=/var/lib/ostyr-restore/started

fail() {
    echo "stack-watch: $1" >&2
    exit 1
}

say() {
    echo "stack-watch: $1" >&2
}

check_only=0
if [ $# -eq 1 ] && [ "$1" = "$CHECK_FLAG" ]; then
    check_only=1
elif [ $# -ne 0 ]; then
    fail "usage: stack-watch.sh [$CHECK_FLAG]"
fi
readonly check_only
[ "$(id -u)" -eq 0 ] || fail "run as root"

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "stack-watch: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "stack-watch: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "stack-watch: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "stack-watch: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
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

check_build_directories() {
    refuse_unsafe_directory "$REPO_DIR/target" && refuse_unsafe_directory "$REPO_DIR/target/deploy-compose" && refuse_unsafe_directory "${BUILT_BIN%/*}"
}

check_host() {
    if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then
        say "$SYSTEMD_RUN_DIR is not a directory: this host does not run systemd"
        return 1
    fi
    require_present "$BIN_DIR" && refuse_unsafe_directory "$BIN_DIR" && require_present "$UNIT_DIR" && refuse_unsafe_directory "$UNIT_DIR" \
        && refuse_unsafe_destination "$INSTALLED_BIN" && refuse_unsafe_destination "$UNIT_DIR/$SERVICE" && refuse_unsafe_destination "$UNIT_DIR/$TIMER"
}

render_service() {
    cat <<UNIT
[Unit]
Description=Ostyr watch of the platform services
ConditionPathExists=!$RESTORE_MARKER

[Service]
Type=oneshot
ExecStart=$EXEC_COMMAND
LoadCredential=discord:$WEBHOOK_FILE
RuntimeDirectory=ostyr-stack-watch
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
TimeoutStartSec=150
UMask=0077
SyslogLevel=notice
LogLevelMax=notice
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=256M
TasksMax=64
UNIT
}

render_timer() {
    cat <<'UNIT'
[Unit]
Description=Ostyr watch of the platform services, every minute

[Timer]
OnCalendar=minutely
AccuracySec=5s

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

run_once() {
    local start_status=0 output facts
    systemctl_bounded reset-failed "$SERVICE" 2>/dev/null || true
    output="$(systemctl_bounded start "$SERVICE" 2>&1)" || start_status=$?
    if [ "$start_status" -eq 0 ]; then
        watch_status=0
        return 0
    fi
    facts="$(systemctl_bounded show -p Result -p ExecMainCode -p ExecMainStatus "$SERVICE")" || return 1
    if [ "$start_status" -eq 1 ] && grep -qx 'Result=exit-code' <<<"$facts" && grep -qx 'ExecMainCode=1' <<<"$facts"; then
        for watch_status in "$WEBHOOK_STATUS" "$UNSENT_STATUS"; do
            if grep -qx "ExecMainStatus=$watch_status" <<<"$facts"; then
                return 0
            fi
        done
    fi
    say "the first run failed ($(tr '\n' ' ' <<<"$facts")systemctl start: $start_status): $output"
    return 1
}

read_back_state() {
    local state
    require_present "$STATE_FILE" || return 1
    state="$(cat "$STATE_FILE")" || return 1
    if [[ ! $state =~ $SETTINGS_ACCEPTED_RE ]]; then
        say "the settings file is refused: $SETTINGS_FILE (journalctl -u $SERVICE names the reason)"
        return 1
    fi
    if [[ ! $state =~ $EXPECTED_NAMES_RE ]]; then
        say "expected is empty: no missing service would be reported ($SETTINGS_FILE)"
        return 1
    fi
}

refresh_and_run() {
    stop_unit "$TIMER" && stop_unit "$SERVICE" || return 1
    install_file "$INSTALLED_BIN" 755 cat "$BUILT_BIN" && install_file "$UNIT_DIR/$SERVICE" 644 render_service && install_file "$UNIT_DIR/$TIMER" 644 render_timer || return 1
    reload_units && read_back_command && run_once && read_back_state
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

check_clone && check_build_directories && check_host || fail "refused: nothing was changed"
if [ "$check_only" -eq 1 ]; then
    echo "stack-watch: this clone can be watched"
    exit 0
fi
if [ -e "$RESTORE_MARKER" ] || [ -L "$RESTORE_MARKER" ]; then
    fail "a restore was begun here and is not finished: run restore.sh --start or restore.sh --discard-failed-restore, nothing was changed"
fi
require_present "$BUILT_BIN" || fail "run build.sh first: nothing was changed"
refuse_unsafe_destination "$BUILT_BIN" || fail "refused: nothing was changed"

watch_status=1
outcome=0
trap enable_timer EXIT
refresh_and_run || outcome=1
enable_timer || outcome=1
trap - EXIT
read_back_timer || outcome=1
[ "$outcome" -eq 0 ] || {
    say "the watch is not proved to work: see the lines above and journalctl -u $SERVICE"
    echo "The watch of Ostyr did not start: a failure would not be reported. The cause is above, or in \"journalctl -u $SERVICE\"." >&2
    echo "La surveillance d'Ostyr n'a pas démarré : une panne ne serait pas signalée. La cause est au-dessus ou dans « journalctl -u $SERVICE »." >&2
    exit 1
}
case "$watch_status" in
0) echo "stack-watch: running" ;;
"$WEBHOOK_STATUS")
    echo "stack-watch: running, but no webhook is set: nobody is told (see README, Discord alerts)"
    echo "The watch works, but it can tell nobody: no Discord channel is set. Follow \"Discord alerts\" in deploy/compose/README.md."
    echo "La surveillance marche, mais elle ne peut prévenir personne : aucun salon Discord n'est réglé. Suivez « Discord alerts » dans deploy/compose/README.md."
    ;;
"$UNSENT_STATUS") echo "stack-watch: running, but a message could not be sent: it is tried again (see journalctl -u $SERVICE)" ;;
*) fail "unknown result $watch_status" ;;
esac
