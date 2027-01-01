#!/bin/bash -p
# Usage: deploy/agent-linux/install.sh [--restart-running] [--reset-settings] [--release-keys <file> --release-keys-digest <64 lowercase hex>] [--with-remote-desktop <endpoint binary> <rendezvous host:port> <relay host:port> <hbbs key file> [--keep-peer-id]] <stage dir> [<bundle dir> <bundle sha256>]      (as root, on the endpoint; the stage is the output of build.sh)
#        deploy/agent-linux/install.sh --uninstall-remote-desktop
#        deploy/agent-linux/install.sh --replace-keys <bundle dir> <bundle sha256>
# R02K1B: --replace-keys (no stage, nothing else with it) puts the command-keys.yaml of a newer bundle on an installed, running agent, waits for the line in which the agent says that it took
# the file, and puts the old file back when it does not come. Nothing else is written and nothing is restarted; see "Command keys" in README.md.
# R02K2AL: a keys file holds three keys (19 lines) or six (37), always the first rows of KEY_IDS. A bundle that adds keys is refused while an agent that this run does not restart is running, a
# bundle with fewer keys than the installed file is refused always, and a full install ends with what the agent says of its keys.
# RD3B-S4D: --with-remote-desktop (bundle form only) also installs the patched RustDesk endpoint, its unit and root's endpoint configuration; see the "Remote desktop endpoint" section of README.md. Without the flag nothing about the endpoint is read or written.
# LA4CR: --release-keys (bundle form only) also installs the owner's public release keys as /etc/ostyr/release-keys.yaml and never replaces a different file there; see the "Release keys" section of README.md. Without the option nothing about that file is read, written or printed.
# R01AX7: an update keeps the owner's linux.yaml: the sections this script does not write, byte for byte, and what he switched off. What it cannot keep is named and a copy of the file is
# made; a form it does not read stops it before any write (--reset-settings goes on with a fresh file and keeps a copy). See "What an update keeps" in README.md.
# SHA256SUMS must name exactly the two installed files, one line each (checked on the copy before sha256sum -c, which ignores lines it cannot read). The kernel object is inside the program
# (R01AU11): a stage of the old form, with a separate exec.o, is refused, and an exec.o already on the machine is left as it is (a program kept for a rollback may read it).
# The stage must be owned by root and writable by root only at every level, itself and every ancestor included; it is refused by name otherwise.
# It is first copied into a fresh root-owned 0700 directory; the copy is checked (entry types, owners, modes, links, sizes, SHA256SUMS) and the
# installation reads only the copy. Files are written beside their name and moved over it, root:root 0644 or 0755, then the owner and mode of every
# path the agent checks is printed. The interpreter is /bin/bash -p and PATH is fixed first (no BASH_ENV, imported function or caller PATH reaches it). AGENT_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
# With a bundle (T1054, backlog/V0.md) the bundle is checked like the stage and copied to its own root 0700 directory: exactly agent.crt agent.key
# platform-ca.pem enrol.yaml, the manifest digest recomputed on the copy, enrol.yaml by regexes, certificate and key cross-checked with openssl. Only when
# stage and bundle are valid is anything written: the settings, the credentials, /var/lib/ostyr-agent and the ostyr-agent-linux.service unit with its rollback timer, and the
# service is started; one lock in /run/ostyr-agent-install serialises every run, the uninstall included (LA4CU1); nothing is changed while the agent's own update runs or waits for its confirmation (LA4CU2); a running refuse-stop agent keeps its old binary unless --restart-running (first argument) kills it for systemd to restart. Without a bundle only the binary and the licence of its kernel object are installed (the lab profile does that).
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

fail() {
    echo "agent-linux-install: $1" >&2
    exit 1
}

readonly USAGE="usage: install.sh [--restart-running] [--reset-settings] [--release-keys <file> --release-keys-digest <64 lowercase hex>] [--with-remote-desktop <binary> <rendezvous host:port> <relay host:port> <key file> [--keep-peer-id]] <stage dir> [<bundle dir> <bundle sha256>] (the options need a bundle and come first, in this order)"
readonly UNINSTALL_USAGE="usage: install.sh --uninstall-remote-desktop (no other argument)"
readonly REPLACE_USAGE="usage: install.sh --replace-keys <bundle dir> <bundle sha256> (no other argument)"
MODE_REPLACE=0
RESTART_RUNNING=0
RESET_SETTINGS=0
RELEASE_ENABLED=0
RELEASE_FILE_ARG=""
RELEASE_DIGEST_ARG=""
RD_ENABLED=0
RD_KEEP_PEER_ID=0
RD_EXECUTABLE_ARG=""
RD_RENDEZVOUS_ARG=""
RD_RELAY_ARG=""
RD_KEY_ARG=""
if [ "${1:-}" = --uninstall-remote-desktop ]; then
    [ $# -eq 1 ] || fail "$UNINSTALL_USAGE"
    MODE_UNINSTALL=1
elif [ "${1:-}" = --replace-keys ]; then
    { [ $# -eq 3 ] && [[ $2 != --* ]] && [[ $3 != --* ]]; } || fail "$REPLACE_USAGE"
    MODE_UNINSTALL=0
    MODE_REPLACE=1
    shift
    set -- "" "$@"
else
    MODE_UNINSTALL=0
    if [ "${1:-}" = --restart-running ]; then
        RESTART_RUNNING=1
        shift
    fi
    if [ "${1:-}" = --reset-settings ]; then
        RESET_SETTINGS=1
        shift
    fi
    if [ "${1:-}" = --release-keys ]; then
        { [ $# -ge 4 ] && [ "$3" = --release-keys-digest ]; } || fail "$USAGE"
        RELEASE_ENABLED=1
        RELEASE_FILE_ARG="$2"
        RELEASE_DIGEST_ARG="$4"
        [[ $RELEASE_DIGEST_ARG =~ ^[0-9a-f]{64}$ ]] || fail "the release keys digest is not 64 lowercase hex digits"
        shift 4
    fi
    for argument in "$@"; do
        [[ $argument != --release-key* ]] || fail "$USAGE"
    done
    if [ "${1:-}" = --with-remote-desktop ]; then
        [ $# -ge 5 ] || fail "$USAGE"
        RD_ENABLED=1
        RD_EXECUTABLE_ARG="$2"
        RD_RENDEZVOUS_ARG="$3"
        RD_RELAY_ARG="$4"
        RD_KEY_ARG="$5"
        shift 5
        if [ "${1:-}" = --keep-peer-id ]; then
            RD_KEEP_PEER_ID=1
            shift
        fi
    fi
    if [ "$RESTART_RUNNING" -eq 1 ] || [ "$RESET_SETTINGS" -eq 1 ] || [ "$RELEASE_ENABLED" -eq 1 ] || [ "$RD_ENABLED" -eq 1 ]; then
        [ $# -eq 3 ] || fail "$USAGE"
    fi
    [ $# -eq 1 ] || [ $# -eq 3 ] || fail "$USAGE"
    for argument in "$@"; do
        [[ $argument != --* ]] || fail "$USAGE"
    done
fi
readonly RESTART_RUNNING RESET_SETTINGS RELEASE_ENABLED RELEASE_FILE_ARG RELEASE_DIGEST_ARG RD_ENABLED RD_KEEP_PEER_ID MODE_UNINSTALL MODE_REPLACE RD_EXECUTABLE_ARG RD_RENDEZVOUS_ARG RD_RELAY_ARG RD_KEY_ARG
readonly STAGE_ARG="${1:-}"
readonly BUNDLE_ARG="${2:-}"
readonly DIGEST_ARG="${3:-}"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly WORK_DIR="$DEST/run/ostyr-agent-install"
readonly LOCK_FILE="$WORK_DIR/lock"
readonly OLD_WORK_NAMES=(ostyr-agent-install ostyr-bundle-install)
readonly MAX_ENTRY_BYTES=134217728
readonly OBJECT_DIR=/usr/lib/ostyr/ebpf
readonly BINARY=/usr/local/bin/ostyr-agent-linux
readonly LOCAL_DIRS=(/usr/local /usr/local/bin /usr/local/lib /usr/local/lib/ostyr)
readonly UPDATE_TARGET_DIRS=(/usr/local/bin /usr/local/lib/ostyr)
readonly PREVIOUS_BINARY=/usr/local/lib/ostyr/ostyr-agent-linux.previous
readonly SYSTEMCTL="$DEST/usr/bin/systemctl"
readonly PROC_DIR="$DEST/proc"
readonly FLOCK_PROGRAM=/usr/bin/flock
readonly TIMEOUT_PROGRAM=/usr/bin/timeout
readonly OPENSSL=/usr/bin/openssl
readonly JOURNALCTL_PROGRAM=/usr/bin/journalctl
readonly DPKG_QUERY_PROGRAM=/usr/bin/dpkg-query
readonly APT_PROGRAM=/usr/bin/apt
readonly DNF_PROGRAM=/usr/bin/dnf
readonly UNIT_NAME=ostyr-agent-linux.service
readonly ROLLBACK_SERVICE_NAME=ostyr-agent-linux-rollback.service
readonly ROLLBACK_TIMER_NAME=ostyr-agent-linux-rollback.timer
readonly LAB_UNIT_NAME=ostyr-linux-agent.service
readonly CONFIG_DIR=/etc/ostyr
readonly STATE_DIR=/var/lib/ostyr-agent
readonly AGENT_STATE_DIR="$STATE_DIR/source"
readonly UPDATE_DIR="$AGENT_STATE_DIR/update"
readonly CURSOR_LINE="^cursor_file: +([\"']?)(\/[A-Za-z0-9._\/-]+)\1 *( #.*)?\$"
readonly UNIT_DIR=/etc/systemd/system
readonly OTHER_UNIT_DIRS=(/etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system
    /etc/systemd/system.control /run/systemd/system.control /run/systemd/transient
    /etc/systemd/system.attached /run/systemd/system.attached /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late)
readonly MAX_ENROL_BYTES=1024
readonly MAX_DNS_BYTES=253
readonly MAX_OCTET=255
readonly MAX_PORT=65535
readonly START_WAIT_SECONDS=3
readonly START_ATTEMPTS=10
readonly RESTART_WAIT_ATTEMPTS=20
readonly RESTART_POLL_SECONDS=1
readonly SYSTEMCTL_ATTEMPTS=10
readonly SYSTEMCTL_WAIT_SECONDS=3
readonly SYSTEMCTL_TIMEOUT_SECONDS=30
readonly OLD_BINARY_LINE="ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop"
readonly NOT_STARTED_LINE="ostyr-agent-linux did not start: the agent's files are in place, the same command can be run again (see journalctl -u ostyr-agent-linux)"
readonly BUNDLE_EXPECTED='agent.crt agent.key platform-ca.pem enrol.yaml, plus an optional command-keys.yaml'
readonly BUNDLE_REQUIRED='agent.crt agent.key platform-ca.pem enrol.yaml'
readonly KEYS_NAME=command-keys.yaml
readonly KEYS_MARKER_NAME=command-keys.issued
readonly KEYS_PREVIOUS_NAME=command-keys.previous
readonly KEYS_RECORD_RE='"file_sha256":"([0-9a-f]{64})".*"result":"(applied|refused)"'
readonly CHANNEL_AUDIT="$STATE_DIR/channel-audit.log"
readonly MAX_AGENT_YAML_BYTES=4096
readonly AUDIT_TAIL_BYTES=1048576
readonly AUDIT_ATTEMPTS=60
readonly AUDIT_WAIT_SECONDS=2
readonly SAME_COMMAND_LINE="run the same command again"
readonly OLD_KEYS_LINE="the old keys are in place again and are still obeyed"
readonly KEYS_NOT_SAID_LINE="the agent has not said yet that it takes its command keys: look in journalctl -u ostyr-agent-linux for a line that names command-keys.yaml"
readonly NOT_CONNECTED_LINE="this does not say that the host is connected"
readonly START_KEYS_ATTEMPTS=10
readonly START_KEYS_WAIT_SECONDS=1
readonly RECORD_TIME_RE='^\{"timestamp":"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[.0-9]*Z)"'
readonly STOP_SIGNALS=(INT TERM HUP QUIT PIPE)
readonly KEYS_REFUSED_RE='(agent run failed|configuration reload refused).*command-keys\.yaml'
readonly MAX_KEYS_BYTES=2048
readonly KEY_IDS=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)
readonly KEY_CLASSES=(routine sensitive sensitive sensitive sensitive sensitive)
readonly KEY_ACTIONS=('[ping, collect_status]' '[update]' '[change_policy]' '[av_scan]' '[deploy_package]' '[open_shell]')
readonly KEY_COUNT=6
readonly FIRST_KEY_COUNT=3
readonly KEY_LINES=6
readonly KEYS_LINE_COUNT=37
readonly FIRST_KEYS_LINE_COUNT=19
readonly LEGACY_KEYS_LINE_COUNT=7
readonly KEYS_ALLOWED_BYTES='a-z0-9_ :,\n[]-'
readonly KEYS_PUBLIC_KEY_LINE='    public_key: [0-9a-f]{64}'
readonly RELEASE_NAME=release-keys.yaml
readonly RELEASE_LABEL="release keys file"
readonly RELEASE_MAX_BYTES=16384
readonly RELEASE_MAX_KEYS=16
readonly RELEASE_FORBIDDEN_BYTES=('!' '&' '*' '|' '>' "\\" '#' '[' ']' '{' '}' '?')
readonly RELEASE_FORBIDDEN_SEQUENCES=('<<' '---' '...')
readonly RELEASE_ID_VALUE='[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}'
readonly RELEASE_KEY_VALUE='[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]='
readonly MARKER_RE='^[0-9a-f]{64}$'
HAS_KEYS=0
EARLIER_RUN=none
KEYS_VERDICT=none
UNIT_RUNNING=0
INSTALLED_KEY_COUNT=0
BUNDLE_KEY_COUNT=0
KEYS_BEFORE=""
JOURNAL_CURSOR=""
AUDIT_MARK=0
START_VERDICT=none
READ_PUBLIC_KEYS=()
READ_NOT_BEFORE=()
readonly SUMS_LINE='[0-9a-f]{64}  usr/[A-Za-z0-9._/-]+'
readonly EXPECTED_SUMS='usr/lib/ostyr/ebpf/LICENSE-exec.o
usr/local/bin/ostyr-agent-linux'
readonly OLD_FORM_SUMS='usr/lib/ostyr/ebpf/LICENSE-exec.o
usr/lib/ostyr/ebpf/exec.o
usr/local/bin/ostyr-agent-linux'
readonly IPV4_PORT_RE='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}):([1-9][0-9]{0,4})$'
readonly DNS_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
readonly NUMERIC_TAIL_RE='(^|\.)[0-9]+$'
readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly ENROL_KEYS=(server server_name tenant agent_id)
readonly DECOY_PATHS=(/root/.aws/credentials /root/.ssh/id_ed25519_backup /root/passwords.kdbx)
readonly SETTINGS_MAX_BYTES=65536
readonly SETTINGS_COPY_PREFIX=linux.yaml.before-
readonly SETTINGS_COPY_DIGITS=12
readonly MAX_SETTINGS_COPIES=8
readonly WRITTEN_PATHS=(agent_file export_path cursor_file audit_file)
readonly WRITTEN_SECTIONS=(exec_probe journal packages updates sensor)
readonly CARRIED_SECTIONS=(settings isolation credentials_path metrics osquery clamav suricata remote_addresses docker_logs watched_units disks fim)
readonly KEPT_KEYS=(journal.scope)
readonly CARRIED_TEXTS=(top exec_probe.decoys "${KEPT_KEYS[@]}" "${CARRIED_SECTIONS[@]}")
readonly PRINTED_VALUE_RE='^[A-Za-z0-9._/-]{1,64}$'
readonly UNREAD_BYTES=$'[\001-\011\013-\037\177]|\302[\200-\237]|\342\200[\250\251]|\357\273\277'
readonly DECOY_DIR_MODE=700
readonly DECOY_FILE_MODE=600
readonly RD_UNIT_NAME=ostyr-rd-endpoint.service
readonly RD_STOCK_UNIT_NAME=rustdesk.service
readonly RD_STOCK_PACKAGE=rustdesk
readonly RD_OPT_PARENT=/opt
readonly RD_OPT_DIR=/opt/ostyr
readonly RD_BINARY_DIR=/opt/ostyr/rd-endpoint
readonly RD_BINARY=/opt/ostyr/rd-endpoint/rustdesk
readonly RD_BINARY_SHA256=741a9fa603c20fd5fb6dc6323739dce4a72a4c4c8dd5c793387fde85f64110b4
readonly RD_PEER_FILE=/etc/ostyr/rd-peer-id
readonly RD_ROOT_HOME=/root
readonly RD_CONFIG_PARENT=/root/.config
readonly RD_CONFIG_DIR=/root/.config/rustdesk
readonly RD_LOCAL_DIR=/root/.local
readonly RD_SHARE_DIR=/root/.local/share
readonly RD_LOG_PARENT=/root/.local/share/logs
readonly RD_LOG_DIR=/root/.local/share/logs/RustDesk
readonly RD_HEAD=/usr/bin/head
readonly RD_BASE64=/usr/bin/base64
readonly RD_OPENSSL=/usr/bin/openssl
readonly RD_OD=/usr/bin/od
readonly RD_CONFIG_MAX_BYTES=4096
readonly RD_KEY_LENGTH=32
readonly RD_PRIVATE_DER_LENGTH=48
readonly RD_PRIVATE_PREFIX_LENGTH=16
readonly RD_PUBLIC_DER_LENGTH=44
readonly RD_PUBLIC_PREFIX_LENGTH=12
readonly RD_PRIVATE_PREFIX_TEXT='48 46 2 1 0 48 5 6 3 43 101 112 4 34 4 32'
readonly RD_PUBLIC_PREFIX_TEXT='48 42 48 5 6 3 43 101 112 3 33 0'
readonly RD_OD_WIDTH=64
readonly RD_DPKG_QUERY="$DEST/usr/bin/dpkg-query"
readonly RD_KEY_RE='^[A-Za-z0-9+/]{43}=$'
readonly RD_PEER_RE='^[A-Za-z][A-Za-z0-9_-]{5,15}$'
readonly RD_PEER_PREFIX=o
readonly RD_PEER_RANDOM_BYTES=9
readonly RD_PEER_RANDOM_CHARS=11
readonly RD_PEER_FILE_MAX_BYTES=17
readonly RD_KEY_MAX_BYTES=45
readonly RD_HOST_PORT_MAX_BYTES=259
readonly RD_STOP_WAIT_SECONDS=1
readonly RD_STOP_ATTEMPTS=30
RD_RENDER=""
RD_KEY=""
RD_PEER_ID=""
RD_KEY_PAIR_LINE=""
RD_BYTES_OUT=()

quoted() {
    printf '%q' "$1"
}

take_install_lock() {
    [ ! -L "$WORK_DIR" ] || fail "$(quoted "$WORK_DIR") is a symbolic link"
    [ -e "$WORK_DIR" ] || mkdir -m 0700 -- "$WORK_DIR" || [ -d "$WORK_DIR" ] || fail "cannot create $(quoted "$WORK_DIR")"
    { [ -d "$WORK_DIR" ] && [ "$(stat -c '%u %a' "$WORK_DIR")" = '0 700' ]; } || fail "$(quoted "$WORK_DIR") is not a root 0700 directory"
    [ ! -L "$LOCK_FILE" ] || fail "$(quoted "$LOCK_FILE") is a symbolic link"
    [ -e "$LOCK_FILE" ] || (umask 077 && : >>"$LOCK_FILE") || fail "cannot create $(quoted "$LOCK_FILE")"
    { [ -f "$LOCK_FILE" ] && [ "$(stat -c '%u %h %a' "$LOCK_FILE")" = '0 1 600' ]; } || fail "$(quoted "$LOCK_FILE") is not a regular root 0600 file with one link"
    exec 9>>"$LOCK_FILE"
    "$FLOCK_PROGRAM" -n 9 || fail "another install.sh is running: run the same command again later"
}

remove_dead_runs() {
    find "$WORK_DIR" -mindepth 1 -maxdepth 1 ! -name lock -exec rm -rf --one-file-system -- {} + ||
        fail "cannot remove what an interrupted run left in $(quoted "$WORK_DIR")"
}

name_old_work_directories() {
    local name path
    local names=""
    for name in "${OLD_WORK_NAMES[@]}"; do
        for path in "$DEST/run/$name".??????; do
            if [ -e "$path" ] || [ -L "$path" ]; then names="$names $(quoted "$path")"; fi
        done
    done
    if [ -n "$names" ]; then
        echo "agent-linux-install: warning: left by an older install.sh, never removed here (see 'One run at a time' in README.md):$names" >&2
    fi
}

refuse_unsafe_ancestors() {
    local directory="$1"
    local owner mode
    while :; do
        owner="$(stat -c %u "$directory")"
        mode="$(stat -c %a "$directory")"
        [ "$owner" -eq 0 ] || fail "$(quoted "$directory") is not owned by root"
        [ $((8#$mode & 8#022)) -eq 0 ] || fail "$(quoted "$directory") is group- or other-writable (mode $mode)"
        [ "$directory" != / ] || break
        directory="$(dirname "$directory")"
    done
}

refuse_unsafe_entries() {
    local root="$1"
    local offender
    offender="$(find "$root" ! -type f ! -type d -print -quit)"
    [ -z "$offender" ] || fail "$(quoted "$offender") is a symbolic link or not a regular file or directory"
    offender="$(find "$root" ! -user 0 -print -quit)"
    [ -z "$offender" ] || fail "$(quoted "$offender") is not owned by root"
    offender="$(find "$root" -perm /022 -print -quit)"
    [ -z "$offender" ] || fail "$(quoted "$offender") is group- or other-writable"
    offender="$(find "$root" -type f -size +"$MAX_ENTRY_BYTES"c -print -quit)"
    [ -z "$offender" ] || fail "$(quoted "$offender") is larger than $MAX_ENTRY_BYTES bytes"
    offender="$(find "$root" -type f -links +1 -print -quit)"
    [ -z "$offender" ] || fail "$(quoted "$offender") has more than one hard link"
}

manifest_digest() {
    if [ -f "$1/$KEYS_NAME" ]; then
        (cd "$1" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml "$KEYS_NAME") | sha256sum | cut -d' ' -f1
    else
        (cd "$1" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml) | sha256sum | cut -d' ' -f1
    fi
}

refuse_bundle_shape() {
    local bundle="$1"
    local offender name
    [ "$(stat -c %a "$bundle")" = 700 ] || fail "bundle directory mode is $(stat -c %a "$bundle"), expected 0700"
    offender="$(find "$bundle" -mindepth 1 ! \( -type f \( -name agent.crt -o -name agent.key -o -name platform-ca.pem -o -name enrol.yaml -o -name "$KEYS_NAME" \) \) -print -quit)"
    [ -z "$offender" ] || fail "bundle holds $(quoted "${offender##*/}"), expected exactly $BUNDLE_EXPECTED"
    for name in $BUNDLE_REQUIRED; do
        [ -f "$bundle/$name" ] || fail "bundle holds no $name, expected exactly $BUNDLE_EXPECTED"
    done
    if [ -f "$bundle/$KEYS_NAME" ]; then HAS_KEYS=1; else HAS_KEYS=0; fi
    [ "$(stat -c %a "$bundle/agent.key")" = 600 ] || fail "bundle agent.key mode is $(stat -c %a "$bundle/agent.key"), expected 0600"
}

check_enrol_shape() {
    local file="$1"
    [ "$(stat -c %s "$file")" -le "$MAX_ENROL_BYTES" ] || fail "enrol.yaml is larger than $MAX_ENROL_BYTES bytes"
    [ "$(tr -d ' -~\n' <"$file" | wc -c)" -eq 0 ] || fail "enrol.yaml holds a byte that is not printable ASCII or LF"
    [ "$(wc -l <"$file")" -eq 4 ] && [ "$(tail -c 1 "$file" | wc -l)" -eq 1 ] || fail "enrol.yaml is not exactly 4 LF-terminated lines"
}

number_is_below() {
    [ "${#1}" -lt "${#2}" ] || { [ "${#1}" -eq "${#2}" ] && [[ $1 < $2 ]]; }
}

check_keys_bytes() {
    local file="$1" label="$2"
    [ "$(stat -c %s "$file")" -le "$MAX_KEYS_BYTES" ] || fail "$label is larger than $MAX_KEYS_BYTES bytes"
    [ "$(tr -d "$KEYS_ALLOWED_BYTES" <"$file" | wc -c)" -eq 0 ] || fail "$label holds a byte outside the allowed set"
}

read_keys() {
    local file="$1" label="$2" count="$3"
    local j base not_before not_after
    local -a lines
    READ_PUBLIC_KEYS=()
    READ_NOT_BEFORE=()
    mapfile -t lines <"$file"
    [ "${lines[0]}" = 'keys:' ] || fail "$label line 1 is not 'keys:'"
    for ((j = 0; j < count; j++)); do
        base=$((1 + j * KEY_LINES))
        [ "${lines[base]}" = "  - id: ${KEY_IDS[j]}" ] || fail "$label line $((base + 1)) is not the id ${KEY_IDS[j]}"
        [ "${lines[base + 1]}" = "    class: ${KEY_CLASSES[j]}" ] || fail "$label line $((base + 2)) is not the class ${KEY_CLASSES[j]}"
        [[ ${lines[base + 2]} =~ ^$KEYS_PUBLIC_KEY_LINE$ ]] || fail "$label line $((base + 3)) is not a 64 hex digit public_key"
        READ_PUBLIC_KEYS[j]="${lines[base + 2]}"
        [[ ${lines[base + 3]} =~ ^'    not_before: '([1-9][0-9]{0,18})$ ]] || fail "$label line $((base + 4)) is not a not_before"
        not_before="${BASH_REMATCH[1]}"
        READ_NOT_BEFORE[j]="$not_before"
        [[ ${lines[base + 4]} =~ ^'    not_after: '([1-9][0-9]{0,18})$ ]] || fail "$label line $((base + 5)) is not a not_after"
        not_after="${BASH_REMATCH[1]}"
        [ "${lines[base + 5]}" = "    actions: ${KEY_ACTIONS[j]}" ] || fail "$label line $((base + 6)) is not the scope ${KEY_ACTIONS[j]}"
        number_is_below "$not_before" "$not_after" || fail "$label not_before is not before not_after for ${KEY_IDS[j]}"
    done
}

check_bundle_keys() {
    local file="$1"
    local lines_in_file
    check_keys_bytes "$file" "$KEYS_NAME"
    lines_in_file="$(wc -l <"$file")"
    [ "$lines_in_file" -ne "$LEGACY_KEYS_LINE_COUNT" ] || fail "$KEYS_NAME holds the routine key only: rerun init.sh on the compose host and reissue the bundle"
    [ "$(tail -c 1 "$file" | wc -l)" -eq 1 ] || lines_in_file=0
    case "$lines_in_file" in
        "$FIRST_KEYS_LINE_COUNT") BUNDLE_KEY_COUNT="$FIRST_KEY_COUNT" ;;
        "$KEYS_LINE_COUNT") BUNDLE_KEY_COUNT="$KEY_COUNT" ;;
        *) fail "$KEYS_NAME is not exactly $FIRST_KEYS_LINE_COUNT or $KEYS_LINE_COUNT LF-terminated lines" ;;
    esac
    read_keys "$file" "$KEYS_NAME" "$BUNDLE_KEY_COUNT"
    [ "$(printf '%s\n' "${READ_PUBLIC_KEYS[@]}" | sort -u | wc -l)" -eq "$BUNDLE_KEY_COUNT" ] || fail "$KEYS_NAME names one public key twice"
}

check_server() {
    local value="$1"
    local i
    [[ $value =~ $IPV4_PORT_RE ]] || fail "enrol.yaml server is not <IPv4>:<port>"
    for i in 1 2 3 4; do
        [ "${BASH_REMATCH[i]}" -le "$MAX_OCTET" ] || fail "enrol.yaml server is not <IPv4>:<port>"
    done
    [ "${BASH_REMATCH[5]}" -le "$MAX_PORT" ] || fail "enrol.yaml server is not <IPv4>:<port>"
    [ "${value%:*}" != 0.0.0.0 ] && [ "${value%:*}" != 255.255.255.255 ] || fail "enrol.yaml server is not <IPv4>:<port>"
}

check_server_name() {
    local value="$1"
    [ "${#value}" -le "$MAX_DNS_BYTES" ] && [[ $value =~ $DNS_RE ]] && ! [[ $value =~ $NUMERIC_TAIL_RE ]] || fail "enrol.yaml server_name is not a DNS name"
}

check_tenant() {
    local value="$1"
    [[ $value =~ $NAME_RE ]] || fail "enrol.yaml tenant is not a tenant name"
    case "${value,,}" in
        all | platform) fail "enrol.yaml tenant is reserved" ;;
    esac
}

check_agent_id() {
    [[ $1 =~ $NAME_RE ]] || fail "enrol.yaml agent_id is not an agent id"
}

check_credentials() {
    local bundle="$1" tenant="$2" agent_id="$3"
    local uris certificate_key private_key
    [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$bundle/agent.crt" || true)" -eq 1 ] || fail "agent.crt is not one certificate"
    uris="$("$OPENSSL" x509 -in "$bundle/agent.crt" -noout -ext subjectAltName 2>/dev/null | grep -o 'URI:' | wc -l || true)"
    [ "$uris" -eq 1 ] || fail "agent.crt identity does not match enrol.yaml"
    [ "$("$OPENSSL" x509 -in "$bundle/agent.crt" -noout -ext subjectAltName 2>/dev/null | grep -oE 'URI:[^ ,]+' || true)" = "URI:urn:ostyr:agent:$tenant:$agent_id" ] ||
        fail "agent.crt identity does not match enrol.yaml"
    certificate_key="$("$OPENSSL" x509 -in "$bundle/agent.crt" -noout -pubkey 2>/dev/null || true)"
    private_key="$("$OPENSSL" pkey -in "$bundle/agent.key" -passin pass: -pubout 2>/dev/null </dev/null || true)"
    [ -n "$certificate_key" ] && [ "$certificate_key" = "$private_key" ] || fail "agent.key does not match agent.crt"
    "$OPENSSL" x509 -in "$bundle/agent.crt" -noout -checkend 0 >/dev/null 2>&1 || fail "agent.crt has expired"
    [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$bundle/platform-ca.pem" || true)" -eq 1 ] && "$OPENSSL" x509 -in "$bundle/platform-ca.pem" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' ||
        fail "platform-ca.pem is not a CA certificate"
}

check_enrol() {
    local bundle="$1"
    local i line
    check_enrol_shape "$bundle/enrol.yaml"
    mapfile -t lines <"$bundle/enrol.yaml"
    for i in 0 1 2 3; do
        line="${lines[i]}"
        [ "${line#"${ENROL_KEYS[i]}: "}" != "$line" ] || fail "enrol.yaml line $((i + 1)) is not ${ENROL_KEYS[i]}: <value>"
    done
    ENROL_SERVER="${lines[0]#server: }"
    ENROL_SERVER_NAME="${lines[1]#server_name: }"
    ENROL_TENANT="${lines[2]#tenant: }"
    ENROL_AGENT_ID="${lines[3]#agent_id: }"
    check_server "$ENROL_SERVER"
    check_server_name "$ENROL_SERVER_NAME"
    check_tenant "$ENROL_TENANT"
    check_agent_id "$ENROL_AGENT_ID"
}

render_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr Linux agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
RefuseManualStop=yes

[Service]
User=root
Delegate=yes
KillMode=control-group
LimitNOFILE=8192
ExecStartPre=-/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check $AGENT_STATE_DIR start
ExecStartPre=/usr/bin/install -d -m 0700 $AGENT_STATE_DIR/shell
ExecStart=/usr/local/bin/ostyr-agent-linux /etc/ostyr/linux.yaml
Restart=always
RestartSec=2
RestartPreventExitStatus=78
SuccessExitStatus=78
StateDirectory=ostyr-agent
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
UNIT
}

render_rollback_service() {
    cat <<UNIT
[Unit]
Description=Ostyr Linux agent update rollback check
ConditionPathExists=/usr/local/lib/ostyr/ostyr-agent-linux.previous

[Service]
Type=oneshot
ExecStart=/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check $AGENT_STATE_DIR timer
TimeoutStartSec=60
UNIT
}

render_rollback_timer() {
    cat <<'UNIT'
[Unit]
Description=Ostyr Linux agent update rollback timer

[Timer]
OnActiveSec=60
OnUnitActiveSec=60
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT
}

render_agent_yaml() {
    cat <<YAML
server: "$ENROL_SERVER"
server_name: "$ENROL_SERVER_NAME"
certificate: /etc/ostyr/agent.crt
key: /etc/ostyr/agent.key
platform_ca: /etc/ostyr/platform-ca.pem
tenant: "$ENROL_TENANT"
agent_id: "$ENROL_AGENT_ID"
keys_file: /etc/ostyr/command-keys.yaml
state_file: $STATE_DIR/command-state
audit_file: $STATE_DIR/channel-audit.log
spool_file: $STATE_DIR/spool
sequence_file: $STATE_DIR/sequence
executed_file: $STATE_DIR/executed
YAML
}

is_runnable() {
    [ -f "$DEST$1" ] && [ -x "$DEST$1" ]
}

SOURCE_PROBE=true
SOURCE_JOURNAL=false
SOURCE_PACKAGES=false
SOURCE_UPDATES=none

measure_sources() {
    if is_runnable "$JOURNALCTL_PROGRAM"; then SOURCE_JOURNAL=true; fi
    if is_runnable "$DPKG_QUERY_PROGRAM"; then SOURCE_PACKAGES=true; fi
    if is_runnable "$APT_PROGRAM"; then
        SOURCE_UPDATES=apt
    elif is_runnable "$DNF_PROGRAM"; then
        SOURCE_UPDATES=dnf
    fi
}

sources_word() {
    if [ "$1" = true ]; then echo on; else echo off; fi
}

decoy_content() {
    case "$1" in
    /root/.aws/credentials)
        printf '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nregion = eu-west-1\n'
        ;;
    /root/.ssh/id_ed25519_backup)
        printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n'
        printf 'QyNTUxOQAAACBkZWNveWRlY295ZGVjb3lkZWNveWRlY295ZGVjb3lkZWNveQAAAJhkZWNv\n-----END OPENSSH PRIVATE KEY-----\n'
        ;;
    /root/passwords.kdbx)
        printf '\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x04\x00\x02\x10\x00\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff'
        ;;
    esac
}

DECOY_LISTED=()
DECOY_TO_PLANT=()
DECOY_WHY=""
DECOY_STATE=""
HAS_SETTINGS=0
UNREAD_LINE=""
SETTINGS_COPY=""
SETTINGS_NOTES=()
LOST_SETTINGS=()
OLD_IS_READ=0
declare -A KEYS=()

is_closed_root_dir() {
    [ ! -L "$1" ] && [ -d "$1" ] &&
        (refuse_unsafe_ancestors "$1") >/dev/null 2>&1
}

classify_decoy() {
    local path="$1" target parent
    target="$DEST$path"
    parent="$(dirname "$target")"
    DECOY_STATE=skip
    if [ -L "$target" ]; then
        DECOY_WHY="a symbolic link"
    elif [ -e "$target" ]; then
        if [ -f "$target" ] && [ "$(stat -c '%u:%g %a %h %s' "$target")" = "0:0 $DECOY_FILE_MODE 1 $(decoy_content "$path" | wc -c)" ]; then
            DECOY_STATE=own
        else
            DECOY_WHY="already present and not an earlier decoy"
        fi
    elif [ -e "$parent" ] || [ -L "$parent" ]; then
        if is_closed_root_dir "$parent"; then DECOY_STATE=plant; else DECOY_WHY="its directory is not a root directory closed to group and other writes"; fi
    elif [ "$(dirname "$parent")" = "$DEST/root" ] && is_closed_root_dir "$DEST/root"; then
        DECOY_STATE=plant
    else
        DECOY_WHY="its parent directory is absent or unsafe"
    fi
}

plan_decoys() {
    local path
    for path in "${DECOY_PATHS[@]}"; do
        classify_decoy "$path"
        case "$DECOY_STATE" in
        plant)
            if [ "$SOURCE_PROBE" = true ]; then
                DECOY_TO_PLANT+=("$path")
                DECOY_LISTED+=("$path")
            else
                echo "decoy not planted (the exec probe is off): $path"
            fi
            ;;
        own) DECOY_LISTED+=("$path") ;;
        *) echo "decoy skipped ($DECOY_WHY): $path" ;;
        esac
    done
}

# read_settings <file> <directory>: sets UNREAD_LINE when the file has a form this script does not read. Else <directory>/records holds a line for each section, key and group of
# comments ("section NAME", "key SECTION.KEY VALUE", "comments SECTION", separated by tabs, which the file cannot hold), and <directory>/<name> each text of CARRIED_TEXTS byte for byte.
read_settings() {
    local file="$1" directory="$2"
    UNREAD_LINE="$(tr '\000' '\001' <"$file" | grep -anEm1 -e "$UNREAD_BYTES" | cut -d: -f1 || true)"
    if [ -z "$UNREAD_LINE" ]; then
        awk -v directory="$directory" -v paths="${WRITTEN_PATHS[*]}" -v written="${WRITTEN_SECTIONS[*]}" -v carried="${CARRIED_SECTIONS[*]}" -v kept="${KEPT_KEYS[*]}" '
            function names(list, table, parts, count, i) {
                count = split(list, parts, " ")
                for (i = 1; i <= count; i++) table[parts[i]] = 1
            }
            function refuse(number) { if (!unread) unread = number }
            function open_at_end() { return quote != "" || depth > 0 }
            # Follows the quotes and brackets of a text; returns where its comment starts. A tag, an anchor, an alias, a block text and a complex key are refused.
            function scan(text, i, c, after, size) {
                size = length(text)
                for (i = 1; i <= size; i++) {
                    c = substr(text, i, 1)
                    after = substr(text, i + 1, 1)
                    if (quote == "\"" && c == "\\") {
                        i++
                    } else if (quote == "\047" && c == quote && after == quote) {
                        i++
                    } else if (quote != "") {
                        if (c == quote) { quote = ""; quoted = 1 }
                    } else if (c == " ") {
                        continue
                    } else if (c == "#" && (i == 1 || substr(text, i - 1, 1) == " ")) {
                        return i
                    } else if (depth > 0 && index(",]}", c)) {
                        if (c == ",") fresh = 1
                        else { depth--; fresh = 0 }
                        quoted = 0
                    } else if (c == ":" && (after == "" || after == " " || quoted || (depth > 0 && index(",[]{}", after)))) {
                        fresh = 1
                        quoted = 0
                    } else if (fresh && index("\"\047[{", c)) {
                        if (!open_at_end()) opened = NR
                        if (index("[{", c)) depth++
                        else { quote = c; fresh = 0 }
                    } else if (fresh && c == "-" && depth == 0 && (after == "" || after == " ")) {
                        continue
                    } else if ((fresh && index("&*!|>%@`,]}", c)) || (fresh && c == "?" && (after == "" || after == " ")) || (depth > 0 && index("[{", c))) {
                        refuse(NR)
                    } else {
                        fresh = 0
                        quoted = 0
                    }
                }
                return size + 1
            }
            function scan_new(text) {
                fresh = 1
                quoted = 0
                return scan(text)
            }
            # The one value of a line: raw keeps its quotes, the result does not; commented tells a comment behind it.
            function value_of(text, comment_at) {
                comment_at = scan_new(text)
                commented = comment_at <= length(text)
                raw = substr(text, 1, comment_at - 1)
                gsub(/^ +| +$/, "", raw)
                if (raw == "" || open_at_end()) refuse(NR)
                return raw ~ /^"[^"\\]*"$/ || raw ~ /^\047[^\047]*\047$/ ? substr(raw, 2, length(raw) - 2) : raw
            }
            function once(name) {
                if (name in seen) refuse(NR)
                seen[name] = 1
            }
            function keep(name) { texts[name] = texts[name] $0 "\n" }
            function note_comment() {
                if (!(("comments " section) in seen)) {
                    seen["comments " section] = 1
                    records = records "comments\t" section "\n"
                }
            }
            function margin_line(name, rest) {
                if (open_at_end()) refuse(opened)
                in_decoys = 0
                if ($0 !~ /^([A-Za-z_][A-Za-z0-9_-]*|"[A-Za-z_][A-Za-z0-9_-]*"|\047[A-Za-z_][A-Za-z0-9_-]*\047) *:( |$)/) refuse(NR)
                name = substr($0, 1, index($0, ":") - 1)
                rest = substr($0, index($0, ":") + 1)
                gsub(/["\047 ]/, "", name)
                if (length(name) > 64) refuse(NR)
                once("section " name)
                section = name
                records = records "section\t" name "\n"
                if (section in is_value) records = records "key\t" name "\t" value_of(rest) "\n"
                else if (section in is_written && rest !~ /^ *( #.*)?$/) refuse(NR)
                else if (section in is_written && rest ~ /#/) note_comment()
                else scan_new(rest)
                if (section in is_carried) keep(section)
                else if (section in is_value && commented) note_comment()
            }
            function decoy_line() {
                scan_new($0)
                keep("exec_probe.decoys")
            }
            # In a section this script writes: two spaces, a key, one value; only the list of the decoys may go deeper.
            function written_line(name, value) {
                if (open_at_end()) refuse(opened)
                in_decoys = 0
                if ($0 !~ /^  [A-Za-z_][A-Za-z0-9_]*:( |$)/ || index($0, ":") > 66) refuse(NR)
                name = section "." substr($0, 3, index($0, ":") - 3)
                value = substr($0, index($0, ":") + 1)
                once(name)
                if (name == "exec_probe.decoys") {
                    in_decoys = 1
                    scan_new(value)
                    keep(name)
                } else {
                    records = records "key\t" name "\t" value_of(value) "\n"
                    if (name ~ /\.enabled$/ && raw !~ /^(true|false)$/) refuse(NR)
                    if (name == "updates.manager" && raw !~ /^(apt|dnf|none)$/) refuse(NR)
                    if (name in is_kept) keep(name)
                    else if (commented) note_comment()
                }
            }
            BEGIN {
                names(paths " credentials_path", is_value)
                names(written, is_written)
                names(carried, is_carried)
                names(kept, is_kept)
            }
            unread { exit }
            !open_at_end() && /^ *(#.*)?$/ {
                if (section == "") keep("top")
                else if (section in is_carried) keep(section)
                else if (in_decoys) keep("exec_probe.decoys")
                else if (/#/) note_comment()
                next
            }
            /^[^ ]/ { margin_line(); next }
            section == "" || section in is_value { refuse(NR); next }
            in_decoys && /^  ( |-)/ { decoy_line(); next }
            section in is_written { written_line(); next }
            {
                scan_new($0)
                if (section in is_carried) keep(section)
            }
            END {
                if (open_at_end()) refuse(opened)
                printf "%s", (unread ? "unread\t" unread "\n" : records) > (directory "/records")
                if (!unread) for (name in texts) printf "%s", texts[name] > (directory "/" name)
            }
        ' "$file"
        UNREAD_LINE="$(sed -n 's/^unread\t//p' "$directory/records")"
    fi
}

# load_keys <old|new>: KEYS gets "<old|new> section NAME", "<old|new> comments NAME" and "<old|new> SECTION.KEY" (or the name of a path); a key has its value.
load_keys() {
    local age="$1" line kind name
    local -a lines
    mapfile -t lines <"$SETTINGS_WORK/$age/records"
    for line in "${lines[@]}"; do
        kind="${line%%$'\t'*}"
        name="${line#*$'\t'}"
        if [ "$kind" = key ]; then KEYS["$age ${name%%$'\t'*}"]="${name#*$'\t'}"; else KEYS["$age $kind $name"]=1; fi
    done
}

carried_text() {
    local name
    for name in "$@"; do
        if [ "$RESET_SETTINGS" -eq 0 ] && [ -f "$OLD_SETTINGS/$name" ]; then cat "$OLD_SETTINGS/$name"; fi
    done
}

carried_sections() {
    carried_text "${CARRIED_SECTIONS[@]}"
}

# is_switched_off <section> <key> <what the machine gives> <how to turn it on>: true when the owner's file has the section and it is off there (off is the agent's default).
is_switched_off() {
    local off=1
    if [ "$OLD_IS_READ" -eq 1 ] && [ "$RESET_SETTINGS" -eq 0 ]; then
        if [ -z "${KEYS[old section $1]:-}" ]; then
            SETTINGS_NOTES+=("$1: $3 (it was not in linux.yaml)")
        elif [[ ${KEYS[old $1.$2]:-none} =~ ^(false|none)$ ]]; then
            SETTINGS_NOTES+=("$1: kept off (it was off in linux.yaml; set $4 to turn it on)")
            off=0
        fi
    fi
    [ "$off" -eq 0 ]
}

read_owner_settings() {
    local manager="$SOURCE_UPDATES"
    [ "$manager" != none ] || manager="apt or dnf"
    if [ "$HAS_SETTINGS" -eq 1 ]; then
        read_settings "$LINUX_EXISTING" "$OLD_SETTINGS"
        if [ -z "$UNREAD_LINE" ]; then
            load_keys old
            OLD_IS_READ=1
        elif [ "$RESET_SETTINGS" -eq 1 ]; then
            LOST_SETTINGS+=("the whole file (line $UNREAD_LINE has a form this installer does not read): what was off in it may be on now")
        else
            fail "$(quoted "$DEST$CONFIG_DIR/linux.yaml") has a form this installer does not read: line $UNREAD_LINE, nothing was changed: see 'What an update keeps' in README.md"
        fi
    fi
    if is_switched_off exec_probe enabled on 'enabled: true'; then SOURCE_PROBE=false; fi
    if is_switched_off journal enabled "$(sources_word "$SOURCE_JOURNAL")" 'enabled: true'; then SOURCE_JOURNAL=false; fi
    if is_switched_off packages enabled "$(sources_word "$SOURCE_PACKAGES")" 'enabled: true'; then SOURCE_PACKAGES=false; fi
    if is_switched_off updates manager "$SOURCE_UPDATES" "manager: $manager"; then SOURCE_UPDATES=none; fi
}

printed_value() {
    if [[ $1 =~ $PRINTED_VALUE_RE ]]; then printf ' (%s %s)' "${2:-was}" "$1"; fi
}

# The new file is read back by the same rules. What the owner's file holds and the new one does not is lost: named here, and plan_settings_copy keeps his file.
compare_settings() {
    local name
    local -a old_names=()
    read_settings "$BUNDLE_COPY/render/linux.yaml" "$NEW_SETTINGS"
    [ -z "$UNREAD_LINE" ] || fail "the new linux.yaml cannot be read back (line $UNREAD_LINE), nothing was changed"
    load_keys new
    for name in "${CARRIED_TEXTS[@]}"; do
        if [ "$OLD_IS_READ" -eq 1 ] && [ -f "$OLD_SETTINGS/$name" ] && ! cmp -s "$OLD_SETTINGS/$name" "$NEW_SETTINGS/$name"; then
            [ "$RESET_SETTINGS" -eq 1 ] || fail "the new linux.yaml does not hold $name as it was, nothing was changed"
            case "$name" in
                top) LOST_SETTINGS+=("the lines at the top") ;;
                exec_probe.decoys) LOST_SETTINGS+=("$name") ;;
            esac
        fi
    done
    mapfile -t old_names < <(printf '%s\n' "${!KEYS[@]}" | sed -n 's/^old //p' | sort)
    for name in "${old_names[@]}"; do
        case "$name" in
            'section '* | 'comments '*)
                [ -n "${KEYS[new $name]+x}" ] || LOST_SETTINGS+=("the ${name/comments/comments of}")
                ;;
            *)
                if [ -n "${KEYS[new section ${name%%.*}]+x}" ] && [ "${KEYS[new $name]-}" != "${KEYS[old $name]}" ]; then
                    LOST_SETTINGS+=("$name$(printed_value "${KEYS[old $name]}")")
                fi
                ;;
        esac
    done
    for name in credentials_path "${KEPT_KEYS[@]}"; do
        if [ -n "${KEYS[new $name]+x}" ]; then SETTINGS_NOTES+=("$name: kept$(printed_value "${KEYS[new $name]}" is)"); fi
    done
}

plan_settings_copy() {
    local path
    local copies=()
    if [ "${#LOST_SETTINGS[@]}" -gt 0 ]; then
        path="$(sha256sum <"$LINUX_EXISTING")"
        SETTINGS_COPY="$DEST$CONFIG_DIR/$SETTINGS_COPY_PREFIX${path:0:SETTINGS_COPY_DIGITS}"
        if is_present "$SETTINGS_COPY"; then
            check_keys_file "$SETTINGS_COPY"
            cmp -s "$LINUX_EXISTING" "$SETTINGS_COPY" || fail "$(quoted "$SETTINGS_COPY") is not the copy its name says, nothing was changed: move it away, then run the same command again"
        else
            for path in "$DEST$CONFIG_DIR/$SETTINGS_COPY_PREFIX"*; do
                if is_present "$path"; then copies+=("$(quoted "$path")"); fi
            done
            [ "${#copies[@]}" -lt "$MAX_SETTINGS_COPIES" ] ||
                fail "a copy of linux.yaml is needed and there are ${#copies[@]} already, nothing was changed: remove those you do not need, then run the same command again: ${copies[*]}"
        fi
    fi
}

# The copy comes first, then the lines, then the new file: a run cut in between has lost nothing.
place_settings() {
    local file="$DEST$CONFIG_DIR/linux.yaml"
    if [ "$HAS_SETTINGS" -eq 1 ]; then
        cmp -s "$LINUX_EXISTING" "$file" || fail "$(quoted "$file") was changed during this run and was kept: run the same command again"
    else
        ! is_present "$file" || fail "$(quoted "$file") was made during this run and was kept: run the same command again"
    fi
    if [ -n "$SETTINGS_COPY" ]; then place_file "$LINUX_EXISTING" "$SETTINGS_COPY" 600; fi
    if [ "${#SETTINGS_NOTES[@]}" -gt 0 ]; then printf '%s\n' "${SETTINGS_NOTES[@]}"; fi
    if [ "$SOURCE_PROBE" = false ]; then echo 'agent-linux-install: warning: programs started here and the decoy files are not watched' >&2; fi
    if [ -n "$SETTINGS_COPY" ]; then
        printf 'not kept: %s\n' "${LOST_SETTINGS[@]}"
        echo "your linux.yaml as it was: $(quoted "$SETTINGS_COPY")"
    fi
    place_file "$BUNDLE_COPY/render/linux.yaml" "$file" 644
}

decoys_block() {
    if [ "$RESET_SETTINGS" -eq 0 ] && [ -f "$OLD_SETTINGS/exec_probe.decoys" ]; then
        carried_text exec_probe.decoys
    elif [ "${#DECOY_LISTED[@]}" -gt 0 ]; then
        echo "  decoys:"
        printf '    - %s\n' "${DECOY_LISTED[@]}"
    fi
}

render_linux_yaml() {
    carried_text top
    cat <<YAML
agent_file: /etc/ostyr/agent.yaml
export_path: $STATE_DIR/tetragon-absent/tetragon.log
cursor_file: $AGENT_STATE_DIR/cursor
audit_file: $STATE_DIR/linux-audit.log
exec_probe:
  enabled: $SOURCE_PROBE
YAML
    decoys_block
    cat <<YAML
journal:
  enabled: $SOURCE_JOURNAL
YAML
    carried_text journal.scope
    cat <<YAML
packages:
  enabled: $SOURCE_PACKAGES
updates:
  manager: $SOURCE_UPDATES
sensor:
  window_seconds: 240
  interval_seconds: 30
  max_restarts_per_hour: 0
YAML
    carried_sections
}

plant_decoys() {
    local path target parent temporary
    if [ "${#DECOY_TO_PLANT[@]}" -gt 0 ]; then
        for path in "${DECOY_TO_PLANT[@]}"; do
            target="$DEST$path"
            parent="$(dirname "$target")"
            [ -d "$parent" ] || install -d -o root -g root -m "$DECOY_DIR_MODE" "$parent"
            temporary="$(mktemp "$parent/.decoy.XXXXXX")"
            decoy_content "$path" >"$temporary"
            chmod "$DECOY_FILE_MODE" "$temporary"
            chown root:root "$temporary"
            if ln -T -- "$temporary" "$target" 2>/dev/null; then echo "decoy planted: $path"; else echo "decoy skipped (appeared meanwhile): $path"; fi
            rm -f -- "$temporary"
        done
    fi
}

name_decoys() {
    local path
    local in_place=()
    for path in "${DECOY_PATHS[@]}"; do
        classify_decoy "$path"
        if [ "$DECOY_STATE" = own ] && grep -Fq -- "$path" "$DEST$CONFIG_DIR/linux.yaml"; then in_place+=("$path"); fi
    done
    [ "$SOURCE_PROBE" = true ] || in_place=()
    if [ "${#in_place[@]}" -gt 0 ]; then
        echo "These files are traps: opening one sends an alert. Leave them out of your backups, or each backup sends one:"
        printf '  %s\n' "${in_place[@]}"
        echo 'How, for tar, rsync, restic and borg: deploy/agent-linux/README.md, "Decoy files".'
    fi
}

check_root_dir() {
    local path="$1" mode="$2"
    if [ -e "$path" ] || [ -L "$path" ]; then
        { [ ! -L "$path" ] && [ -d "$path" ] && [ "$(stat -c '%u %a' "$path")" = "0 $mode" ]; } || fail "$(quoted "$path") is not a root 0$mode directory"
    fi
}

ensure_root_dir() {
    local path="$1" mode="$2"
    check_root_dir "$path" "$mode"
    [ -d "$path" ] || install -d -o root -g root -m "$mode" "$path"
}

check_config_dir() {
    local path="$1"
    if [ -e "$path" ] || [ -L "$path" ]; then
        { [ ! -L "$path" ] && [ -d "$path" ] && [ "$(stat -c %u "$path")" -eq 0 ] && [ $((8#$(stat -c %a "$path") & 8#022)) -eq 0 ]; } ||
            fail "$(quoted "$path") is not a root directory closed to group and other writes"
    fi
}

ensure_config_dir() {
    local path="$1"
    check_config_dir "$path"
    [ -d "$path" ] || install -d -o root -g root -m 0755 "$path"
}

check_keys_file() {
    local path="$1"
    if [ -e "$path" ] || [ -L "$path" ]; then
        { [ ! -L "$path" ] && [ -f "$path" ] && [ "$(stat -c '%u %h' "$path")" = "0 1" ] && [ $((8#$(stat -c %a "$path") & 8#022)) -eq 0 ]; } ||
            fail "$(quoted "$path") is not a regular root-owned file with one link, closed to group and other writes"
    fi
}

check_marker() {
    local path="$1"
    check_keys_file "$path"
    if [ -e "$path" ]; then
        { [ "$(stat -c %s "$path")" -eq 65 ] && [[ "$(head -n 1 "$path")" =~ $MARKER_RE ]] && [ "$(wc -l <"$path")" -eq 1 ]; } ||
            fail "$(quoted "$path") is not a 64 hex digit digest and one LF"
    fi
}

is_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

check_local_directories() {
    local path component deepest
    for path in "${LOCAL_DIRS[@]}"; do check_config_dir "$DEST$path"; done
    for path in "${UPDATE_TARGET_DIRS[@]}"; do
        deepest="$DEST/"
        for component in /usr "${LOCAL_DIRS[@]}"; do
            if [[ $path/ == "$component/"* ]] && is_present "$DEST$component"; then deepest="$DEST$component"; fi
        done
        refuse_unsafe_ancestors "$deepest"
    done
}

create_local_directories() {
    local path
    for path in "${LOCAL_DIRS[@]}"; do ensure_config_dir "$DEST$path"; done
    check_local_directories
}

refuse_other_state_directory() {
    local file="$DEST$CONFIG_DIR/linux.yaml"
    local cursor
    check_config_dir "$DEST$CONFIG_DIR"
    check_keys_file "$file"
    if is_present "$file"; then
        "$RD_HEAD" -c $((SETTINGS_MAX_BYTES + 1)) "$file" >"$LINUX_EXISTING"
        [ "$(stat -c %s "$LINUX_EXISTING")" -le "$SETTINGS_MAX_BYTES" ] || fail "$(quoted "$file") is larger than $SETTINGS_MAX_BYTES bytes, nothing was changed"
        HAS_SETTINGS=1
        cursor="$(sed -nE "s/$CURSOR_LINE/\\2/p" "$LINUX_EXISTING")"
        [ -n "$cursor" ] || fail "$(quoted "$file") has no cursor_file line this installer can read: see 'Agent updates' in README.md"
        [ "$(dirname "$cursor")" = "$AGENT_STATE_DIR" ] || fail "$(quoted "$file") has its cursor_file outside $AGENT_STATE_DIR: see 'Agent updates' in README.md"
    fi
}

take_update_lock() {
    local lock="$DEST$UPDATE_DIR/lock"
    check_root_dir "$DEST$STATE_DIR" 700
    check_root_dir "$DEST$AGENT_STATE_DIR" 700
    check_root_dir "$DEST$UPDATE_DIR" 700
    if is_present "$lock"; then
        [ ! -L "$lock" ] || fail "$(quoted "$lock") is a symbolic link"
        { [ -f "$lock" ] && [ "$(stat -c '%u %h %a' "$lock")" = '0 1 600' ]; } || fail "$(quoted "$lock") is not a regular root 0600 file with one link"
        exec 8<"$lock"
        "$FLOCK_PROGRAM" -n 8 || fail "update in progress: run the same command again later"
    fi
    ! is_present "$DEST$UPDATE_DIR/pending" || fail 'an update is waiting for its confirmation: see "Interrupted update" in README.md'
}

systemctl_once() {
    "$TIMEOUT_PROGRAM" "$SYSTEMCTL_TIMEOUT_SECONDS" "$SYSTEMCTL" "$@"
}

repeat_until_accepted() {
    local attempt
    local accepted=0
    for ((attempt = 1; attempt <= SYSTEMCTL_ATTEMPTS && accepted == 0; attempt++)); do
        if "$@"; then
            accepted=1
        elif [ "$attempt" -lt "$SYSTEMCTL_ATTEMPTS" ]; then
            sleep "$SYSTEMCTL_WAIT_SECONDS"
        fi
    done
    [ "$accepted" -eq 1 ]
}

systemd_accepts() {
    local facts="$1"
    shift
    repeat_until_accepted systemctl_once "$@" || fail "systemd did not accept $1 (a system update may be running): $facts, run the same command again"
}

files_in_place() {
    if [ "$STOPPED_HERE" -eq 1 ]; then echo "the files are in place, the agent is stopped"; else echo "the files are in place"; fi
}

read_running_once() {
    local state
    state="$(systemctl_once show -p ActiveState --value "$1")" || state=""
    case "$state" in
        active | reloading | refreshing) UNIT_RUNNING=1 ;;
        inactive | failed | activating | deactivating) UNIT_RUNNING=0 ;;
        *) false ;;
    esac
}

unit_is_running() {
    local unit="$1" facts="$2"
    repeat_until_accepted read_running_once "$unit" || fail "systemd did not give the state of $unit (a system update may be running): $facts, run the same command again"
    [ "$UNIT_RUNNING" -eq 1 ]
}

check_destinations() {
    local directory unit_directory
    for directory in "$DEST/etc" "$DEST/var/lib"; do
        if [ -d "$directory" ]; then refuse_unsafe_ancestors "$directory"; fi
    done
    check_config_dir "$DEST$CONFIG_DIR"
    check_root_dir "$DEST$STATE_DIR" 700
    check_root_dir "$DEST$AGENT_STATE_DIR" 700
    check_root_dir "$DEST$AGENT_STATE_DIR/shell" 700
    if [ -e "$DEST$CONFIG_DIR/shell.yaml" ] || [ -L "$DEST$CONFIG_DIR/shell.yaml" ]; then
        fail "a shell.yaml from an earlier install is present: remove it or keep it deliberately"
    fi
    check_keys_file "$DEST$CONFIG_DIR/$KEYS_NAME"
    check_keys_file "$DEST$CONFIG_DIR/linux.yaml"
    check_marker "$DEST$CONFIG_DIR/$KEYS_MARKER_NAME"
    for unit_directory in "${OTHER_UNIT_DIRS[@]}"; do
        if [ -e "$DEST$unit_directory/$LAB_UNIT_NAME" ] || [ -L "$DEST$unit_directory/$LAB_UNIT_NAME" ]; then
            fail "another agent unit is installed"
        fi
    done
    if service_managed; then
        [ "$("$SYSTEMCTL" show -p LoadState --value "$LAB_UNIT_NAME")" = not-found ] || fail "another agent unit is installed"
    fi
}

service_managed() {
    [ -z "$DEST" ] || [ -x "$SYSTEMCTL" ]
}

unit_property() {
    "$SYSTEMCTL" show -p "$1" --value "$UNIT_NAME"
}

# Before any write: with the new keys in place and the old program still running, the agent would go deaf.
refuse_drop_ins() {
    local drop_ins
    systemd_accepts "nothing was changed" daemon-reload
    drop_ins="$(unit_property DropInPaths)" || fail "DropInPaths of $UNIT_NAME unknown, nothing was changed"
    [ -z "$drop_ins" ] ||
        fail "$UNIT_NAME has drop-in files ($(quoted "$drop_ins")): --restart-running does not restart such a unit, nothing was changed; move them away, run systemctl daemon-reload and the same command again, or keep them and follow 'A unit with drop-in files' in README.md"
}

stop_if_allowed() {
    local refuse_manual_stop
    refuse_manual_stop="$(unit_property RefuseManualStop)" || fail "RefuseManualStop unknown"
    case "$refuse_manual_stop" in
        yes)
            if [ "$RESTART_RUNNING" -eq 0 ]; then refuse_added_keys; else refuse_drop_ins; fi
            RUNNING_OLD=1
            ;;
        no)
            "$SYSTEMCTL" stop "$UNIT_NAME" || fail "systemctl stop $UNIT_NAME failed"
            STOPPED_HERE=1
            ;;
        *) fail "RefuseManualStop unknown" ;;
    esac
}

agent_is_replaced() {
    local old_pid="$1" old_restarts="$2"
    local state restarts pid
    state="$(unit_property ActiveState)" || state=""
    restarts="$(unit_property NRestarts)" || restarts=0
    pid="$(unit_property MainPID)" || pid=0
    [ "$state" = active ] && [[ $restarts =~ ^[0-9]+$ ]] && [[ $pid =~ ^[1-9][0-9]*$ ]] && [ "$restarts" -gt "$old_restarts" ] && [ "$pid" -ne "$old_pid" ] &&
        [ "$(readlink "$PROC_DIR/$pid/exe" || true)" = "$BINARY" ]
}

agent_reading() {
    "$SYSTEMCTL" show -p ActiveState -p MainPID -p NRestarts "$UNIT_NAME" || true
}

reading_is_active() {
    local reading=$'\n'"$1"$'\n'
    [[ $reading == *$'\nActiveState=active\n'* ]] && [[ $reading =~ $'\nMainPID='[1-9][0-9]*$'\n' ]] && [[ $reading =~ $'\nNRestarts='[0-9]+$'\n' ]]
}

wait_until_stable() {
    local current previous attempt
    local stable=0
    current="$(agent_reading)"
    for ((attempt = 0; attempt < START_ATTEMPTS && stable == 0; attempt++)); do
        sleep "$START_WAIT_SECONDS"
        previous="$current"
        current="$(agent_reading)"
        if [ "$current" = "$previous" ] && reading_is_active "$current"; then stable=1; fi
    done
    [ "$stable" -eq 1 ]
}

start_agent() {
    "$SYSTEMCTL" start "$UNIT_NAME" || fail "$NOT_STARTED_LINE"
    wait_until_stable || fail "$NOT_STARTED_LINE"
}

restart_running_agent() {
    local restart drop_ins old_pid old_restarts
    local attempt=0 replaced=0
    restart="$(unit_property Restart)" || fail "Restart of $UNIT_NAME unknown"
    [ "$restart" = always ] || fail "$UNIT_NAME has Restart=$restart, not always: it would not come back, nothing was killed"
    drop_ins="$(unit_property DropInPaths)" || fail "DropInPaths of $UNIT_NAME unknown"
    [ -z "$drop_ins" ] || fail "$UNIT_NAME has drop-in files, nothing was killed"
    old_pid="$(unit_property MainPID)" || fail "MainPID of $UNIT_NAME unknown"
    old_restarts="$(unit_property NRestarts)" || fail "NRestarts of $UNIT_NAME unknown"
    [[ $old_pid =~ ^[1-9][0-9]*$ ]] && [[ $old_restarts =~ ^[0-9]+$ ]] || fail "MainPID or NRestarts of $UNIT_NAME unknown"
    # The program that ends here may already have taken the new keys: its record says nothing about the next one.
    mark_audit
    "$SYSTEMCTL" kill --kill-who=main --signal=SIGTERM "$UNIT_NAME" || fail "systemctl kill $UNIT_NAME failed"
    while [ "$replaced" -eq 0 ] && [ "$attempt" -lt "$RESTART_WAIT_ATTEMPTS" ]; do
        sleep "$RESTART_POLL_SECONDS"
        attempt=$((attempt + 1))
        if agent_is_replaced "$old_pid" "$old_restarts"; then replaced=1; fi
    done
    { [ "$replaced" -eq 1 ] && wait_until_stable && agent_is_replaced "$old_pid" "$old_restarts"; } ||
        fail "$UNIT_NAME did not come back with the new binary, see journalctl -u ostyr-agent-linux"
    echo "ostyr-agent-linux restarted with the new binary (no agent.tamper and no audit line records the kill until T947D)"
}

place_file() {
    local source="$1" target="$2" mode="$3"
    local temporary
    if [ -f "$target" ] && [ ! -L "$target" ] && cmp -s "$source" "$target" && [ "$(stat -c '%U:%G %a' "$target")" = "root:root $mode" ]; then
        :
    else
        temporary="$(mktemp "$(dirname "$target")/.$(basename "$target").XXXXXX")"
        cat "$source" >"$temporary"
        chmod "$mode" "$temporary"
        chown root:root "$temporary"
        sync "$temporary"
        mv -fT "$temporary" "$target"
    fi
}

keys_are_empty() {
    cmp -s "$1" <(printf 'keys: []\n')
}

file_digest() {
    sha256sum <"$1" | cut -d' ' -f1
}

keys_match_marker() {
    [ -e "$2" ] && [ "$(file_digest "$1")" = "$(head -n 1 "$2")" ]
}

keys_may_be_replaced() {
    local keys="$1" marker="$2"
    keys_are_empty "$keys" || keys_match_marker "$keys" "$marker"
}

issued_date() {
    date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'second %s' "$1"
}

count_installed_keys() {
    local keys="$1" label="$2"
    local lines_in_file
    check_keys_bytes "$keys" "$label"
    lines_in_file="$(wc -l <"$keys")"
    [ "$(tail -c 1 "$keys" | wc -l)" -eq 1 ] || lines_in_file=0
    case "$lines_in_file" in
        "$LEGACY_KEYS_LINE_COUNT") INSTALLED_KEY_COUNT=1 ;;
        "$FIRST_KEYS_LINE_COUNT") INSTALLED_KEY_COUNT="$FIRST_KEY_COUNT" ;;
        "$KEYS_LINE_COUNT") INSTALLED_KEY_COUNT="$KEY_COUNT" ;;
        *) fail "$label is not $LEGACY_KEYS_LINE_COUNT, $FIRST_KEYS_LINE_COUNT or $KEYS_LINE_COUNT LF-terminated lines" ;;
    esac
    read_keys "$keys" "$label" "$INSTALLED_KEY_COUNT"
}

refuse_keys_older_than() {
    local keys="$1" label="$2"
    local j
    local -a installed_keys installed_not_before
    count_installed_keys "$keys" "$label"
    installed_keys=("${READ_PUBLIC_KEYS[@]}")
    installed_not_before=("${READ_NOT_BEFORE[@]}")
    [ "$BUNDLE_KEY_COUNT" -ge "$INSTALLED_KEY_COUNT" ] ||
        fail "$KEYS_NAME: the bundle holds fewer command keys than $label: issue a new bundle with all of them (the way back to fewer keys: 'Command keys' in README.md), nothing was changed"
    read_keys "$BUNDLE_COPY/$KEYS_NAME" "$KEYS_NAME" "$BUNDLE_KEY_COUNT"
    for ((j = 0; j < INSTALLED_KEY_COUNT; j++)); do
        { [ "${READ_PUBLIC_KEYS[j]}" = "${installed_keys[j]}" ] && [ "${READ_NOT_BEFORE[j]}" = "${installed_not_before[j]}" ]; } ||
            number_is_below "${installed_not_before[j]}" "${READ_NOT_BEFORE[j]}" ||
            fail "$KEYS_NAME: the bundle's key ${KEY_IDS[j]} (issued $(issued_date "${READ_NOT_BEFORE[j]}")) is not newer than the installed one (issued $(issued_date "${installed_not_before[j]}")): issue a new bundle"
    done
}

refuse_older_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME"
    if [ "$HAS_KEYS" -eq 1 ] && [ -e "$keys" ] && ! keys_are_empty "$keys" && keys_may_be_replaced "$keys" "$marker"; then
        refuse_keys_older_than "$keys" "the installed $(quoted "$keys")"
    fi
}

# For an agent that goes on with its old program: that program may not know the added keys. It would refuse the whole file at its next session and send nothing more.
refuse_added_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME" previous="$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"
    local file="$keys"
    case "$EARLIER_RUN" in open | missing) file="$previous" ;; esac
    if [ "$HAS_KEYS" -eq 1 ] && { [ "$file" = "$previous" ] || [ ! -e "$file" ] || keys_may_be_replaced "$file" "$marker"; }; then
        INSTALLED_KEY_COUNT=0
        if [ -e "$file" ] && ! keys_are_empty "$file"; then count_installed_keys "$file" "$(quoted "$file")"; fi
        [ "$BUNDLE_KEY_COUNT" -le "$INSTALLED_KEY_COUNT" ] ||
            fail "this bundle adds command keys, and the running agent would keep its old program: run the same command with --restart-running, or give the keys alone with --replace-keys, nothing was changed"
    fi
}

# Writes nothing. EARLIER_RUN: none (no copy), ended (the copy may go), open (the installed file waits for its proof), missing (the copy is all there is).
judge_earlier_run() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME" previous="$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"
    local way
    way="an earlier run was cut: remove that copy with rm $(quoted "$previous") and $SAME_COMMAND_LINE"
    check_keys_file "$previous"
    if [ ! -e "$previous" ]; then
        EARLIER_RUN=none
    elif [ -e "$keys" ] && { keys_match_marker "$keys" "$marker" || cmp -s "$keys" "$previous"; }; then
        EARLIER_RUN=ended
    else
        if [ -e "$keys" ]; then EARLIER_RUN=open; else EARLIER_RUN=missing; fi
        keys_match_marker "$previous" "$marker" || { keys_are_empty "$previous" && [ ! -e "$marker" ]; } || fail "$(quoted "$previous") is not a keys file that $KEYS_MARKER_NAME names; $way"
        keys_are_empty "$previous" || (count_installed_keys "$previous" "$(quoted "$previous")") || fail "$way"
        if [ "$HAS_KEYS" -eq 1 ]; then
            keys_are_empty "$previous" || refuse_keys_older_than "$previous" "$(quoted "$previous")"
            if [ -e "$keys" ] && ! keys_are_empty "$keys" && (count_installed_keys "$keys" "$KEYS_NAME") 2>/dev/null; then
                refuse_keys_older_than "$keys" "the installed $(quoted "$keys")"
            fi
        fi
    fi
}

last_keys_verdict() {
    local digest="$1" mark="${2:-0}" audit="$DEST$CHANNEL_AUDIT" copy="$BUNDLE_COPY/render/audit.tail"
    local record="" bytes="$AUDIT_TAIL_BYTES" fresh=0
    if [ "$mark" -gt 0 ] && [ -f "$audit" ]; then
        fresh=$(($(stat -c %s "$audit") - mark))
        if [ "$fresh" -ge 0 ] && [ "$fresh" -lt "$bytes" ]; then bytes="$fresh"; fi
    fi
    if [ -f "$audit" ] && [ ! -L "$audit" ] && tail -c "$bytes" "$audit" >"$copy"; then
        record="$("$RD_HEAD" -n "$(wc -l <"$copy")" "$copy" | grep -aoE "$KEYS_RECORD_RE" | tail -n 1 || true)"
    fi
    if [[ $record =~ $KEYS_RECORD_RE ]] && [ "${BASH_REMATCH[1]}" = "$digest" ]; then echo "${BASH_REMATCH[2]}"; else echo none; fi
}

wait_keys_verdict() {
    local digest="$1" attempts="$2"
    local attempt
    KEYS_VERDICT="$(last_keys_verdict "$digest")"
    for ((attempt = 1; attempt < attempts; attempt++)); do
        [ "$KEYS_VERDICT" = none ] || break
        sleep "$AUDIT_WAIT_SECONDS"
        KEYS_VERDICT="$(last_keys_verdict "$digest")"
    done
}

# The last record says "applied", but an earlier program may have written it: did the running process refuse the file after it? "unread": the journal gave no answer.
verdict_since_the_record() {
    local copy="$BUNDLE_COPY/render/audit.tail" pid line moment="" refusals
    pid="$(unit_property MainPID)" || pid=0
    line="$("$RD_HEAD" -n "$(wc -l <"$copy")" "$copy" | grep -aE "$KEYS_RECORD_RE" | tail -n 1 || true)"
    if [[ $line =~ $RECORD_TIME_RE ]]; then moment="$(date -u -d "${BASH_REMATCH[1]}" +%s.%6N)" || moment=""; fi
    if [ -n "$moment" ] && [[ $pid =~ ^[1-9][0-9]*$ ]] && refusals="$(read_journal -b -o cat "--since=@$moment" "_PID=$pid" | { grep -aEc "$KEYS_REFUSED_RE" || true; })"; then
        if [ "$refusals" -eq 0 ]; then echo applied; else echo refused; fi
    else
        echo unread
    fi
}

read_journal() {
    "$TIMEOUT_PROGRAM" "$SYSTEMCTL_TIMEOUT_SECONDS" "$DEST$JOURNALCTL_PROGRAM" -q --no-pager "$@" 2>/dev/null
}

mark_audit() {
    if [ -f "$DEST$CHANNEL_AUDIT" ]; then AUDIT_MARK="$(stat -c %s "$DEST$CHANNEL_AUDIT")"; fi
}

# Before the first change: what the agent says of its keys counts from here on.
note_keys_start() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME"
    if [ -f "$keys" ]; then KEYS_BEFORE="$(file_digest "$keys")"; fi
    mark_audit
    if is_runnable "$JOURNALCTL_PROGRAM"; then JOURNAL_CURSOR="$(read_journal -n 0 --show-cursor | sed -n 's/^-- cursor: //p' || true)"; fi
}

# Only the running program is asked, by its process id, and only since the cursor. Its refusal in the journal wins, except over a record of a new file that an agent which was not restarted wrote:
# such an agent may have refused the file of before after the cursor. For a file that did not change, the record can be older than the program: the journal is asked since the record. "unread": the journal was not read to its end.
read_start_verdict() {
    local digest="$1" journal="$BUNDLE_COPY/render/journal.tail"
    local pid record whole=0
    pid="$(unit_property MainPID)" || pid=0
    if [[ $pid =~ ^[1-9][0-9]*$ ]] && read_journal -b -o cat ${JOURNAL_CURSOR:+"--after-cursor=$JOURNAL_CURSOR"} "_PID=$pid" | "$RD_HEAD" -c $((AUDIT_TAIL_BYTES + 1)) >"$journal" &&
        [ "$(stat -c %s "$journal")" -le "$AUDIT_TAIL_BYTES" ]; then
        whole=1
    fi
    record="$(last_keys_verdict "$digest" "$AUDIT_MARK")"
    if [ -f "$journal" ] && grep -aEq "$KEYS_REFUSED_RE" "$journal" && ! { is_left_running && [ "$digest" != "$KEYS_BEFORE" ] && [ "$record" = applied ]; }; then
        START_VERDICT=refused
    elif is_left_running && [ "$digest" = "$KEYS_BEFORE" ] && [ "$record" = applied ]; then
        START_VERDICT="$(verdict_since_the_record)"
    elif [ "$record" != none ]; then
        START_VERDICT="$record"
    elif [ "$whole" -eq 1 ]; then
        START_VERDICT=none
    else
        START_VERDICT=unread
    fi
}

is_left_running() {
    [ "$RUNNING_OLD" -eq 1 ] && [ "$RESTART_RUNNING" -eq 0 ]
}

# An agent that was not restarted and whose file did not change writes nothing new: its last record counts, however old.
ask_started_agent() {
    local digest attempt
    digest="$(file_digest "$DEST$CONFIG_DIR/$KEYS_NAME")"
    if is_left_running && [ "$digest" = "$KEYS_BEFORE" ]; then AUDIT_MARK=0; fi
    read_start_verdict "$digest"
    for ((attempt = 1; attempt < START_KEYS_ATTEMPTS; attempt++)); do
        [ "$START_VERDICT" != applied ] || break
        sleep "$START_KEYS_WAIT_SECONDS"
        read_start_verdict "$digest"
    done
    case "$START_VERDICT" in
        applied) echo "the agent took its command keys ($NOT_CONNECTED_LINE)" ;;
        none) echo "$KEYS_NOT_SAID_LINE" ;;
        unread) echo "$KEYS_NOT_SAID_LINE (the script could not read the journal to its end)" ;;
    esac
}

refuse_deaf_agent() {
    [ "$START_VERDICT" != refused ] ||
        fail "the agent runs but refuses its command keys and sends nothing (reason in journalctl -u ostyr-agent-linux): its program is older than the keys, or a key is not valid; run the same command with --restart-running and a stage of the platform's release, or issue a new bundle"
}

place_key_file() {
    place_file "$1" "$2" "$3"
    sync "$DEST$CONFIG_DIR"
}

mark_installed_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME" render="$BUNDLE_COPY/render/installed.issued"
    if keys_are_empty "$keys"; then
        rm -f -- "$marker"
        sync "$DEST$CONFIG_DIR"
    else
        file_digest "$keys" >"$render"
        place_key_file "$render" "$marker" 644
    fi
}

remove_previous_keys() {
    rm -f -- "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"
    sync "$DEST$CONFIG_DIR"
}

put_previous_keys_back() {
    mv -fT "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME" "$DEST$CONFIG_DIR/$KEYS_NAME" ||
        fail "the old $KEYS_NAME could not be put back: the NEW file is still in place, the old keys are in $(quoted "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"), $SAME_COMMAND_LINE"
    sync "$DEST$CONFIG_DIR"
}

# While the new file waits for its answer: a program older than the keys refuses it and goes deaf, so a stop never leaves it in place without a word.
put_back_on_a_stop() {
    trap 'trap "" "${STOP_SIGNALS[@]}"; put_previous_keys_back; fail "stopped before the agent answered: $OLD_KEYS_LINE"' "${STOP_SIGNALS[@]}"
}

# The full install asks once and never waits: its unit may be stopped. --replace-keys keeps an open copy as its way back.
end_earlier_run() {
    local attempts="$1"
    if [ "$EARLIER_RUN" = open ]; then
        wait_keys_verdict "$(file_digest "$DEST$CONFIG_DIR/$KEYS_NAME")" "$attempts"
        trap '' "${STOP_SIGNALS[@]}"
        if [ "$KEYS_VERDICT" = applied ]; then
            mark_installed_keys
            EARLIER_RUN=ended
            echo "an earlier run was cut after the agent took its keys: those keys are the installed ones"
        elif [ "$MODE_REPLACE" -eq 0 ]; then
            EARLIER_RUN=missing
        fi
    fi
    case "$EARLIER_RUN" in
        ended) remove_previous_keys ;;
        missing)
            put_previous_keys_back
            echo "an earlier run was cut: $OLD_KEYS_LINE, this run goes on"
            ;;
    esac
    [ "$EARLIER_RUN" = open ] || trap - "${STOP_SIGNALS[@]}"
}

place_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME"
    local present=1
    if [ ! -e "$keys" ] && [ ! -L "$keys" ]; then present=0; fi
    if [ "$present" -eq 0 ] || { [ "$HAS_KEYS" -eq 1 ] && keys_may_be_replaced "$keys" "$marker"; }; then
        place_key_file "$BUNDLE_COPY/render/$KEYS_NAME" "$keys" 644
        if [ "$HAS_KEYS" -eq 1 ]; then place_key_file "$BUNDLE_COPY/render/$KEYS_MARKER_NAME" "$marker" 644; fi
    elif ! cmp -s "$BUNDLE_COPY/render/$KEYS_NAME" "$keys"; then
        echo "agent-linux-install: warning: $(quoted "$keys") holds keys this bundle did not issue, it was kept" >&2
    elif [ "$HAS_KEYS" -eq 1 ]; then
        place_key_file "$BUNDLE_COPY/render/$KEYS_MARKER_NAME" "$marker" 644
    fi
}

check_bundle_of_this_host() {
    local file="$DEST$CONFIG_DIR/agent.yaml" copy="$BUNDLE_COPY/render/agent.installed"
    local line
    check_keys_file "$file"
    [ -e "$file" ] || fail "no agent is installed here ($(quoted "$file") is missing), nothing was changed"
    "$RD_HEAD" -c $((MAX_AGENT_YAML_BYTES + 1)) "$file" >"$copy"
    [ "$(stat -c %s "$copy")" -le "$MAX_AGENT_YAML_BYTES" ] || fail "$(quoted "$file") is larger than $MAX_AGENT_YAML_BYTES bytes, nothing was changed"
    for line in "tenant: \"$ENROL_TENANT\"" "agent_id: \"$ENROL_AGENT_ID\""; do
        { [ "$(grep -ac "^${line%%:*}:" "$copy" || true)" -eq 1 ] && grep -aqFx -- "$line" "$copy"; } ||
            fail "the bundle was made for another agent: its ${line%%:*} is not the one of the installed agent.yaml, nothing was changed"
    done
}

complete_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" render="$BUNDLE_COPY/render/$KEYS_NAME"
    local text="no proof that the agent took the new keys: its program is older than this script (update it first), or it could not read or write its files (see journalctl -u ostyr-agent-linux)"
    echo "the new keys are in place: waiting for the agent to take them, two minutes at most" || true
    wait_keys_verdict "$(file_digest "$render")" "$AUDIT_ATTEMPTS"
    trap '' "${STOP_SIGNALS[@]}"
    if [ "$KEYS_VERDICT" = applied ] && ! cmp -s "$render" "$keys"; then
        KEYS_VERDICT=differs
        text="the agent took the new keys but the file is no longer the one that was placed: $SAME_COMMAND_LINE"
    elif [ "$KEYS_VERDICT" = refused ]; then
        text="the agent refused the new keys (reason in channel-audit.log): issue a new bundle"
    fi
    if [ "$KEYS_VERDICT" != applied ]; then
        put_previous_keys_back
        fail "$text; $OLD_KEYS_LINE"
    fi
    mark_installed_keys
    remove_previous_keys
    echo "command keys replaced: the agent took the new keys ($NOT_CONNECTED_LINE), $CONFIG_DIR/$KEYS_NAME SHA-256 $(file_digest "$keys")"
}

confirm_installed_keys() {
    wait_keys_verdict "$(file_digest "$BUNDLE_COPY/render/$KEYS_NAME")" "$AUDIT_ATTEMPTS"
    [ "$KEYS_VERDICT" != refused ] || fail "the agent refuses the installed keys (reason in channel-audit.log): issue a new bundle, nothing was changed"
    if [ "$KEYS_VERDICT" = applied ]; then KEYS_VERDICT="$(verdict_since_the_record)"; fi
    [ "$KEYS_VERDICT" != refused ] ||
        fail "the running agent refuses the installed keys and sends nothing (reason in journalctl -u ostyr-agent-linux): its program is older than the keys; run install.sh --restart-running with a stage of the platform's release and this bundle, nothing was changed"
    [ "$KEYS_VERDICT" != unread ] ||
        fail "the command keys are in place, but the script could not read in the journal whether the running agent refuses them: look in journalctl -u ostyr-agent-linux for a line that names $KEYS_NAME, nothing was changed"
    [ "$KEYS_VERDICT" = applied ] ||
        fail "the command keys are in place, but the agent has not said that it uses them: restart it (systemctl kill --kill-who=main --signal=SIGTERM ostyr-agent-linux), then $SAME_COMMAND_LINE, nothing was changed"
    mark_installed_keys
    echo "command keys already in place: the agent took them ($NOT_CONNECTED_LINE), the keys were not changed"
}

switch_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" previous="$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"
    if [ "$EARLIER_RUN" != open ]; then
        mark_installed_keys
        place_key_file "$keys" "$previous" "$(stat -c %a "$keys")"
    fi
    put_back_on_a_stop
    place_key_file "$BUNDLE_COPY/render/$KEYS_NAME" "$keys" 644
    complete_keys
}

refuse_unready_agent() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME"
    [ "$HAS_KEYS" -eq 1 ] || fail "the bundle holds no $KEYS_NAME: reissue it with issue-agent.sh, nothing was changed"
    if [ -d "$DEST/etc" ]; then refuse_unsafe_ancestors "$DEST/etc"; fi
    check_config_dir "$DEST$CONFIG_DIR"
    check_keys_file "$keys"
    check_marker "$marker"
    check_bundle_of_this_host
    { service_managed && unit_is_running "$UNIT_NAME" "nothing was changed"; } ||
        fail "$UNIT_NAME is not running: only a running agent takes new keys; start it, or run the full install (install.sh <stage dir> <bundle dir> <bundle sha256>), nothing was changed"
    judge_earlier_run
    if [ ! -e "$keys" ]; then
        [ "$EARLIER_RUN" = missing ] || fail "$(quoted "$keys") is missing and no copy of it is left: run the full install (install.sh <stage dir> <bundle dir> <bundle sha256>), nothing was changed"
    elif [ "$EARLIER_RUN" != open ] && ! cmp -s "$BUNDLE_COPY/$KEYS_NAME" "$keys"; then
        keys_may_be_replaced "$keys" "$marker" || fail "$(quoted "$keys") holds keys that this script did not place (see 'Command keys' in README.md), nothing was changed"
        refuse_older_keys
    fi
}

replace_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" render="$BUNDLE_COPY/render/$KEYS_NAME"
    mkdir "$BUNDLE_COPY/render"
    refuse_unready_agent
    cat "$BUNDLE_COPY/$KEYS_NAME" >"$render"
    if [ "$EARLIER_RUN" = open ]; then put_back_on_a_stop; fi
    if [ "$EARLIER_RUN" = open ] && cmp -s "$render" "$keys"; then
        complete_keys
    else
        end_earlier_run "$AUDIT_ATTEMPTS"
        if cmp -s "$render" "$keys"; then confirm_installed_keys; else switch_keys; fi
    fi
    echo "the certificate and the private key of the bundle were not installed: delete the bundle, and revoke its serial if it was lost"
}

is_ipv4_port() {
    local value="$1"
    local i
    [[ $value =~ $IPV4_PORT_RE ]] || return 1
    for i in 1 2 3 4; do
        [ "${BASH_REMATCH[i]}" -le "$MAX_OCTET" ] || return 1
    done
    [ "${BASH_REMATCH[5]}" -le "$MAX_PORT" ] && [ "${value%:*}" != 0.0.0.0 ] && [ "${value%:*}" != 255.255.255.255 ]
}

is_dns_port() {
    local value="$1"
    local host port
    [[ $value =~ ^(.+):([1-9][0-9]{0,4})$ ]] || return 1
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
    [ "$port" -le "$MAX_PORT" ] && [ "${#host}" -le "$MAX_DNS_BYTES" ] && [[ $host =~ $DNS_RE ]] && ! [[ $host =~ $NUMERIC_TAIL_RE ]]
}

check_rd_host_port() {
    local label="$1" value="$2"
    [ "${#value}" -le "$RD_HOST_PORT_MAX_BYTES" ] || fail "$label is not <IPv4>:<port> or <DNS name>:<port>"
    is_ipv4_port "$value" || is_dns_port "$value" || fail "$label is not <IPv4>:<port> or <DNS name>:<port>"
}

refuse_untrusted_input_file() {
    local label="$1" path="$2" max_bytes="$3"
    local resolved
    [ ! -L "$path" ] || fail "the $label $(quoted "$path") is a symbolic link"
    [ -f "$path" ] || fail "the $label $(quoted "$path") is not a regular file"
    resolved="$(realpath "$path")"
    refuse_unsafe_ancestors "$(dirname "$resolved")"
    [ "$(stat -c '%u %h' "$resolved")" = "0 1" ] || fail "the $label $(quoted "$path") is not root-owned with one link"
    [ $((8#$(stat -c %a "$resolved") & 8#022)) -eq 0 ] || fail "the $label $(quoted "$path") is group- or other-writable"
    [ "$(stat -c %s "$resolved")" -le "$max_bytes" ] || fail "the $label $(quoted "$path") is larger than $max_bytes bytes"
}

count_release_lines() {
    grep -acE "$2" "$1" || true
}

check_release_field() {
    local file="$1" field="$2" value="$3" expected="$4"
    { [ "$(count_release_lines "$file" "^ *(- +)?$field *:")" -eq "$expected" ] && [ "$(count_release_lines "$file" "^ *(- +)?$field: +$value *\$")" -eq "$expected" ]; } ||
        fail "the $RELEASE_LABEL does not hold one valid, unquoted $field for each key"
}

check_release_text() {
    local file="$1"
    local text key_lines
    [ "$(stat -c %s "$file")" -le "$RELEASE_MAX_BYTES" ] || fail "the $RELEASE_LABEL is larger than $RELEASE_MAX_BYTES bytes"
    [ "$(sha256sum <"$file" | cut -d' ' -f1)" = "$RELEASE_DIGEST_ARG" ] || fail "the $RELEASE_LABEL does not match the digest given"
    [ "$(tr -d ' -~\n' <"$file" | wc -c)" -eq 0 ] || fail "the $RELEASE_LABEL holds a byte that is not printable ASCII or LF"
    for text in "${RELEASE_FORBIDDEN_BYTES[@]}"; do
        ! grep -aqF -e "$text" "$file" || fail "the $RELEASE_LABEL holds a character the agent refuses"
    done
    for text in "${RELEASE_FORBIDDEN_SEQUENCES[@]}"; do
        ! grep -aqF -e "$text" "$file" || fail "the $RELEASE_LABEL holds a sequence the agent refuses"
    done
    key_lines="$(count_release_lines "$file" '^ *-')"
    { [ "$key_lines" -ge 1 ] && [ "$key_lines" -le "$RELEASE_MAX_KEYS" ]; } || fail "the $RELEASE_LABEL does not hold 1 to $RELEASE_MAX_KEYS keys"
    check_release_field "$file" id "$RELEASE_ID_VALUE" "$key_lines"
    check_release_field "$file" public_key "$RELEASE_KEY_VALUE" "$key_lines"
}

release_key_ids() {
    local -a ids
    mapfile -t ids < <(sed -nE "s/^ *(- +)?id: +($RELEASE_ID_VALUE) *\$/\2/p" "$1")
    if [ "${#ids[@]}" -eq 0 ]; then ids=(none); fi
    printf '%s' "${ids[*]:0:RELEASE_MAX_KEYS}"
    if [ "${#ids[@]}" -gt "$RELEASE_MAX_KEYS" ]; then printf ' and %s more' $((${#ids[@]} - RELEASE_MAX_KEYS)); fi
}

refuse_other_release_keys() {
    local installed="$DEST$CONFIG_DIR/$RELEASE_NAME" copy="$BUNDLE_COPY/render/release-keys.installed"
    local digest
    check_keys_file "$installed"
    if [ -e "$installed" ]; then
        "$RD_HEAD" -c $((RELEASE_MAX_BYTES + 1)) "$installed" >"$copy"
        digest="SHA-256 $(sha256sum <"$copy" | cut -d' ' -f1)"
        [ "$(stat -c %s "$copy")" -le "$RELEASE_MAX_BYTES" ] || digest="larger than $RELEASE_MAX_BYTES bytes"
        cmp -s "$copy" "$BUNDLE_COPY/render/$RELEASE_NAME" ||
            fail "$(quoted "$installed") is another $RELEASE_LABEL ($digest, key ids: $(release_key_ids "$copy")), nothing was changed: review it, run rm $(quoted "$installed"), then run the same command again"
    fi
}

prepare_release_keys() {
    local copy="$BUNDLE_COPY/render/$RELEASE_NAME"
    refuse_untrusted_input_file "$RELEASE_LABEL" "$RELEASE_FILE_ARG" "$RELEASE_MAX_BYTES"
    "$RD_HEAD" -c $((RELEASE_MAX_BYTES + 1)) "$(realpath "$RELEASE_FILE_ARG")" >"$copy"
    check_release_text "$copy"
    refuse_other_release_keys
}

place_release_keys() {
    local installed="$DEST$CONFIG_DIR/$RELEASE_NAME"
    place_file "$BUNDLE_COPY/render/$RELEASE_NAME" "$installed" 600
    echo "release keys: $(quoted "$installed") SHA-256 $(sha256sum <"$installed" | cut -d' ' -f1), key ids: $(release_key_ids "$installed")"
}

check_rd_key_text() {
    local file="$1"
    local text
    text="$("$RD_HEAD" -c $((RD_KEY_MAX_BYTES + 1)) "$file"; printf x)"
    text="${text%x}"
    text="${text%$'\n'}"
    [[ $text =~ $RD_KEY_RE ]] || fail "the hbbs key file does not hold one 44 character base64 key"
    RD_KEY="$text"
}

refuse_stock_rustdesk() {
    local status unit_directory name
    if [ -x "$RD_DPKG_QUERY" ]; then
        status="$("$RD_DPKG_QUERY" -W -f="\${db:Status-Status}" "$RD_STOCK_PACKAGE" 2>/dev/null || true)"
        [ -z "$status" ] || [ "$status" = not-installed ] || fail "the stock rustdesk package is installed: remove it first"
    fi
    for unit_directory in "${OTHER_UNIT_DIRS[@]}"; do
        for name in "$RD_STOCK_UNIT_NAME" "$RD_UNIT_NAME"; do
            ! is_present "$DEST$unit_directory/$name.d" || fail "$name has a drop-in directory in $unit_directory"
        done
        ! is_present "$DEST$unit_directory/$RD_STOCK_UNIT_NAME" || fail "$RD_STOCK_UNIT_NAME is installed in $unit_directory"
        if [ "$unit_directory" != "$UNIT_DIR" ]; then
            ! is_present "$DEST$unit_directory/$RD_UNIT_NAME" || fail "$RD_UNIT_NAME is installed in $unit_directory"
        fi
    done
    if is_present "$DEST$UNIT_DIR/$RD_UNIT_NAME"; then
        { [ ! -L "$DEST$UNIT_DIR/$RD_UNIT_NAME" ] && [ -f "$DEST$UNIT_DIR/$RD_UNIT_NAME" ]; } || fail "$RD_UNIT_NAME in $UNIT_DIR is not a regular file"
    fi
    if service_managed; then
        [ "$("$SYSTEMCTL" show -p LoadState --value "$RD_STOCK_UNIT_NAME")" = not-found ] || fail "$RD_STOCK_UNIT_NAME is known to systemd"
    fi
}

check_rd_regular_or_absent() {
    local path="$1"
    if is_present "$path"; then
        { [ ! -L "$path" ] && [ -f "$path" ]; } || fail "$(quoted "$path") is not a regular file"
    fi
}

check_rd_destinations() {
    local path
    for path in "$DEST/opt" "$DEST$RD_ROOT_HOME"; do
        if [ -d "$path" ]; then refuse_unsafe_ancestors "$path"; fi
    done
    for path in "$RD_OPT_PARENT" "$RD_OPT_DIR" "$RD_BINARY_DIR" "$RD_ROOT_HOME" "$RD_CONFIG_PARENT" "$RD_CONFIG_DIR" "$RD_LOCAL_DIR" "$RD_SHARE_DIR" "$RD_LOG_PARENT"; do
        check_config_dir "$DEST$path"
    done
    check_rd_regular_or_absent "$DEST$RD_BINARY"
    check_rd_regular_or_absent "$DEST$RD_CONFIG_DIR/RustDesk.toml"
    check_rd_regular_or_absent "$DEST$RD_CONFIG_DIR/RustDesk2.toml"
    check_keys_file "$DEST$RD_PEER_FILE"
}

check_rd_kept_config() {
    local file="$DEST$RD_CONFIG_DIR/RustDesk.toml"
    { [ -f "$file" ] && [ ! -L "$file" ]; } || fail "--keep-peer-id needs root's RustDesk.toml as a regular file and there is none"
    [ "$(stat -c '%u %a %h' "$file")" = "0 600 1" ] || fail "--keep-peer-id: root's RustDesk.toml is not root-owned, mode 600, with one link"
    [ "$(stat -c %s "$file")" -le "$RD_CONFIG_MAX_BYTES" ] || fail "--keep-peer-id: root's RustDesk.toml is larger than $RD_CONFIG_MAX_BYTES bytes"
    grep -q '^key_pair = \[' "$file" || fail "--keep-peer-id: root's RustDesk.toml holds no key pair"
}

rd_bytes() {
    local der_mode="$1" expected_count="$2" expected_prefix="$3" prefix_count="$4"
    local -a all_bytes
    if [ "$der_mode" = private ]; then
        read -r -a all_bytes < <("$RD_OPENSSL" pkey -in "$RD_RENDER/device.pem" -outform DER 2>/dev/null | "$RD_OD" -An -v -tu1 -w"$RD_OD_WIDTH")
    else
        read -r -a all_bytes < <("$RD_OPENSSL" pkey -in "$RD_RENDER/device.pem" -pubout -outform DER 2>/dev/null | "$RD_OD" -An -v -tu1 -w"$RD_OD_WIDTH")
    fi
    [ "${#all_bytes[@]}" -eq "$expected_count" ] && [ "${all_bytes[*]:0:prefix_count}" = "$expected_prefix" ] || fail "could not generate a key pair"
    RD_BYTES_OUT=("${all_bytes[@]:prefix_count:RD_KEY_LENGTH}")
}

rd_escape_bytes() {
    local byte
    for byte in "$@"; do printf '\\0%03o' "$byte"; done
}

generate_rd_key_pair() {
    local -a seed public derived prefix_bytes
    local escaped joined_secret joined_public
    "$RD_OPENSSL" genpkey -algorithm ed25519 -out "$RD_RENDER/device.pem" 2>/dev/null || fail "could not generate a key pair"
    rd_bytes private "$RD_PRIVATE_DER_LENGTH" "$RD_PRIVATE_PREFIX_TEXT" "$RD_PRIVATE_PREFIX_LENGTH"
    seed=("${RD_BYTES_OUT[@]}")
    rd_bytes public "$RD_PUBLIC_DER_LENGTH" "$RD_PUBLIC_PREFIX_TEXT" "$RD_PUBLIC_PREFIX_LENGTH"
    public=("${RD_BYTES_OUT[@]}")
    [ "${#seed[@]}" -eq "$RD_KEY_LENGTH" ] && [ "${#public[@]}" -eq "$RD_KEY_LENGTH" ] || fail "could not generate a key pair"
    read -r -a prefix_bytes <<<"$RD_PRIVATE_PREFIX_TEXT"
    escaped="$(rd_escape_bytes "${prefix_bytes[@]}" "${seed[@]}")"
    read -r -a derived < <(printf '%b' "$escaped" | "$RD_OPENSSL" pkey -inform DER -pubout -outform DER 2>/dev/null | "$RD_OD" -An -v -tu1 -w"$RD_OD_WIDTH")
    [ "${#derived[@]}" -eq "$RD_PUBLIC_DER_LENGTH" ] && [ "${derived[*]:RD_PUBLIC_PREFIX_LENGTH:RD_KEY_LENGTH}" = "${public[*]}" ] || fail "could not generate a key pair"
    printf -v joined_secret '%s, ' "${seed[@]}" "${public[@]}"
    printf -v joined_public '%s, ' "${public[@]}"
    RD_KEY_PAIR_LINE="key_pair = [[${joined_secret%, }], [${joined_public%, }]]"
    rm -f "$RD_RENDER/device.pem"
}

choose_rd_peer_id() {
    local file="$DEST$RD_PEER_FILE"
    local existing random
    if [ "$RD_KEEP_PEER_ID" -eq 1 ]; then
        { [ -f "$file" ] && [ ! -L "$file" ]; } || fail "--keep-peer-id needs a valid $RD_PEER_FILE and there is none"
        existing="$("$RD_HEAD" -c "$RD_PEER_FILE_MAX_BYTES" "$file"; printf x)"
        existing="${existing%x}"
        [ "${existing: -1}" = $'\n' ] || fail "--keep-peer-id: $RD_PEER_FILE is not one id and one LF"
        existing="${existing%$'\n'}"
        [[ $existing =~ $RD_PEER_RE ]] || fail "--keep-peer-id: $RD_PEER_FILE does not hold a valid peer id"
        RD_PEER_ID="$existing"
    else
        random="$("$RD_HEAD" -c "$RD_PEER_RANDOM_BYTES" /dev/urandom | "$RD_BASE64" | tr '+/' '-_' | cut -c1-"$RD_PEER_RANDOM_CHARS")"
        RD_PEER_ID="$RD_PEER_PREFIX$random"
        { [[ $RD_PEER_ID =~ $RD_PEER_RE ]] && [ "${#random}" -eq "$RD_PEER_RANDOM_CHARS" ]; } || fail "could not generate a peer id"
    fi
}

render_rd_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr remote desktop endpoint
After=network-online.target
Wants=network-online.target

[Service]
User=root
ExecStart=$RD_BINARY --service
Restart=always
RestartSec=2
KillMode=control-group
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=$RD_CONFIG_DIR $RD_LOG_PARENT -/home -/run/user

[Install]
WantedBy=multi-user.target
UNIT
}

render_rd_id_toml() {
    printf "id = '%s'\n%s\n" "$RD_PEER_ID" "$RD_KEY_PAIR_LINE"
}

render_rd_options_toml() {
    cat <<TOML
[options]
custom-rendezvous-server = '$RD_RENDEZVOUS_ARG'
relay-server = '$RD_RELAY_ARG'
key = '$RD_KEY'
approve-mode = 'password'
verification-method = 'use-temporary-password'
TOML
}

prepare_remote_desktop() {
    check_rd_host_port "the rendezvous server" "$RD_RENDEZVOUS_ARG"
    check_rd_host_port "the relay server" "$RD_RELAY_ARG"
    refuse_untrusted_input_file "hbbs key file" "$RD_KEY_ARG" "$RD_KEY_MAX_BYTES"
    refuse_untrusted_input_file "endpoint binary" "$RD_EXECUTABLE_ARG" "$MAX_ENTRY_BYTES"
    refuse_stock_rustdesk
    check_rd_destinations
    [ -x "$RD_OPENSSL" ] || fail "$RD_OPENSSL is not executable"
    choose_rd_peer_id
    [ "$RD_KEEP_PEER_ID" -eq 0 ] || check_rd_kept_config
    mkdir "$RD_RENDER"
    [ "$RD_KEEP_PEER_ID" -eq 1 ] || generate_rd_key_pair
    cp "$(realpath "$RD_KEY_ARG")" "$RD_RENDER/hbbs-key"
    check_rd_key_text "$RD_RENDER/hbbs-key"
    cp "$(realpath "$RD_EXECUTABLE_ARG")" "$RD_RENDER/rustdesk"
    [ "$(sha256sum <"$RD_RENDER/rustdesk" | cut -d' ' -f1)" = "$RD_BINARY_SHA256" ] || fail "the endpoint binary does not match the pinned SHA-256"
    if [ "$RD_KEEP_PEER_ID" -eq 0 ]; then render_rd_id_toml >"$RD_RENDER/RustDesk.toml"; fi
    render_rd_options_toml >"$RD_RENDER/RustDesk2.toml"
    printf '%s\n' "$RD_PEER_ID" >"$RD_RENDER/rd-peer-id"
    render_rd_unit >"$RD_RENDER/$RD_UNIT_NAME"
}

stop_rd_unit() {
    local facts="$1"
    local attempt=0
    if service_managed && unit_is_running "$RD_UNIT_NAME" "$facts"; then
        "$SYSTEMCTL" stop "$RD_UNIT_NAME" || fail "systemctl stop $RD_UNIT_NAME failed"
        while unit_is_running "$RD_UNIT_NAME" "$facts" && [ "$attempt" -lt "$RD_STOP_ATTEMPTS" ]; do
            sleep "$RD_STOP_WAIT_SECONDS"
            attempt=$((attempt + 1))
        done
        ! unit_is_running "$RD_UNIT_NAME" "$facts" || fail "$RD_UNIT_NAME did not stop"
    fi
}

ensure_private_dir() {
    local path="$1"
    check_config_dir "$path"
    [ -d "$path" ] || install -d -o root -g root -m 0700 "$path"
    [ $((8#$(stat -c %a "$path") & 8#077)) -eq 0 ] || chmod 0700 "$path"
}

check_rd_loaded_unit() {
    local fragment drop_ins
    [ "$("$SYSTEMCTL" show -p LoadState --value "$RD_UNIT_NAME")" = loaded ] || fail "$RD_UNIT_NAME is not loaded"
    fragment="$("$SYSTEMCTL" show -p FragmentPath --value "$RD_UNIT_NAME")"
    [ "$fragment" = "$UNIT_DIR/$RD_UNIT_NAME" ] || fail "$RD_UNIT_NAME was loaded from $fragment, not from $UNIT_DIR/$RD_UNIT_NAME"
    drop_ins="$("$SYSTEMCTL" show -p DropInPaths --value "$RD_UNIT_NAME")"
    [ -z "$drop_ins" ] || fail "$RD_UNIT_NAME has drop-in files ($drop_ins): remove them first"
    [ "$("$SYSTEMCTL" show -p NeedDaemonReload --value "$RD_UNIT_NAME")" = no ] || fail "$RD_UNIT_NAME changed on disk after the reload"
    [ "$(sha256sum <"$DEST$fragment")" = "$(sha256sum <"$RD_RENDER/$RD_UNIT_NAME")" ] || fail "the file $fragment is not the rendered unit"
}

install_remote_desktop() {
    stop_rd_unit "the agent is installed and the endpoint is unchanged"
    install -d -o root -g root -m 0755 "$DEST$RD_OPT_DIR" "$DEST$RD_BINARY_DIR"
    place_file "$RD_RENDER/rustdesk" "$DEST$RD_BINARY" 755
    ensure_private_dir "$DEST$RD_CONFIG_PARENT"
    ensure_private_dir "$DEST$RD_CONFIG_DIR"
    ensure_private_dir "$DEST$RD_LOCAL_DIR"
    ensure_private_dir "$DEST$RD_SHARE_DIR"
    ensure_private_dir "$DEST$RD_LOG_PARENT"
    if [ "$RD_KEEP_PEER_ID" -eq 0 ]; then place_file "$RD_RENDER/RustDesk.toml" "$DEST$RD_CONFIG_DIR/RustDesk.toml" 600; fi
    place_file "$RD_RENDER/RustDesk2.toml" "$DEST$RD_CONFIG_DIR/RustDesk2.toml" 600
    place_file "$RD_RENDER/rd-peer-id" "$DEST$RD_PEER_FILE" 644
    place_file "$RD_RENDER/$RD_UNIT_NAME" "$DEST$UNIT_DIR/$RD_UNIT_NAME" 644
    stat -c '%n %U:%G %a' "$DEST$RD_OPT_DIR" "$DEST$RD_BINARY_DIR" "$DEST$RD_BINARY" "$DEST$RD_CONFIG_DIR" "$DEST$RD_CONFIG_DIR/RustDesk.toml" \
        "$DEST$RD_CONFIG_DIR/RustDesk2.toml" "$DEST$RD_PEER_FILE" "$DEST$UNIT_DIR/$RD_UNIT_NAME"
    if service_managed; then
        systemd_accepts "the files are in place" daemon-reload
        check_rd_loaded_unit
        systemd_accepts "the files are in place" enable "$RD_UNIT_NAME"
        "$SYSTEMCTL" start "$RD_UNIT_NAME" || fail "$RD_UNIT_NAME did not start, see journalctl -u ostyr-rd-endpoint"
        sleep "$START_WAIT_SECONDS"
        unit_is_running "$RD_UNIT_NAME" "the files are in place" || fail "$RD_UNIT_NAME did not start, see journalctl -u ostyr-rd-endpoint"
    fi
    echo "remote desktop peer id: $RD_PEER_ID (enter it in the platform's peer map)"
}

uninstall_remote_desktop() {
    local path
    if service_managed; then
        if unit_is_running "$RD_UNIT_NAME" "nothing was removed"; then "$SYSTEMCTL" stop "$RD_UNIT_NAME" || fail "systemctl stop $RD_UNIT_NAME failed"; fi
        if "$SYSTEMCTL" is-enabled --quiet "$RD_UNIT_NAME"; then "$SYSTEMCTL" disable "$RD_UNIT_NAME" || fail "systemctl disable $RD_UNIT_NAME failed"; fi
    fi
    rm -f "$DEST$UNIT_DIR/$RD_UNIT_NAME" "$DEST$RD_BINARY" "$DEST$RD_PEER_FILE"
    rm -rf "$DEST$RD_BINARY_DIR" "$DEST$RD_CONFIG_DIR" "$DEST$RD_LOG_DIR"
    if [ -d "$DEST$RD_OPT_DIR" ]; then rmdir --ignore-fail-on-non-empty "$DEST$RD_OPT_DIR"; fi
    if service_managed; then systemd_accepts "the endpoint is stopped and its files are removed" daemon-reload; fi
    for path in "$UNIT_DIR/$RD_UNIT_NAME" "$RD_BINARY" "$RD_BINARY_DIR" "$RD_PEER_FILE" "$RD_CONFIG_DIR" "$RD_LOG_DIR"; do
        ! is_present "$DEST$path" || fail "$path is still there after the uninstall"
    done
    echo "remote desktop endpoint removed"
}

copy_bundle() {
    [ ! -L "$BUNDLE_ARG" ] || fail "the bundle $(quoted "$BUNDLE_ARG") is a symbolic link"
    [ -d "$BUNDLE_ARG" ] || fail "the bundle $(quoted "$BUNDLE_ARG") is not a directory"
    [[ $DIGEST_ARG =~ ^[0-9a-f]{64}$ ]] || fail "the bundle digest is not 64 lowercase hex digits"
    BUNDLE_SOURCE="$(realpath "$BUNDLE_ARG")"
    readonly BUNDLE_SOURCE
    refuse_unsafe_ancestors "$BUNDLE_SOURCE"
    refuse_unsafe_entries "$BUNDLE_SOURCE"
    refuse_bundle_shape "$BUNDLE_SOURCE"
    BUNDLE_COPY="$(mktemp -d "$WORK_DIR/bundle.XXXXXX")"
    readonly BUNDLE_COPY
    chmod 0700 "$BUNDLE_COPY"
    cp -a "$BUNDLE_SOURCE/." "$BUNDLE_COPY/"
    refuse_unsafe_entries "$BUNDLE_COPY"
    refuse_bundle_shape "$BUNDLE_COPY"
    [ "$(manifest_digest "$BUNDLE_COPY")" = "$DIGEST_ARG" ] || fail "the bundle does not match the digest given"
    if [ "$HAS_KEYS" -eq 1 ]; then check_bundle_keys "$BUNDLE_COPY/$KEYS_NAME"; fi
    check_enrol "$BUNDLE_COPY"
    check_credentials "$BUNDLE_COPY" "$ENROL_TENANT" "$ENROL_AGENT_ID"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
take_install_lock
remove_dead_runs
name_old_work_directories

if [ "$MODE_UNINSTALL" -eq 1 ]; then
    uninstall_remote_desktop
    exit 0
fi

COPY=""
BUNDLE_COPY=""
RUNNING_OLD=0
STOPPED_HERE=0
SETTINGS_WORK="$(mktemp -d "$WORK_DIR/settings.XXXXXX")"
readonly SETTINGS_WORK
trap 'rm -rf "$SETTINGS_WORK" ${COPY:+"$COPY"} ${BUNDLE_COPY:+"$BUNDLE_COPY"}' EXIT
readonly LINUX_EXISTING="$SETTINGS_WORK/linux.existing"

if [ "$MODE_REPLACE" -eq 1 ]; then
    refuse_other_state_directory
    take_update_lock
    copy_bundle
    replace_keys
    exit 0
fi

[ ! -L "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is a symbolic link"
[ -d "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is not a directory"
SOURCE="$(realpath "$STAGE_ARG")"
readonly SOURCE
refuse_unsafe_ancestors "$SOURCE"
refuse_unsafe_entries "$SOURCE"

COPY="$(mktemp -d "$WORK_DIR/stage.XXXXXX")"
readonly COPY
chmod 0700 "$COPY"
readonly OLD_SETTINGS="$SETTINGS_WORK/old"
readonly NEW_SETTINGS="$SETTINGS_WORK/new"
mkdir "$OLD_SETTINGS" "$NEW_SETTINGS"
cp -a "$SOURCE/." "$COPY/"
refuse_unsafe_entries "$COPY"
! LC_ALL=C grep -qvxE "$SUMS_LINE" "$COPY/SHA256SUMS" || fail "SHA256SUMS holds a line that is not '<64 hex>  <path>'"
STAGE_NAMES="$(sed -E 's/^[0-9a-f]{64}  //' "$COPY/SHA256SUMS" | LC_ALL=C sort)"
readonly STAGE_NAMES
[ "$STAGE_NAMES" != "$OLD_FORM_SUMS" ] || fail "the stage has the old form, with a separate kernel object: build it again with the build.sh of this version, nothing was changed"
[ "$STAGE_NAMES" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the two installed files"
(cd "$COPY" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"
check_local_directories
check_keys_file "$DEST$PREVIOUS_BINARY"
refuse_other_state_directory
take_update_lock

if [ -n "$BUNDLE_ARG" ]; then
    copy_bundle
    check_destinations
    judge_earlier_run
    refuse_older_keys
    mkdir "$BUNDLE_COPY/render"
    if [ "$RELEASE_ENABLED" -eq 1 ]; then prepare_release_keys; fi
    if [ "$RD_ENABLED" -eq 1 ]; then
        RD_RENDER="$BUNDLE_COPY/render/rd"
        prepare_remote_desktop
    fi
    render_agent_yaml >"$BUNDLE_COPY/render/agent.yaml"
    if [ "$HAS_KEYS" -eq 1 ]; then
        cat "$BUNDLE_COPY/$KEYS_NAME" >"$BUNDLE_COPY/render/$KEYS_NAME"
        sha256sum <"$BUNDLE_COPY/$KEYS_NAME" | cut -d' ' -f1 >"$BUNDLE_COPY/render/$KEYS_MARKER_NAME"
    else
        printf 'keys: []\n' >"$BUNDLE_COPY/render/$KEYS_NAME"
    fi
    measure_sources
    read_owner_settings
    plan_decoys
    render_linux_yaml >"$BUNDLE_COPY/render/linux.yaml"
    compare_settings
    plan_settings_copy
    echo "sources: journal=$(sources_word "$SOURCE_JOURNAL") packages=$(sources_word "$SOURCE_PACKAGES") updates=$SOURCE_UPDATES"
    render_unit >"$BUNDLE_COPY/render/$UNIT_NAME"
    render_rollback_service >"$BUNDLE_COPY/render/$ROLLBACK_SERVICE_NAME"
    render_rollback_timer >"$BUNDLE_COPY/render/$ROLLBACK_TIMER_NAME"
    if service_managed && unit_is_running "$UNIT_NAME" "nothing was changed"; then
        stop_if_allowed
    fi
    note_keys_start
    end_earlier_run 1
fi

create_local_directories
install -d -o root -g root -m 0755 "$DEST/usr/lib/ostyr"
install -d -o root -g root -m 0755 "$DEST$OBJECT_DIR"
place_file "$COPY$OBJECT_DIR/LICENSE-exec.o" "$DEST$OBJECT_DIR/LICENSE-exec.o" 644
place_file "$COPY$BINARY" "$DEST$BINARY" 755
(cd "$COPY" && sed -e "s# usr/# $DEST/usr/#" SHA256SUMS | sha256sum -c --strict --quiet) || fail "an installed file does not match the stage copy"
stat -c '%n %U:%G %a' "$DEST/usr" "$DEST/usr/lib" "$DEST/usr/lib/ostyr" "$DEST$OBJECT_DIR" "$DEST$OBJECT_DIR/LICENSE-exec.o" "${LOCAL_DIRS[@]/#/$DEST}" "$DEST$BINARY"
if is_present "$DEST$OBJECT_DIR/exec.o"; then
    echo "$OBJECT_DIR/exec.o of an earlier version is left as it is: this version does not read it (see 'The kernel object' in README.md)"
fi

if [ -n "$BUNDLE_ARG" ]; then
    [ -d "$DEST/etc" ] || install -d -o root -g root -m 0755 "$DEST/etc"
    [ -d "$DEST$UNIT_DIR" ] || install -d -o root -g root -m 0755 "$DEST$UNIT_DIR"
    [ -d "$DEST/var/lib" ] || install -d -o root -g root -m 0755 "$DEST/var/lib"
    refuse_unsafe_ancestors "$DEST/etc"
    refuse_unsafe_ancestors "$DEST/var/lib"
    ensure_config_dir "$DEST$CONFIG_DIR"
    ensure_root_dir "$DEST$STATE_DIR" 700
    ensure_root_dir "$DEST$AGENT_STATE_DIR" 700
    ensure_root_dir "$DEST$AGENT_STATE_DIR/shell" 700
    plant_decoys
    place_file "$BUNDLE_COPY/agent.key" "$DEST$CONFIG_DIR/agent.key" 600
    place_file "$BUNDLE_COPY/agent.crt" "$DEST$CONFIG_DIR/agent.crt" 644
    place_file "$BUNDLE_COPY/platform-ca.pem" "$DEST$CONFIG_DIR/platform-ca.pem" 644
    place_file "$BUNDLE_COPY/render/agent.yaml" "$DEST$CONFIG_DIR/agent.yaml" 644
    place_keys
    if [ "$RELEASE_ENABLED" -eq 1 ]; then place_release_keys; fi
    place_settings
    place_file "$BUNDLE_COPY/render/$UNIT_NAME" "$DEST$UNIT_DIR/$UNIT_NAME" 644
    place_file "$BUNDLE_COPY/render/$ROLLBACK_SERVICE_NAME" "$DEST$UNIT_DIR/$ROLLBACK_SERVICE_NAME" 644
    place_file "$BUNDLE_COPY/render/$ROLLBACK_TIMER_NAME" "$DEST$UNIT_DIR/$ROLLBACK_TIMER_NAME" 644
    stat -c '%n %U:%G %a' "$DEST$CONFIG_DIR" "$DEST$CONFIG_DIR/agent.key" "$DEST$CONFIG_DIR/agent.crt" "$DEST$CONFIG_DIR/agent.yaml" \
        "$DEST$CONFIG_DIR/command-keys.yaml" "$DEST$CONFIG_DIR/linux.yaml" "$DEST$UNIT_DIR/$UNIT_NAME" \
        "$DEST$UNIT_DIR/$ROLLBACK_SERVICE_NAME" "$DEST$UNIT_DIR/$ROLLBACK_TIMER_NAME" "$DEST$STATE_DIR"
    if service_managed; then
        systemd_accepts "$(files_in_place)" daemon-reload
        systemd_accepts "$(files_in_place)" enable --now "$ROLLBACK_TIMER_NAME"
        systemd_accepts "$(files_in_place)" enable "$UNIT_NAME"
        start_agent
        if [ "$RUNNING_OLD" -eq 1 ] && [ "$RESTART_RUNNING" -eq 1 ]; then
            restart_running_agent
        elif [ "$RUNNING_OLD" -eq 1 ]; then
            echo "$OLD_BINARY_LINE"
        fi
        ask_started_agent
    fi
    if [ "$RD_ENABLED" -eq 1 ]; then install_remote_desktop; fi
    name_decoys
    refuse_deaf_agent
fi
