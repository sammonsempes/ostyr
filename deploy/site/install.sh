#!/bin/bash -p
# Usage: deploy/site/install.sh <stage dir> --kind <syslog|netflow|snmp_trap> --listen <IPv4:port> [--source <IPv4>]... [--any]      (as root, on the site host)
# Installs ostyr-site-collector and ostyr-healthcheck from a stage made by build.sh (SHA256SUMS checked on a root 0700 copy), the template units
# ostyr-site-collector@.service, ostyr-site-collector-health@.service and its timer in /etc/systemd/system, and the settings /etc/ostyr-site/<kind>.yaml (0640 root).
# The tenant is the one of /etc/ostyr/agent.yaml (the agent enrolment): every event is stamped with the agent certificate's tenant, so no other value works.
# The agent must be installed first (its spool is the contract). 0.0.0.0 is refused unless --any is given. A rerun with the same arguments changes nothing,
# a rerun with other arguments is refused by name. SITE_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

fail() {
    echo "site-install: $1" >&2
    exit 1
}

readonly USAGE="usage: install.sh <stage dir> --kind <syslog|netflow|snmp_trap> --listen <IPv4:port> [--source <IPv4>]... [--any]"
readonly DEST="${SITE_INSTALL_ROOT:-}"
readonly SYSTEMCTL="$DEST/usr/bin/systemctl"
readonly WORK_PARENT=/run
readonly MAX_ENTRY_BYTES=134217728
readonly MAX_SOURCES=64
readonly MAX_OCTET=255
readonly MAX_PORT=65535
readonly CONFIG_DIR=/etc/ostyr-site
readonly AGENT_CONFIG=/etc/ostyr/agent.yaml
readonly AGENT_STATE_DIR=/var/lib/ostyr-agent
readonly AGENT_SPOOL=/var/lib/ostyr-agent/spool
readonly STATE_ROOT=/var/lib/ostyr-site
readonly BIN_DIR=/usr/local/bin
readonly COLLECTOR_BINARY=ostyr-site-collector
readonly HEALTH_BINARY=ostyr-healthcheck
readonly UNIT_DIR=/etc/systemd/system
readonly COLLECTOR_UNIT=ostyr-site-collector@.service
readonly HEALTH_UNIT=ostyr-site-collector-health@.service
readonly HEALTH_TIMER=ostyr-site-collector-health@.timer
readonly HEARTBEAT_MAX_AGE_SECONDS=180
readonly HEALTH_START_SECONDS=180
readonly HEALTH_PERIOD_SECONDS=60
readonly COLLECTOR_MEMORY_MAX=512M
readonly COLLECTOR_TASKS_MAX=64
readonly COLLECTOR_NOFILE=1024
readonly OTHER_UNIT_DIRS=(/run/systemd/system /lib/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system
    /etc/systemd/system.control /run/systemd/system.control /run/systemd/transient
    /etc/systemd/system.attached /run/systemd/system.attached /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late)
readonly SUMS_LINE='[0-9a-f]{64}  usr/local/bin/[A-Za-z0-9._-]+'
readonly EXPECTED_SUMS="usr/local/bin/$HEALTH_BINARY
usr/local/bin/$COLLECTOR_BINARY"
readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly IPV4_RE='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$'
readonly LISTEN_RE='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}):([1-9][0-9]{0,4})$'

quoted() {
    printf '%q' "$1"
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

check_ipv4() {
    local value="$1" what="$2"
    local i
    [[ $value =~ $IPV4_RE ]] || fail "$what is not an IPv4 address"
    for i in 1 2 3 4; do
        [ "${BASH_REMATCH[i]}" -le "$MAX_OCTET" ] || fail "$what is not an IPv4 address"
    done
}

check_listen() {
    local value="$1"
    local i
    [[ $value =~ $LISTEN_RE ]] || fail "--listen is not <IPv4>:<port>"
    for i in 1 2 3 4; do
        [ "${BASH_REMATCH[i]}" -le "$MAX_OCTET" ] || fail "--listen is not <IPv4>:<port>"
    done
    [ "${BASH_REMATCH[5]}" -le "$MAX_PORT" ] || fail "--listen is not <IPv4>:<port>"
    LISTEN_ADDRESS="${value%:*}"
    if [ "$LISTEN_ADDRESS" = 0.0.0.0 ]; then
        [ "$ANY" -eq 1 ] || fail "--listen 0.0.0.0 listens on every interface: give the LAN address, or --any to accept that"
        echo "site-install: WARNING listening on every interface (--any)" >&2
    fi
    [ "$LISTEN_ADDRESS" != 255.255.255.255 ] || fail "--listen is not <IPv4>:<port>"
}

read_tenant() {
    local file="$DEST$AGENT_CONFIG"
    local line
    [ -f "$file" ] && [ ! -L "$file" ] || fail "$AGENT_CONFIG is missing: install and enrol the Linux agent first"
    [ "$(stat -c '%u %h' "$file")" = "0 1" ] || fail "$AGENT_CONFIG is not a root-owned file with one link"
    [ "$(grep -c '^tenant: ' "$file" || true)" -eq 1 ] || fail "$AGENT_CONFIG does not hold exactly one tenant line"
    line="$(grep '^tenant: ' "$file")"
    [[ $line =~ ^tenant:\ \"([A-Za-z0-9_-]+)\"$ ]] || fail "the tenant line of $AGENT_CONFIG is not tenant: \"<name>\""
    TENANT="${BASH_REMATCH[1]}"
    [[ $TENANT =~ $NAME_RE ]] || fail "the tenant of $AGENT_CONFIG is not a tenant name"
    case "${TENANT,,}" in
        all | platform) fail "the tenant of $AGENT_CONFIG is reserved" ;;
    esac
}

render_settings() {
    local source
    cat <<YAML
listen: "$LISTEN"
kind: $KIND
tenant: "$TENANT"
drop_unknown: $DROP_UNKNOWN
YAML
    if [ "${#SOURCES[@]}" -eq 0 ]; then
        echo 'sources: []'
    else
        echo 'sources:'
        for source in "${SOURCES[@]}"; do
            echo "  - \"$source\""
        done
    fi
    cat <<YAML
audit_file: $STATE_ROOT/$KIND/state/audit.log
spool_dir: $STATE_ROOT/$KIND/spool
agent_spool_file: $AGENT_SPOOL
heartbeat_file: $STATE_ROOT/$KIND/state/heartbeat
YAML
}

render_collector_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr site collector (%i)
After=network-online.target ostyr-agent-linux.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=root
ExecStartPre=/usr/bin/install -d -m 0700 $STATE_ROOT/%i/spool $STATE_ROOT/%i/state
ExecStart=$BIN_DIR/$COLLECTOR_BINARY $CONFIG_DIR/%i.yaml
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
StateDirectory=ostyr-site/%i
StateDirectoryMode=0700
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$AGENT_STATE_DIR
InaccessiblePaths=/etc/ostyr
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal
SystemCallErrorNumber=EPERM
MemoryMax=$COLLECTOR_MEMORY_MAX
TasksMax=$COLLECTOR_TASKS_MAX
LimitNOFILE=$COLLECTOR_NOFILE

[Install]
WantedBy=multi-user.target
UNIT
}

render_health_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr site collector heartbeat check (%i)

[Service]
Type=oneshot
User=root
ExecStart=$BIN_DIR/$HEALTH_BINARY file-age $STATE_ROOT/%i/state/heartbeat $HEARTBEAT_MAX_AGE_SECONDS
CapabilityBoundingSet=
PrivateNetwork=yes
ProtectSystem=strict
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
UNIT
}

render_health_timer() {
    cat <<UNIT
[Unit]
Description=Ostyr site collector heartbeat timer (%i)

[Timer]
OnActiveSec=$HEALTH_START_SECONDS
OnUnitActiveSec=$HEALTH_PERIOD_SECONDS
Unit=ostyr-site-collector-health@%i.service

[Install]
WantedBy=timers.target
UNIT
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
        mv -fT "$temporary" "$target"
    fi
}

service_managed() {
    [ -z "$DEST" ] || [ -x "$SYSTEMCTL" ]
}

check_destinations() {
    local unit_directory unit
    [ -d "$DEST$AGENT_STATE_DIR" ] && [ ! -L "$DEST$AGENT_STATE_DIR" ] || fail "$AGENT_STATE_DIR is missing: install the Linux agent first"
    for unit_directory in "${OTHER_UNIT_DIRS[@]}"; do
        for unit in "$COLLECTOR_UNIT" "$HEALTH_UNIT" "$HEALTH_TIMER"; do
            if [ -e "$DEST$unit_directory/$unit" ] || [ -L "$DEST$unit_directory/$unit" ]; then
                fail "$unit already exists in $unit_directory"
            fi
        done
    done
    if [ -e "$DEST$CONFIG_DIR" ] || [ -L "$DEST$CONFIG_DIR" ]; then
        { [ ! -L "$DEST$CONFIG_DIR" ] && [ -d "$DEST$CONFIG_DIR" ] && [ "$(stat -c '%u %a' "$DEST$CONFIG_DIR")" = "0 700" ]; } ||
            fail "$CONFIG_DIR is not a root 0700 directory"
    fi
    if [ -e "$DEST$CONFIG_DIR/$KIND.yaml" ] || [ -L "$DEST$CONFIG_DIR/$KIND.yaml" ]; then
        [ -f "$DEST$CONFIG_DIR/$KIND.yaml" ] && [ ! -L "$DEST$CONFIG_DIR/$KIND.yaml" ] || fail "$CONFIG_DIR/$KIND.yaml is not a regular file"
        cmp -s "$WORK/settings.yaml" "$DEST$CONFIG_DIR/$KIND.yaml" ||
            fail "$CONFIG_DIR/$KIND.yaml exists with other settings than these arguments: remove it deliberately to change them"
    fi
}

refuse_drop_ins() {
    local unit="$1"
    local drop_ins
    drop_ins="$("$SYSTEMCTL" show -p DropInPaths --value "$unit")" || fail "DropInPaths of $unit unknown"
    [ -z "$drop_ins" ] || fail "$unit has drop-in files ($drop_ins): remove them first"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ $# -ge 1 ] || fail "$USAGE"
readonly STAGE_ARG="$1"
shift
KIND=""
LISTEN=""
ANY=0
SOURCES=()
while [ $# -gt 0 ]; do
    case "$1" in
        --kind) [ $# -ge 2 ] || fail "$USAGE"; KIND="$2"; shift 2 ;;
        --listen) [ $# -ge 2 ] || fail "$USAGE"; LISTEN="$2"; shift 2 ;;
        --source) [ $# -ge 2 ] || fail "$USAGE"; SOURCES+=("$2"); shift 2 ;;
        --any) ANY=1; shift ;;
        *) fail "$USAGE" ;;
    esac
done
case "$KIND" in
    syslog | netflow | snmp_trap) ;;
    *) fail "--kind is not syslog, netflow or snmp_trap" ;;
esac
[ -n "$LISTEN" ] || fail "$USAGE"
[ "${#SOURCES[@]}" -le "$MAX_SOURCES" ] || fail "more than $MAX_SOURCES --source values"
for SOURCE_VALUE in "${SOURCES[@]}"; do
    check_ipv4 "$SOURCE_VALUE" "--source"
done
check_listen "$LISTEN"
DROP_UNKNOWN=false
[ "${#SOURCES[@]}" -eq 0 ] || DROP_UNKNOWN=true
read_tenant

[ ! -L "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is a symbolic link"
[ -d "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is not a directory"
SOURCE="$(realpath "$STAGE_ARG")"
readonly SOURCE
refuse_unsafe_ancestors "$SOURCE"
refuse_unsafe_entries "$SOURCE"
WORK="$(mktemp -d "$WORK_PARENT/ostyr-site-install.XXXXXX")"
readonly WORK
trap 'rm -rf "$WORK"' EXIT
chmod 0700 "$WORK"
mkdir "$WORK/stage" "$WORK/render"
cp -a "$SOURCE/." "$WORK/stage/"
refuse_unsafe_entries "$WORK/stage"
! grep -qvxE "$SUMS_LINE" "$WORK/stage/SHA256SUMS" || fail "SHA256SUMS holds a line that is not '<64 hex>  <path>'"
[ "$(sed -E 's/^[0-9a-f]{64}  //' "$WORK/stage/SHA256SUMS" | sort)" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the two installed files"
(cd "$WORK/stage" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"

render_settings >"$WORK/settings.yaml"
render_collector_unit >"$WORK/render/$COLLECTOR_UNIT"
render_health_unit >"$WORK/render/$HEALTH_UNIT"
render_health_timer >"$WORK/render/$HEALTH_TIMER"
check_destinations

[ -d "$DEST$BIN_DIR" ] || install -d -o root -g root -m 0755 "$DEST$BIN_DIR"
[ -d "$DEST$UNIT_DIR" ] || install -d -o root -g root -m 0755 "$DEST$UNIT_DIR"
[ -d "$DEST$CONFIG_DIR" ] || install -d -o root -g root -m 0700 "$DEST$CONFIG_DIR"
[ -d "$DEST$STATE_ROOT" ] || install -d -o root -g root -m 0700 "$DEST$STATE_ROOT"
place_file "$WORK/stage$BIN_DIR/$COLLECTOR_BINARY" "$DEST$BIN_DIR/$COLLECTOR_BINARY" 755
place_file "$WORK/stage$BIN_DIR/$HEALTH_BINARY" "$DEST$BIN_DIR/$HEALTH_BINARY" 755
place_file "$WORK/settings.yaml" "$DEST$CONFIG_DIR/$KIND.yaml" 640
place_file "$WORK/render/$COLLECTOR_UNIT" "$DEST$UNIT_DIR/$COLLECTOR_UNIT" 644
place_file "$WORK/render/$HEALTH_UNIT" "$DEST$UNIT_DIR/$HEALTH_UNIT" 644
place_file "$WORK/render/$HEALTH_TIMER" "$DEST$UNIT_DIR/$HEALTH_TIMER" 644
stat -c '%n %U:%G %a' "$DEST$CONFIG_DIR" "$DEST$CONFIG_DIR/$KIND.yaml" "$DEST$BIN_DIR/$COLLECTOR_BINARY" "$DEST$BIN_DIR/$HEALTH_BINARY" \
    "$DEST$UNIT_DIR/$COLLECTOR_UNIT" "$DEST$UNIT_DIR/$HEALTH_UNIT" "$DEST$UNIT_DIR/$HEALTH_TIMER"
if service_managed; then
    "$SYSTEMCTL" daemon-reload
    refuse_drop_ins "ostyr-site-collector@$KIND.service"
    refuse_drop_ins "ostyr-site-collector-health@$KIND.service"
    refuse_drop_ins "ostyr-site-collector-health@$KIND.timer"
    "$SYSTEMCTL" enable "ostyr-site-collector@$KIND.service" "ostyr-site-collector-health@$KIND.timer"
    "$SYSTEMCTL" start "ostyr-site-collector@$KIND.service" "ostyr-site-collector-health@$KIND.timer"
fi
