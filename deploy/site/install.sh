#!/bin/bash -p
# Usage: deploy/site/install.sh <stage dir> --kind <syslog|netflow|snmp_trap> --listen <IPv4:port> [--source <IPv4>]... [--any]      (as root, on the site host)
#        deploy/site/install.sh <stage dir> --kind kea [--lease-file <kea-leases4.csv|kea-leases6.csv path>]...
# Installs ostyr-site-collector and ostyr-healthcheck from a stage made by build.sh (SHA256SUMS checked on a root 0700 copy), the template units
# ostyr-site-collector@.service, ostyr-site-collector-health@.service and its timer in /etc/systemd/system, the system account ostyr-site-<instance> (created, or an
# existing one checked) and the settings /etc/ostyr-site/<instance>.yaml (0640 root:ostyr-site-<instance>). The instance is syslog, netflow or snmp-trap (kind snmp_trap).
# The tenant is the one of /etc/ostyr/agent.yaml (the agent enrolment): every event is stamped with the agent certificate's tenant, so no other value works.
# The agent must be installed first (its spool is the contract). 0.0.0.0 is refused unless --any is given. A rerun with the same arguments changes nothing,
# a rerun with other arguments is refused by name. The kind kea installs ostyr-site-kea as the single unit ostyr-site-kea.service (no network, no capability,
# state and outbox only, no health timer) on the lease files of the local Kea (default /var/lib/kea/kea-leases4.csv), and refuses --listen, --source and --any.
# SITE_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

fail() {
    echo "site-install: $1" >&2
    exit 1
}

readonly USAGE="usage: install.sh <stage dir> --kind <syslog|netflow|snmp_trap> --listen <IPv4:port> [--source <IPv4>]... [--any] | --kind kea [--lease-file <path>]..."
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
readonly STATE_ROOT=/var/lib/ostyr-site
readonly ACCOUNT_PREFIX=ostyr-site-
readonly USERADD=/usr/sbin/useradd
readonly NOLOGIN_SHELL=/usr/sbin/nologin
readonly ALT_NOLOGIN_SHELL=/sbin/nologin
readonly SYSTEM_UID_MAX=999
readonly HEARTBEAT_RELATIVE=state/heartbeat
readonly STATE_LEAVES=(spool state outbox)
readonly KEA_STATE_LEAVES=(state outbox)
readonly KEA_INSTANCE=kea
readonly KEA_BINARY=ostyr-site-kea
readonly KEA_UNIT=ostyr-site-kea.service
readonly KEA_DEFAULT_LEASE_FILE=/var/lib/kea/kea-leases4.csv
readonly KEA_LEASE_BASENAMES=(kea-leases4.csv kea-leases6.csv)
readonly KEA_MAX_LEASE_FILES=2
readonly KEA_INTERVAL_SECONDS=5
readonly KEA_IP_DENY='0.0.0.0/0 ::/0'
readonly LEASE_PATH_RE='^/[A-Za-z0-9._/-]+$'
readonly LEASE_DOT_COMPONENT_RE='/\.\.?/'
readonly KNOWN_INSTANCES=(syslog netflow snmp-trap)
readonly STANDARD_PORT_SYSLOG=514
readonly STANDARD_PORT_SNMP_TRAP=162
readonly FIRST_UNPRIVILEGED_PORT=1024
readonly MULTICAST_FIRST_OCTET_MIN=224
readonly MULTICAST_FIRST_OCTET_MAX=239
readonly BIN_DIR=/usr/local/bin
readonly COLLECTOR_BINARY=ostyr-site-collector
readonly HEALTH_BINARY=ostyr-healthcheck
readonly UNIT_DIR=/etc/systemd/system
readonly SYSTEM_UNIT_DIR=/etc/systemd/system
readonly COLLECTOR_UNIT=ostyr-site-collector@.service
readonly HEALTH_UNIT=ostyr-site-collector-health@.service
readonly HEALTH_TIMER=ostyr-site-collector-health@.timer
readonly HEARTBEAT_MAX_AGE_SECONDS=180
readonly HEALTH_START_SECONDS=180
readonly HEALTH_START_TIMEOUT_SECONDS=30
readonly HEALTH_PERIOD_SECONDS=60
readonly COLLECTOR_MEMORY_MAX=512M
readonly COLLECTOR_TASKS_MAX=64
readonly COLLECTOR_NOFILE=1024
readonly OTHER_UNIT_DIRS=(/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early
    /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system
    /usr/lib/systemd/system /run/systemd/generator.late)
readonly SUMS_LINE='[0-9a-f]{64}  usr/local/bin/[A-Za-z0-9._-]+'
readonly EXPECTED_SUMS="usr/local/bin/$HEALTH_BINARY
usr/local/bin/$COLLECTOR_BINARY
usr/local/bin/$KEA_BINARY"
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


instance_of_kind() {
    case "$1" in
        syslog) INSTANCE=syslog ;;
        netflow) INSTANCE=netflow ;;
        snmp_trap) INSTANCE=snmp-trap ;;
        kea) INSTANCE="$KEA_INSTANCE" ;;
        *) fail "--kind is not syslog, netflow, snmp_trap or kea" ;;
    esac
    ACCOUNT="$ACCOUNT_PREFIX$INSTANCE"
}

check_listen() {
    local value="$1"
    local i port first_octet
    [[ $value =~ $LISTEN_RE ]] || fail "--listen is not <IPv4>:<port>"
    for i in 1 2 3 4; do
        [ "${BASH_REMATCH[i]}" -le "$MAX_OCTET" ] || fail "--listen is not <IPv4>:<port>"
    done
    port="${BASH_REMATCH[5]}"
    first_octet="${BASH_REMATCH[1]}"
    [ "$port" -le "$MAX_PORT" ] || fail "--listen is not <IPv4>:<port>"
    LISTEN_ADDRESS="${value%:*}"
    if [ "$LISTEN_ADDRESS" = 0.0.0.0 ]; then
        [ "$ANY" -eq 1 ] || fail "--listen 0.0.0.0 listens on every interface: give the LAN address, or --any to accept that"
        echo "site-install: WARNING listening on every interface (--any)" >&2
    fi
    [ "$LISTEN_ADDRESS" != 255.255.255.255 ] || fail "--listen is the broadcast address"
    [ "$first_octet" -lt "$MULTICAST_FIRST_OCTET_MIN" ] || [ "$first_octet" -gt "$MULTICAST_FIRST_OCTET_MAX" ] || fail "--listen is a multicast address"
    if [ "$port" -lt "$FIRST_UNPRIVILEGED_PORT" ]; then
        case "$KIND:$port" in
            syslog:"$STANDARD_PORT_SYSLOG" | snmp_trap:"$STANDARD_PORT_SNMP_TRAP") ;;
            *) fail "--listen port $port is privileged and is not the standard port of the kind $KIND" ;;
        esac
    fi
}

check_lease_directory() {
    local directory="$1"
    local real_base="" real
    [ -z "$DEST" ] || real_base="$(realpath "$DEST")"
    real="$DEST$directory"
    [ -d "$real" ] && [ ! -L "$real" ] || fail "the lease directory $(quoted "$directory") is not a real directory: start Kea first"
    [ "$(realpath -e "$real")" = "$real_base$directory" ] || fail "the lease directory $(quoted "$directory") has a symbolic link in its path"
    refuse_unsafe_ancestors "$(dirname "$real")"
    [ "$(stat -c %u "$real")" -le "$SYSTEM_UID_MAX" ] || fail "the lease directory $(quoted "$directory") is not owned by root or a system account"
    [ $((8#$(stat -c %a "$real") & 8#022)) -eq 0 ] || fail "the lease directory $(quoted "$directory") is group- or other-writable"
}

check_lease_file() {
    local value="$1"
    local name matched=0
    [[ $value =~ $LEASE_PATH_RE ]] || fail "--lease-file is not an absolute path of letters, digits, . _ - and /"
    [[ $value != */ ]] || fail "--lease-file ends with a slash"
    [[ $value != *//* ]] || fail "--lease-file holds an empty path component"
    [[ ! "$value/" =~ $LEASE_DOT_COMPONENT_RE ]] || fail "--lease-file holds a . or .. path component"
    for name in "${KEA_LEASE_BASENAMES[@]}"; do
        [ "$(basename "$value")" != "$name" ] || matched=1
    done
    [ "$matched" -eq 1 ] || fail "--lease-file is not named kea-leases4.csv or kea-leases6.csv"
    check_lease_directory "$(dirname "$value")"
}

check_kea_arguments() {
    local value other
    [ -z "$LISTEN" ] || fail "--listen is refused for the kind kea: it listens on nothing"
    [ "${#SOURCES[@]}" -eq 0 ] || fail "--source is refused for the kind kea: it listens on nothing"
    [ "$ANY" -eq 0 ] || fail "--any is refused for the kind kea: it listens on nothing"
    [ "${#LEASE_FILES[@]}" -gt 0 ] || LEASE_FILES=("$KEA_DEFAULT_LEASE_FILE")
    [ "${#LEASE_FILES[@]}" -le "$KEA_MAX_LEASE_FILES" ] || fail "more than $KEA_MAX_LEASE_FILES --lease-file values"
    for value in "${LEASE_FILES[@]}"; do
        check_lease_file "$value"
    done
    if [ "${#LEASE_FILES[@]}" -eq 2 ]; then
        other="${LEASE_FILES[1]}"
        [ "${LEASE_FILES[0]}" != "$other" ] || fail "the two --lease-file values are the same path"
    fi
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

passwd_line() {
    awk -F: -v name="$1" '$1 == name' "$DEST/etc/passwd"
}

check_account() {
    local name="$1"
    local line uid gid shell group_line group_gid same_uid same_gid group_names group_members member_of
    [ "$(passwd_line "$name" | wc -l)" -eq 1 ] || fail "the account $name does not appear exactly once in /etc/passwd"
    line="$(passwd_line "$name")"
    IFS=: read -r _ _ uid gid _ _ shell <<<"$line"
    [[ $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || fail "the account $name has a uid or gid that is not a number"
    [ "$uid" -ge 1 ] && [ "$uid" -le "$SYSTEM_UID_MAX" ] || fail "the account $name has uid $uid, which is not a system uid"
    same_uid="$(awk -F: -v uid="$uid" '$3 == uid' "$DEST/etc/passwd" | wc -l)"
    [ "$same_uid" -eq 1 ] || fail "the uid $uid of the account $name is shared with another account"
    group_names="$(awk -F: -v name="$name" '$1 == name' "$DEST/etc/group" | wc -l)"
    [ "$group_names" -eq 1 ] || fail "the group $name does not appear exactly once in /etc/group"
    group_line="$(awk -F: -v name="$name" '$1 == name' "$DEST/etc/group")"
    IFS=: read -r _ _ group_gid _ <<<"$group_line"
    [ "$group_gid" = "$gid" ] || fail "the primary group of the account $name is not the group $name"
    same_gid="$(awk -F: -v gid="$gid" '$3 == gid' "$DEST/etc/group" | wc -l)"
    [ "$same_gid" -eq 1 ] || fail "the gid $gid of the account $name is shared with another group"
    group_members="$(awk -F: -v name="$name" '$1 == name { print $4 }' "$DEST/etc/group")"
    [ -z "$group_members" ] || fail "the group $name has members ($group_members): it must have none"
    member_of="$(awk -F: -v name="$name" '{ count = split($4, members, ","); for (i = 1; i <= count; i++) if (members[i] == name) print $1 }' "$DEST/etc/group")"
    [ -z "$member_of" ] || fail "the account $name is a member of other groups ($member_of): it must have none"
    case "$shell" in
        "$NOLOGIN_SHELL" | "$ALT_NOLOGIN_SHELL") ;;
        *) fail "the account $name has the shell $shell, not nologin" ;;
    esac
    ACCOUNT_UID="$uid"
    ACCOUNT_GID="$gid"
}

ensure_account() {
    if [ -z "$(passwd_line "$ACCOUNT")" ]; then
        "$DEST$USERADD" --system --user-group --no-create-home --shell "$NOLOGIN_SHELL" "$ACCOUNT"
    fi
    check_account "$ACCOUNT"
}

check_instance_directory() {
    local directory="$DEST$STATE_ROOT/$INSTANCE"
    local leaf
    if exists_or_link "$directory"; then
        { [ ! -L "$directory" ] && [ -d "$directory" ] && [ "$(stat -c '%u:%g %a' "$directory")" = "0:0 755" ]; } ||
            fail "$STATE_ROOT/$INSTANCE is not a real directory owned by root:root with mode 0755: refused, never repaired (inspect it first)"
        for leaf in "${LEAVES[@]}"; do
            if exists_or_link "$directory/$leaf"; then
                { [ ! -L "$directory/$leaf" ] && [ -d "$directory/$leaf" ] && [ "$(stat -c '%u:%g' "$directory/$leaf")" = "$ACCOUNT_UID:$ACCOUNT_GID" ]; } ||
                    fail "$STATE_ROOT/$INSTANCE/$leaf is not a real directory owned by $ACCOUNT: refused"
            fi
        done
    fi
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
audit_file: $STATE_ROOT/$INSTANCE/state/audit.log
spool_dir: $STATE_ROOT/$INSTANCE/spool
agent_spool_file: $STATE_ROOT/$INSTANCE/outbox/events
heartbeat_file: $STATE_ROOT/$INSTANCE/$HEARTBEAT_RELATIVE
YAML
}

render_kea_settings() {
    local value
    cat <<YAML
tenant: "$TENANT"
lease_files:
YAML
    for value in "${LEASE_FILES[@]}"; do
        echo "  - \"$value\""
    done
    cat <<YAML
agent_spool_file: $STATE_ROOT/$INSTANCE/outbox/events
audit_file: $STATE_ROOT/$INSTANCE/state/audit.log
state_dir: $STATE_ROOT/$INSTANCE/state
interval_seconds: $KEA_INTERVAL_SECONDS
YAML
}

render_kea_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr site Kea lease follower
After=ostyr-agent-linux.service
StartLimitIntervalSec=0

[Service]
User=$ACCOUNT
Group=$ACCOUNT
SupplementaryGroups=
ExecStart=$BIN_DIR/$KEA_BINARY $CONFIG_DIR/$INSTANCE.yaml
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
StateDirectory=ostyr-site/$INSTANCE/state ostyr-site/$INSTANCE/outbox
StateDirectoryMode=0700
UMask=0077
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/run /dev/shm
InaccessiblePaths=/etc/ostyr $AGENT_STATE_DIR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
PrivateNetwork=yes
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
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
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

render_collector_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr site collector (%i)
After=network-online.target ostyr-agent-linux.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=$ACCOUNT_PREFIX%i
Group=$ACCOUNT_PREFIX%i
SupplementaryGroups=
ExecStart=$BIN_DIR/$COLLECTOR_BINARY $CONFIG_DIR/%i.yaml
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
StateDirectory=ostyr-site/%i/spool ostyr-site/%i/state ostyr-site/%i/outbox
StateDirectoryMode=0700
UMask=0077
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/run /dev/shm
InaccessiblePaths=/etc/ostyr $AGENT_STATE_DIR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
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
User=$ACCOUNT_PREFIX%i
Group=$ACCOUNT_PREFIX%i
SupplementaryGroups=
TimeoutStartSec=$HEALTH_START_TIMEOUT_SECONDS
ExecStart=$BIN_DIR/$HEALTH_BINARY file-age $STATE_ROOT/%i/$HEARTBEAT_RELATIVE $HEARTBEAT_MAX_AGE_SECONDS
CapabilityBoundingSet=
AmbientCapabilities=
PrivateNetwork=yes
ProtectSystem=strict
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
InaccessiblePaths=/etc/ostyr $AGENT_STATE_DIR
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
    local source="$1" target="$2" mode="$3" group="${4:-0}"
    local temporary
    if [ -f "$target" ] && [ ! -L "$target" ] && cmp -s "$source" "$target" && [ "$(stat -c '%u:%g %a' "$target")" = "0:$group $mode" ]; then
        :
    else
        temporary="$(mktemp "$(dirname "$target")/.$(basename "$target").XXXXXX")"
        cat "$source" >"$temporary"
        chmod "$mode" "$temporary"
        chown "0:$group" "$temporary"
        mv -fT "$temporary" "$target"
    fi
}

service_managed() {
    [ -z "$DEST" ] || [ -x "$SYSTEMCTL" ]
}

exists_or_link() {
    [ -e "$1" ] || [ -L "$1" ]
}

refuse_planted_units() {
    local unit_directory template base suffix instance name
    for unit_directory in "${OTHER_UNIT_DIRS[@]}" "$SYSTEM_UNIT_DIR"; do
        for template in "$COLLECTOR_UNIT" "$HEALTH_UNIT" "$HEALTH_TIMER"; do
            base="${template%@.*}"
            suffix="${template##*@.}"
            for instance in "${KNOWN_INSTANCES[@]}"; do
                for name in "$base@$instance.$suffix" "$base@$instance.$suffix.d"; do
                    ! exists_or_link "$DEST$unit_directory/$name" || fail "$name already exists in $unit_directory"
                done
            done
            ! exists_or_link "$DEST$unit_directory/$template.d" || fail "$template.d already exists in $unit_directory"
            if [ "$unit_directory" = "$SYSTEM_UNIT_DIR" ]; then
                ! exists_or_link "$DEST$unit_directory/$template" || { [ -f "$DEST$unit_directory/$template" ] && [ ! -L "$DEST$unit_directory/$template" ]; } ||
                    fail "$template in $unit_directory is not a regular file"
            else
                ! exists_or_link "$DEST$unit_directory/$template" || fail "$template already exists in $unit_directory"
            fi
        done
    done
}

refuse_planted_kea_units() {
    local unit_directory
    for unit_directory in "${OTHER_UNIT_DIRS[@]}" "$SYSTEM_UNIT_DIR"; do
        ! exists_or_link "$DEST$unit_directory/$KEA_UNIT.d" || fail "$KEA_UNIT.d already exists in $unit_directory"
        if [ "$unit_directory" = "$SYSTEM_UNIT_DIR" ]; then
            ! exists_or_link "$DEST$unit_directory/$KEA_UNIT" || { [ -f "$DEST$unit_directory/$KEA_UNIT" ] && [ ! -L "$DEST$unit_directory/$KEA_UNIT" ]; } ||
                fail "$KEA_UNIT in $unit_directory is not a regular file"
        else
            ! exists_or_link "$DEST$unit_directory/$KEA_UNIT" || fail "$KEA_UNIT already exists in $unit_directory"
        fi
    done
}

check_destinations() {
    [ -d "$DEST$AGENT_STATE_DIR" ] && [ ! -L "$DEST$AGENT_STATE_DIR" ] || fail "$AGENT_STATE_DIR is missing: install the Linux agent first"
    if [ "$KIND" = kea ]; then
        refuse_planted_kea_units
    else
        refuse_planted_units
    fi
    if exists_or_link "$DEST$CONFIG_DIR"; then
        { [ ! -L "$DEST$CONFIG_DIR" ] && [ -d "$DEST$CONFIG_DIR" ] && [ "$(stat -c '%u %a' "$DEST$CONFIG_DIR")" = "0 755" ]; } ||
            fail "$CONFIG_DIR is not a root 0755 directory"
    fi
    if exists_or_link "$DEST$STATE_ROOT"; then
        { [ ! -L "$DEST$STATE_ROOT" ] && [ -d "$DEST$STATE_ROOT" ] && [ "$(stat -c '%u %a' "$DEST$STATE_ROOT")" = "0 755" ]; } ||
            fail "$STATE_ROOT is not a real root 0755 directory"
    fi
    if exists_or_link "$DEST$CONFIG_DIR/$INSTANCE.yaml"; then
        [ -f "$DEST$CONFIG_DIR/$INSTANCE.yaml" ] && [ ! -L "$DEST$CONFIG_DIR/$INSTANCE.yaml" ] || fail "$CONFIG_DIR/$INSTANCE.yaml is not a regular file"
        cmp -s "$WORK/settings.yaml" "$DEST$CONFIG_DIR/$INSTANCE.yaml" ||
            fail "$CONFIG_DIR/$INSTANCE.yaml exists with other settings than these arguments: remove it deliberately to change them"
    fi
}

unit_property() {
    "$SYSTEMCTL" show -p "$2" --value "$1" || fail "$2 of $1 unknown"
}

check_loaded_unit() {
    local unit="$1" template="$2"
    local fragment drop_ins
    [ "$(unit_property "$unit" LoadState)" = loaded ] || fail "$unit is not loaded"
    fragment="$(unit_property "$unit" FragmentPath)"
    [ "$fragment" = "$SYSTEM_UNIT_DIR/$template" ] || fail "$unit was loaded from $fragment, not from $SYSTEM_UNIT_DIR/$template"
    drop_ins="$(unit_property "$unit" DropInPaths)"
    [ -z "$drop_ins" ] || fail "$unit has drop-in files ($drop_ins): remove them first"
    [ -z "$(unit_property "$unit" SourcePath)" ] || fail "$unit has a SourcePath: it was generated, not installed"
    [ "$(unit_property "$unit" NeedDaemonReload)" = no ] || fail "$unit changed on disk after the reload"
    [ "$(sha256sum <"$DEST$fragment")" = "$(sha256sum <"$WORK/render/$template")" ] || fail "the file $fragment is not the rendered unit"
}

check_property() {
    local unit="$1" property="$2" expected="$3"
    local value
    value="$(unit_property "$unit" "$property" | tr ' ' '\n' | sort | tr '\n' ' ' | tr '[:upper:]' '[:lower:]')"
    value="${value# }"
    [ "$value" = "$expected" ] || fail "$property of $unit is '$value', not '$expected'"
}

check_loaded_kea_unit() {
    check_loaded_unit "$KEA_UNIT" "$KEA_UNIT"
    check_property "$KEA_UNIT" User "$ACCOUNT "
    check_property "$KEA_UNIT" Group "$ACCOUNT "
    check_property "$KEA_UNIT" SupplementaryGroups ""
    check_property "$KEA_UNIT" CapabilityBoundingSet ""
    check_property "$KEA_UNIT" AmbientCapabilities ""
    check_property "$KEA_UNIT" ReadOnlyPaths "/dev/shm /run "
    check_property "$KEA_UNIT" PrivateNetwork "yes "
    check_property "$KEA_UNIT" RestrictAddressFamilies "af_unix "
    check_property "$KEA_UNIT" IPAddressDeny "$KEA_IP_DENY "
}

check_loaded_units() {
    local collector="ostyr-site-collector@$INSTANCE.service"
    local health="ostyr-site-collector-health@$INSTANCE.service"
    local timer="ostyr-site-collector-health@$INSTANCE.timer"
    check_loaded_unit "$collector" "$COLLECTOR_UNIT"
    check_loaded_unit "$health" "$HEALTH_UNIT"
    check_loaded_unit "$timer" "$HEALTH_TIMER"
    check_property "$collector" User "$ACCOUNT "
    check_property "$collector" Group "$ACCOUNT "
    check_property "$collector" SupplementaryGroups ""
    check_property "$collector" CapabilityBoundingSet "cap_net_bind_service "
    check_property "$collector" AmbientCapabilities "cap_net_bind_service "
    check_property "$collector" ReadOnlyPaths "/dev/shm /run "
    check_property "$health" User "$ACCOUNT "
    check_property "$health" CapabilityBoundingSet ""
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ $# -ge 1 ] || fail "$USAGE"
readonly STAGE_ARG="$1"
shift
KIND=""
LISTEN=""
ANY=0
SOURCES=()
LEASE_FILES=()
while [ $# -gt 0 ]; do
    case "$1" in
        --kind) [ $# -ge 2 ] || fail "$USAGE"; KIND="$2"; shift 2 ;;
        --listen) [ $# -ge 2 ] || fail "$USAGE"; LISTEN="$2"; shift 2 ;;
        --source) [ $# -ge 2 ] || fail "$USAGE"; SOURCES+=("$2"); shift 2 ;;
        --any) ANY=1; shift ;;
        --lease-file) [ $# -ge 2 ] || fail "$USAGE"; LEASE_FILES+=("$2"); shift 2 ;;
        *) fail "$USAGE" ;;
    esac
done
instance_of_kind "$KIND"
LEAVES=("${STATE_LEAVES[@]}")
if [ "$KIND" = kea ]; then
    LEAVES=("${KEA_STATE_LEAVES[@]}")
    check_kea_arguments
else
    [ "${#LEASE_FILES[@]}" -eq 0 ] || fail "--lease-file is for the kind kea only"
    [ -n "$LISTEN" ] || fail "$USAGE"
    [ "${#SOURCES[@]}" -le "$MAX_SOURCES" ] || fail "more than $MAX_SOURCES --source values"
    for SOURCE_VALUE in "${SOURCES[@]}"; do
        check_ipv4 "$SOURCE_VALUE" "--source"
    done
    check_listen "$LISTEN"
fi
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
[ "$(sed -E 's/^[0-9a-f]{64}  //' "$WORK/stage/SHA256SUMS" | sort)" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the three installed files"
(cd "$WORK/stage" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"

if [ "$KIND" = kea ]; then
    render_kea_settings >"$WORK/settings.yaml"
    render_kea_unit >"$WORK/render/$KEA_UNIT"
else
    render_settings >"$WORK/settings.yaml"
    render_collector_unit >"$WORK/render/$COLLECTOR_UNIT"
    render_health_unit >"$WORK/render/$HEALTH_UNIT"
    render_health_timer >"$WORK/render/$HEALTH_TIMER"
fi
check_destinations
ensure_account
check_instance_directory

[ -d "$DEST$BIN_DIR" ] || install -d -o root -g root -m 0755 "$DEST$BIN_DIR"
[ -d "$DEST$UNIT_DIR" ] || install -d -o root -g root -m 0755 "$DEST$UNIT_DIR"
[ -d "$DEST$CONFIG_DIR" ] || install -d -o root -g root -m 0755 "$DEST$CONFIG_DIR"
[ -d "$DEST$STATE_ROOT" ] || install -d -o root -g root -m 0755 "$DEST$STATE_ROOT"
[ -d "$DEST$STATE_ROOT/$INSTANCE" ] || install -d -o root -g root -m 0755 "$DEST$STATE_ROOT/$INSTANCE"
if [ "$KIND" = kea ]; then
    place_file "$WORK/stage$BIN_DIR/$KEA_BINARY" "$DEST$BIN_DIR/$KEA_BINARY" 755
    place_file "$WORK/settings.yaml" "$DEST$CONFIG_DIR/$INSTANCE.yaml" 640 "$ACCOUNT_GID"
    place_file "$WORK/render/$KEA_UNIT" "$DEST$UNIT_DIR/$KEA_UNIT" 644
    stat -c '%n %u:%g %a' "$DEST$CONFIG_DIR" "$DEST$CONFIG_DIR/$INSTANCE.yaml" "$DEST$BIN_DIR/$KEA_BINARY" "$DEST$UNIT_DIR/$KEA_UNIT"
    if service_managed; then
        "$SYSTEMCTL" daemon-reload
        check_loaded_kea_unit
        "$SYSTEMCTL" enable "$KEA_UNIT"
        "$SYSTEMCTL" start "$KEA_UNIT"
    fi
else
    place_file "$WORK/stage$BIN_DIR/$COLLECTOR_BINARY" "$DEST$BIN_DIR/$COLLECTOR_BINARY" 755
    place_file "$WORK/stage$BIN_DIR/$HEALTH_BINARY" "$DEST$BIN_DIR/$HEALTH_BINARY" 755
    place_file "$WORK/settings.yaml" "$DEST$CONFIG_DIR/$INSTANCE.yaml" 640 "$ACCOUNT_GID"
    place_file "$WORK/render/$COLLECTOR_UNIT" "$DEST$UNIT_DIR/$COLLECTOR_UNIT" 644
    place_file "$WORK/render/$HEALTH_UNIT" "$DEST$UNIT_DIR/$HEALTH_UNIT" 644
    place_file "$WORK/render/$HEALTH_TIMER" "$DEST$UNIT_DIR/$HEALTH_TIMER" 644
    stat -c '%n %u:%g %a' "$DEST$CONFIG_DIR" "$DEST$CONFIG_DIR/$INSTANCE.yaml" "$DEST$BIN_DIR/$COLLECTOR_BINARY" "$DEST$BIN_DIR/$HEALTH_BINARY" \
        "$DEST$UNIT_DIR/$COLLECTOR_UNIT" "$DEST$UNIT_DIR/$HEALTH_UNIT" "$DEST$UNIT_DIR/$HEALTH_TIMER"
    if service_managed; then
        "$SYSTEMCTL" daemon-reload
        check_loaded_units
        "$SYSTEMCTL" enable "ostyr-site-collector@$INSTANCE.service" "ostyr-site-collector-health@$INSTANCE.timer"
        "$SYSTEMCTL" start "ostyr-site-collector@$INSTANCE.service" "ostyr-site-collector-health@$INSTANCE.timer"
    fi
fi
