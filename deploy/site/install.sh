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
#        deploy/site/install.sh <stage dir> --kind opencanary --address <LAN IPv4> --config <file>
# The kind opencanary installs ostyr-site-opencanary.service: the pinned OpenCanary image in an unprivileged, read-only, egress-free container that publishes the
# services of the Git-held --config file on --address (README "OpenCanary network canary"). It installs no binary: the stage is still checked.
#        deploy/site/install.sh <stage dir> --kind canary
# The kind canary installs ostyr-site-canary as ostyr-site-canary.service (no network, no capability, state and outbox only, no health timer): it reads the log of the
# kind opencanary, which must be installed first. It takes no argument: the address is the one of /etc/ostyr-site/opencanary.address.
# /etc/ostyr-site/<instance>.applied (0644 root) holds the digests of the program, the settings and the units the running service was last restarted with: absent or
# different, the service is restarted, and the two other listeners, which share the program, too when they run. It is written once the unit was read as running.
# SITE_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

fail() {
    echo "site-install: $1" >&2
    exit 1
}

readonly USAGE="usage: install.sh <stage dir> --kind <syslog|netflow|snmp_trap> --listen <IPv4:port> [--source <IPv4>]... [--any] | --kind kea [--lease-file <path>]... | --kind opencanary --address <IPv4> --config <file> | --kind canary"
readonly DEST="${SITE_INSTALL_ROOT:-}"
readonly SYSTEMCTL="$DEST/usr/bin/systemctl"
readonly DOCKER="$DEST/usr/bin/docker"
readonly SLEEP="$DEST/usr/bin/sleep"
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
readonly CANARY_INSTANCE=canary
readonly CANARY_BINARY=ostyr-site-canary
readonly CANARY_UNIT=ostyr-site-canary.service
readonly CANARY_STATE_LEAVES=(state outbox)
readonly CANARY_STATE_ANCESTORS=(/ /var /var/lib)
readonly CANARY_ADDRESS_MAX_BYTES=16
readonly CANARY_INTERVAL_SECONDS=5
readonly CANARY_IP_DENY='0.0.0.0/0 ::/0'
readonly CANARY_MEMORY_MAX=256M
readonly CANARY_TASKS_MAX=16
readonly CANARY_NOFILE=64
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
readonly STABLE_WAIT_SECONDS=10
readonly STABLE_ATTEMPTS=3
readonly RECORD_SUFFIX=.applied
readonly RECORD_MAX_BYTES=256
readonly TIMER_MARK='restarting, the health timer was active'
readonly OTHER_UNIT_DIRS=(/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early
    /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system
    /usr/lib/systemd/system /run/systemd/generator.late)
readonly SUMS_LINE='[0-9a-f]{64}  usr/local/bin/[A-Za-z0-9._-]+'
readonly EXPECTED_SUMS="usr/local/bin/$HEALTH_BINARY
usr/local/bin/$CANARY_BINARY
usr/local/bin/$COLLECTOR_BINARY
usr/local/bin/$KEA_BINARY"
readonly OPENCANARY_INSTANCE=opencanary
readonly OPENCANARY_LOG_DIR="$STATE_ROOT/$OPENCANARY_INSTANCE/log"
readonly OPENCANARY_FIRST="install --kind opencanary first"
readonly OPENCANARY_ACCOUNT=ostyr-opencanary
readonly OPENCANARY_UNIT=ostyr-site-opencanary.service
readonly OPENCANARY_IMAGE=docker.io/thinkst/opencanary@sha256:3908c4eaebf12d71db222d105f3e11d1aea5fab9ee635de94960ddb7c73551e4
readonly OPENCANARY_REPO_DIGEST=thinkst/opencanary@sha256:3908c4eaebf12d71db222d105f3e11d1aea5fab9ee635de94960ddb7c73551e4
readonly DOCKER_PATH=/usr/bin/docker
readonly IPTABLES_PATH=/usr/sbin/iptables
readonly OPENCANARY_NETWORK=ostyr-canary
readonly OPENCANARY_BRIDGE=ocbr0
readonly OPENCANARY_SUBNET=172.29.250.0/24
readonly OPENCANARY_SUBNET_PREFIX=172.29.250.
readonly OPENCANARY_CONTAINER=ostyr-opencanary
readonly OPENCANARY_PYTHON=/opencanary/.venv/bin/python
readonly OPENCANARY_TWISTD=/opencanary/.venv/bin/twistd
readonly OPENCANARY_DNS=192.0.2.1
readonly OPENCANARY_MAX_CONFIG_BYTES=65536
readonly OPENCANARY_MAX_PORT_LINES=10
readonly OPENCANARY_PULL_TIMEOUT_SECONDS=600
readonly OPENCANARY_VALIDATOR_USER=65534:65534
readonly OPENCANARY_CONF=opencanary.conf
readonly OPENCANARY_ADDRESS_FILE=opencanary.address
readonly OPENCANARY_RECORD_FILE=opencanary.applied
readonly OPENCANARY_PORT_LINE_RE='^port (tcp|udp) [1-9][0-9]{0,4}$'
readonly OPENCANARY_NETWORK_CHECK='{{if and (eq .Driver "bridge") (eq (index .Options "com.docker.network.bridge.name") "ocbr0") (eq (index .Options "com.docker.network.bridge.enable_ip_masquerade") "false") (eq (index .IPAM.Config 0).Subnet "172.29.250.0/24") (not .EnableIPv6)}}{{else}}{{.Missing}}{{end}}'
IFS= read -r -d '' OPENCANARY_VALIDATOR <<'PYTHON' || true
import json
import os
import re
import sys

MAX_INPUT_BYTES = 65536
MAX_TEXT = 128
MAX_LIMIT = 100000
MAX_CREDS = 16
SKIN_ROOT = "/opencanary/opencanary/modules/data/http/skin"
SKIN_RE = re.compile(r"[a-zA-Z0-9_]{1,32}")
SSH_VERSION_RE = r"(SSH-(2.0|1.5|1.99|1.0)-([!-,\-./0-~]+(:?$|\s))(?:[ -~]*)){1,253}$"
ORDER = ["ssh", "telnet", "http", "rdp", "vnc", "mysql", "mssql", "redis", "git", "snmp"]
DEFAULT_PORT = {"ssh": 22, "telnet": 23, "http": 80, "rdp": 3389, "vnc": 5900, "mysql": 3306, "mssql": 1433, "redis": 6379, "git": 9418, "snmp": 161}
EXTRA = {
    "ssh": {"version": "ssh_version"},
    "telnet": {"banner": "text", "log_tcp_connection": "bool", "honeycreds": "creds", "max_connections": "limit1", "timeout": "limit1"},
    "http": {"banner": "text", "skin": "skin", "log_redirect_request": "bool"},
    "rdp": {"max_connections": "limit1", "idle_timeout": "limit1", "max_duration": "limit0"},
    "vnc": {"max_connections": "limit1", "idle_timeout": "limit1", "max_duration": "limit0"},
    "mysql": {"banner": "text", "log_connection_made": "bool"},
    "mssql": {"version": "text"},
    "redis": {"max_connections": "limit0", "timeout": "limit1"},
    "git": {"max_connections": "limit1", "timeout": "limit1"},
    "snmp": {},
}
LOGGER = {
    "class": "PyLogger",
    "kwargs": {
        "formatters": {"plain": {"format": "%(message)s"}},
        "handlers": {
            "file": {
                "class": "logging.handlers.RotatingFileHandler",
                "filename": "/var/log/opencanary/opencanary.log",
                "maxBytes": 10485760,
                "backupCount": 3,
                "formatter": "plain",
            }
        },
    },
}


class Refused(Exception):
    pass


def shown(text):
    return "".join(c if " " <= c <= "~" and c != "\\" else "?" for c in str(text))[:64]


def pairs(items):
    keys = [key for key, _ in items]
    if len(set(keys)) != len(keys):
        raise Refused("duplicate key")
    return dict(items)


def refuse_constant(name):
    raise Refused("constant " + shown(name))


def check_text(key, value):
    if type(value) is not str or len(value) > MAX_TEXT:
        raise Refused(key + " is not a string of at most %d characters" % MAX_TEXT)
    if any(not " " <= c <= "~" or c in "$\\" for c in value):
        raise Refused(key + " holds a character outside printable ASCII, or a dollar sign or a backslash")


def check_limit(key, value, low):
    if type(value) is not int or value < low or value > MAX_LIMIT:
        raise Refused("%s is not an integer from %d to %d" % (key, low, MAX_LIMIT))


def check_creds(key, value):
    if type(value) is not list or len(value) > MAX_CREDS:
        raise Refused(key + " is not a list of at most %d objects" % MAX_CREDS)
    for item in value:
        if type(item) is not dict or sorted(item) != ["password", "username"]:
            raise Refused(key + " holds an entry that is not exactly username and password")
        check_text(key, item["username"])
        check_text(key, item["password"])


def check_field(key, kind, value):
    if kind == "bool" and type(value) is not bool:
        raise Refused(key + " is not a boolean")
    if kind == "port" and (type(value) is not int or value < 1 or value > 65535):
        raise Refused(key + " is not an integer port from 1 to 65535")
    if kind in ("text", "ssh_version", "skin"):
        check_text(key, value)
    if kind == "ssh_version" and not re.match(SSH_VERSION_RE, value):
        raise Refused(key + " is not an SSH version string")
    if kind == "skin" and not (SKIN_RE.fullmatch(value) and os.path.isdir(os.path.join(SKIN_ROOT, value))):
        raise Refused(key + " does not name a skin of the image")
    if kind == "limit1":
        check_limit(key, value, 1)
    if kind == "limit0":
        check_limit(key, value, 0)
    if kind == "creds":
        check_creds(key, value)


def check_key(key, value):
    service, _, field = key.partition(".")
    if key == "device.node_id":
        check_text(key, value)
    elif service not in ORDER:
        raise Refused("key " + shown(key) + " is not allowed")
    elif field in ("enabled", "port"):
        check_field(key, "bool" if field == "enabled" else "port", value)
    elif field in EXTRA[service]:
        check_field(key, EXTRA[service][field], value)
    else:
        raise Refused("key " + shown(key) + " is not valid for " + service)


def merge(config):
    for key, value in config.items():
        check_key(key, value)
    merged = dict(config)
    merged.setdefault("device.node_id", "ostyr-canary")
    ports = []
    for service in ORDER:
        merged.setdefault(service + ".enabled", False)
        if merged[service + ".enabled"]:
            port = merged.setdefault(service + ".port", DEFAULT_PORT[service])
            ports.append((service, port))
    if not ports:
        raise Refused("no service is enabled")
    numbers = [port for _, port in ports]
    if len(set(numbers)) != len(numbers):
        raise Refused("two enabled services share a port")
    merged["logger"] = LOGGER
    merged["ip.ignorelist"] = []
    merged["logtype.ignorelist"] = []
    return merged, ports


def run():
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise Refused("config is larger than %d bytes" % MAX_INPUT_BYTES)
    config = json.loads(raw.decode("ascii"), object_pairs_hook=pairs, parse_constant=refuse_constant)
    if type(config) is not dict:
        raise Refused("config is not a JSON object")
    merged, ports = merge(config)
    lines = [json.dumps(merged, sort_keys=True, ensure_ascii=True, separators=(",", ":"))]
    lines += ["port %s %d" % ("udp" if service == "snmp" else "tcp", port) for service, port in ports]
    sys.stdout.write("\n".join(lines) + "\n")


try:
    run()
except Refused as error:
    sys.stderr.write("refused: %s\n" % error)
    sys.exit(1)
except Exception as error:
    sys.stderr.write("refused: %s\n" % type(error).__name__)
    sys.exit(1)
PYTHON
readonly OPENCANARY_VALIDATOR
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

refuse_special_address() {
    local value="$1" what="$2"
    local first_octet="${value%%.*}"
    [ "$value" != 0.0.0.0 ] || fail "$what is 0.0.0.0: give the LAN address of this host"
    [ "$value" != 255.255.255.255 ] || fail "$what is the broadcast address"
    [ "$first_octet" -lt "$MULTICAST_FIRST_OCTET_MIN" ] || [ "$first_octet" -gt "$MULTICAST_FIRST_OCTET_MAX" ] || fail "$what is a multicast address"
}


instance_of_kind() {
    case "$1" in
        syslog) INSTANCE=syslog ;;
        netflow) INSTANCE=netflow ;;
        snmp_trap) INSTANCE=snmp-trap ;;
        kea) INSTANCE="$KEA_INSTANCE" ;;
        opencanary) INSTANCE="$OPENCANARY_INSTANCE" ;;
        canary) INSTANCE="$CANARY_INSTANCE" ;;
        *) fail "--kind is not syslog, netflow, snmp_trap, kea, opencanary or canary" ;;
    esac
    ACCOUNT="$ACCOUNT_PREFIX$INSTANCE"
    [ "$INSTANCE" != "$OPENCANARY_INSTANCE" ] || ACCOUNT="$OPENCANARY_ACCOUNT"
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

check_canary_arguments() {
    [ -z "$LISTEN" ] || fail "--listen is refused for the kind canary: it listens on nothing"
    [ "${#SOURCES[@]}" -eq 0 ] || fail "--source is refused for the kind canary: it listens on nothing"
    [ "$ANY" -eq 0 ] || fail "--any is refused for the kind canary: it listens on nothing"
    [ "${#LEASE_FILES[@]}" -eq 0 ] || fail "--lease-file is for the kind kea only"
}

read_canary_address() {
    local name="$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE"
    local file="$DEST$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE"
    { [ ! -L "$DEST$CONFIG_DIR" ] && [ -d "$DEST$CONFIG_DIR" ] && [ "$(stat -c '%u %a' "$DEST$CONFIG_DIR")" = "0 755" ]; } ||
        fail "$CONFIG_DIR is missing or not a root 0755 directory: $OPENCANARY_FIRST"
    [ -f "$file" ] && [ ! -L "$file" ] || fail "$name is missing or not a regular file: $OPENCANARY_FIRST"
    [ "$(stat -c '%u %h' "$file")" = "0 1" ] || fail "$name is not a root-owned file with one link: $OPENCANARY_FIRST"
    [ $((8#$(stat -c %a "$file") & 8#022)) -eq 0 ] || fail "$name is group- or other-writable: $OPENCANARY_FIRST"
    dd if="$file" of="$WORK/canary-address" bs=$((CANARY_ADDRESS_MAX_BYTES + 1)) count=1 iflag=nofollow,nonblock,fullblock status=none || fail "$name could not be read"
    [ "$(stat -c %s "$WORK/canary-address")" -le "$CANARY_ADDRESS_MAX_BYTES" ] || fail "$name is larger than $CANARY_ADDRESS_MAX_BYTES bytes: $OPENCANARY_FIRST"
    ADDRESS="$(head -n 1 "$WORK/canary-address" | tr -cd '0-9.')"
    printf '%s\n' "$ADDRESS" | cmp -s - "$WORK/canary-address" || fail "$name is not one line with an IPv4 address: $OPENCANARY_FIRST"
    check_ipv4 "$ADDRESS" "the content of $name"
    refuse_special_address "$ADDRESS" "the address of $name"
}

check_canary_log_directory() {
    local parent="$DEST$STATE_ROOT/$OPENCANARY_INSTANCE" log="$DEST$OPENCANARY_LOG_DIR"
    local uid
    { [ ! -L "$parent" ] && [ -d "$parent" ] && [ "$(stat -c '%u:%g %a' "$parent")" = "0:0 755" ]; } ||
        fail "$STATE_ROOT/$OPENCANARY_INSTANCE is not a real directory owned by root:root with mode 0755: $OPENCANARY_FIRST"
    uid="$(passwd_line "$OPENCANARY_ACCOUNT" | cut -d: -f3)"
    { [ ! -L "$log" ] && [ -d "$log" ] && [ "$(stat -c '%u %a' "$log")" = "$uid 755" ]; } ||
        fail "$OPENCANARY_LOG_DIR is not a real directory owned by $OPENCANARY_ACCOUNT with mode 0755: $OPENCANARY_FIRST"
}

check_canary_state_ancestors() {
    local directory mode
    refuse_unsafe_ancestors "$(dirname "$DEST$STATE_ROOT")"
    for directory in "${CANARY_STATE_ANCESTORS[@]}"; do
        mode="$(stat -L -c %a "$DEST$directory")"
        [ $((8#$mode & 8#005)) -eq 5 ] || fail "$directory is not readable and searchable by every account (mode $mode): $CANARY_BINARY would refuse to start"
    done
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

render_canary_settings() {
    cat <<YAML
tenant: "$TENANT"
address: "$ADDRESS"
log_file: $OPENCANARY_LOG_DIR/opencanary.log
agent_spool_file: $STATE_ROOT/$INSTANCE/outbox/events
audit_file: $STATE_ROOT/$INSTANCE/state/audit.log
state_dir: $STATE_ROOT/$INSTANCE/state
interval_seconds: $CANARY_INTERVAL_SECONDS
YAML
}

render_canary_unit() {
    cat <<UNIT
[Unit]
Description=Ostyr site network canary reader
After=ostyr-agent-linux.service
StartLimitIntervalSec=0

[Service]
User=$ACCOUNT
Group=$ACCOUNT
SupplementaryGroups=
ExecStart=$BIN_DIR/$CANARY_BINARY $CONFIG_DIR/$INSTANCE.yaml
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
ReadOnlyPaths=/run /dev/shm $OPENCANARY_LOG_DIR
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
MemoryMax=$CANARY_MEMORY_MAX
TasksMax=$CANARY_TASKS_MAX
LimitNOFILE=$CANARY_NOFILE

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

refuse_planted_single_unit() {
    local unit="$1"
    local unit_directory
    for unit_directory in "${OTHER_UNIT_DIRS[@]}" "$SYSTEM_UNIT_DIR"; do
        ! exists_or_link "$DEST$unit_directory/$unit.d" || fail "$unit.d already exists in $unit_directory"
        if [ "$unit_directory" = "$SYSTEM_UNIT_DIR" ]; then
            ! exists_or_link "$DEST$unit_directory/$unit" || { [ -f "$DEST$unit_directory/$unit" ] && [ ! -L "$DEST$unit_directory/$unit" ]; } ||
                fail "$unit in $unit_directory is not a regular file"
        else
            ! exists_or_link "$DEST$unit_directory/$unit" || fail "$unit already exists in $unit_directory"
        fi
    done
}

refuse_planted_kea_units() {
    refuse_planted_single_unit "$KEA_UNIT"
}

refuse_planted_canary_units() {
    refuse_planted_single_unit "$CANARY_UNIT"
}

refuse_unsafe_record() {
    local name="$CONFIG_DIR/$1$RECORD_SUFFIX"
    local file="$DEST$name"
    if exists_or_link "$file"; then
        { [ -f "$file" ] && [ ! -L "$file" ]; } || fail "$name is not a regular file"
        [ "$(stat -c '%u %h' "$file")" = "0 1" ] || fail "$name is not a root-owned file with one link"
        [ $((8#$(stat -c %a "$file") & 8#022)) -eq 0 ] || fail "$name is group- or other-writable"
    fi
}

is_listener() {
    [[ " ${KNOWN_INSTANCES[*]} " == *" $1 "* ]]
}

for_each_record() {
    local action="$1"
    local instance
    if is_listener "$INSTANCE"; then
        for instance in "${KNOWN_INSTANCES[@]}"; do
            "$action" "$instance"
        done
    else
        "$action" "$INSTANCE"
    fi
}

check_destinations() {
    [ -d "$DEST$AGENT_STATE_DIR" ] && [ ! -L "$DEST$AGENT_STATE_DIR" ] || fail "$AGENT_STATE_DIR is missing: install the Linux agent first"
    if [ "$KIND" = kea ]; then
        refuse_planted_kea_units
    elif [ "$KIND" = opencanary ]; then
        refuse_planted_opencanary_units
    elif [ "$KIND" = canary ]; then
        refuse_planted_canary_units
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
    for_each_record refuse_unsafe_record
    if exists_or_link "$DEST$CONFIG_DIR/$INSTANCE.yaml"; then
        [ -f "$DEST$CONFIG_DIR/$INSTANCE.yaml" ] && [ ! -L "$DEST$CONFIG_DIR/$INSTANCE.yaml" ] || fail "$CONFIG_DIR/$INSTANCE.yaml is not a regular file"
        [ "$KIND" != canary ] || grep -Fxq -- "address: \"$ADDRESS\"" "$DEST$CONFIG_DIR/$INSTANCE.yaml" ||
            fail "$CONFIG_DIR/$INSTANCE.yaml holds another address than $CONFIG_DIR/$OPENCANARY_ADDRESS_FILE ($ADDRESS): remove $CONFIG_DIR/$INSTANCE.yaml deliberately to change it"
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

check_loaded_canary_unit() {
    check_loaded_unit "$CANARY_UNIT" "$CANARY_UNIT"
    check_property "$CANARY_UNIT" User "$ACCOUNT "
    check_property "$CANARY_UNIT" Group "$ACCOUNT "
    check_property "$CANARY_UNIT" SupplementaryGroups ""
    check_property "$CANARY_UNIT" CapabilityBoundingSet ""
    check_property "$CANARY_UNIT" AmbientCapabilities ""
    check_property "$CANARY_UNIT" ReadOnlyPaths "/dev/shm /run $OPENCANARY_LOG_DIR "
    check_property "$CANARY_UNIT" PrivateNetwork "yes "
    check_property "$CANARY_UNIT" RestrictAddressFamilies "af_unix "
    check_property "$CANARY_UNIT" IPAddressDeny "$CANARY_IP_DENY "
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

check_opencanary_address() {
    check_ipv4 "$ADDRESS" "--address"
    refuse_special_address "$ADDRESS" "--address"
    "$DEST/usr/bin/ip" -4 -o addr show | awk '{ sub(/\/.*/, "", $4); print $4 }' | grep -Fxq -- "$ADDRESS" ||
        fail "--address $ADDRESS is not an address of this host (ip -4 -o addr)"
}

check_opencanary_arguments() {
    [ -z "$LISTEN" ] || fail "--listen is refused for the kind opencanary: it publishes the services of --config on --address"
    [ "${#SOURCES[@]}" -eq 0 ] || fail "--source is refused for the kind opencanary: OpenCanary admits every peer"
    [ "$ANY" -eq 0 ] || fail "--any is refused for the kind opencanary: give --address"
    [ "${#LEASE_FILES[@]}" -eq 0 ] || fail "--lease-file is for the kind kea only"
    [ -n "$ADDRESS" ] || fail "--address is required for the kind opencanary"
    [ -n "$CONFIG_ARG" ] || fail "--config is required for the kind opencanary"
    check_opencanary_address
    [ -f "$DOCKER" ] && [ ! -L "$DOCKER" ] && [ -x "$DOCKER" ] && [ "$(stat -c %u "$DOCKER")" -eq 0 ] && [ $((8#$(stat -c %a "$DOCKER") & 8#022)) -eq 0 ] ||
        fail "$DOCKER_PATH is missing or not a root-owned executable file that only root can write: install Docker first"
}

refuse_planted_opencanary_units() {
    refuse_planted_single_unit "$OPENCANARY_UNIT"
}

read_opencanary_config() {
    local size
    [ ! -L "$CONFIG_ARG" ] || fail "--config is a symbolic link"
    [ -f "$CONFIG_ARG" ] || fail "--config is not a regular file"
    dd if="$CONFIG_ARG" of="$WORK/candidate.json" bs=$((OPENCANARY_MAX_CONFIG_BYTES + 1)) count=1 iflag=nofollow,nonblock,fullblock status=none ||
        fail "--config could not be read"
    size="$(stat -c %s "$WORK/candidate.json")"
    [ "$size" -gt 0 ] || fail "--config is empty"
    [ "$size" -le "$OPENCANARY_MAX_CONFIG_BYTES" ] || fail "--config is larger than $OPENCANARY_MAX_CONFIG_BYTES bytes"
    [ "$(tr -d '\n -~' <"$WORK/candidate.json" | wc -c)" -eq 0 ] || fail "--config holds a byte outside printable ASCII and LF (a tab included)"
    ! grep -qF '$' "$WORK/candidate.json" || fail "--config holds a dollar sign: OpenCanary expands variables in its values"
}

check_opencanary_daemon() {
    local info
    info="$("$DOCKER" info --format '{{range .SecurityOptions}}{{println .}}{{end}}')" || fail "docker info failed: is the Docker daemon running"
    case "$info" in
        *rootless* | *userns*) fail "the Docker daemon runs rootless or with userns-remap: the egress rules of the canary cannot be proved there" ;;
    esac
    "$DEST$IPTABLES_PATH" -w 5 -S DOCKER-USER >/dev/null 2>&1 ||
        fail "the chain DOCKER-USER does not exist: the Docker daemon runs with iptables off or the nftables backend, so the canary cannot be given no egress"
}

ensure_opencanary_image() {
    local digests
    if ! "$DOCKER" image inspect "$OPENCANARY_IMAGE" >/dev/null 2>&1; then
        timeout "$OPENCANARY_PULL_TIMEOUT_SECONDS" "$DOCKER" pull "$OPENCANARY_IMAGE" >/dev/null || fail "docker pull of $OPENCANARY_IMAGE failed"
    fi
    digests="$("$DOCKER" image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$OPENCANARY_IMAGE")" || fail "docker image inspect of the pinned image failed"
    grep -Fxq -- "$OPENCANARY_REPO_DIGEST" <<<"$digests" || fail "the local image does not carry the pinned digest $OPENCANARY_REPO_DIGEST"
}

validate_opencanary_config() {
    local first count
    "$DOCKER" run --rm -i --pull never --network none --read-only --cap-drop ALL --user "$OPENCANARY_VALIDATOR_USER" --security-opt no-new-privileges \
        --log-driver none --memory 64m --pids-limit 16 --entrypoint "$OPENCANARY_PYTHON" "$OPENCANARY_IMAGE" -I -c "$OPENCANARY_VALIDATOR" \
        <"$WORK/candidate.json" 2>"$WORK/validator.err" | head -c $((OPENCANARY_MAX_CONFIG_BYTES + 1)) >"$WORK/validator.out" ||
        fail "--config refused by the image validator: $(head -c 300 "$WORK/validator.err" | tr '\n' ' ' | tr -c ' -~' '?')"
    [ "$(stat -c %s "$WORK/validator.out")" -le "$OPENCANARY_MAX_CONFIG_BYTES" ] || fail "the image validator printed more than $OPENCANARY_MAX_CONFIG_BYTES bytes"
    first="$(sed -n 1p "$WORK/validator.out")"
    [[ $first == \{* ]] || fail "the image validator did not print a configuration"
    tail -n +2 "$WORK/validator.out" >"$WORK/ports"
    count="$(wc -l <"$WORK/ports")"
    [ "$count" -ge 1 ] && [ "$count" -le "$OPENCANARY_MAX_PORT_LINES" ] || fail "the image validator printed $count port lines"
    ! grep -qvE "$OPENCANARY_PORT_LINE_RE" "$WORK/ports" || fail "the image validator printed a line that is not '<port tcp|udp> <number>'"
    [ "$(awk '$3 > 65535' "$WORK/ports" | wc -l)" -eq 0 ] || fail "the image validator printed a port above $MAX_PORT"
    printf '%s\n' "$first" >"$WORK/opencanary.conf"
}

render_opencanary_unit() {
    local ports="$1"
    local proto number
    cat <<UNIT
[Unit]
Description=Ostyr OpenCanary network canary
After=docker.service network-online.target
Requires=docker.service
StartLimitIntervalSec=0

[Service]
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
ExecStartPre=-$DOCKER_PATH rm -f $OPENCANARY_CONTAINER
ExecStartPre=-$DOCKER_PATH network create -o com.docker.network.bridge.enable_ip_masquerade=false -o com.docker.network.bridge.name=$OPENCANARY_BRIDGE --subnet $OPENCANARY_SUBNET $OPENCANARY_NETWORK
ExecStartPre=$DOCKER_PATH network inspect $OPENCANARY_NETWORK --format '$OPENCANARY_NETWORK_CHECK'
ExecStartPre=-$IPTABLES_PATH -w 5 -D DOCKER-USER -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP
ExecStartPre=$IPTABLES_PATH -w 5 -I DOCKER-USER -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP
ExecStartPre=-$IPTABLES_PATH -w 5 -D INPUT -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP
ExecStartPre=$IPTABLES_PATH -w 5 -I INPUT -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP
ExecStart=$DOCKER_PATH run --rm --pull never --name $OPENCANARY_CONTAINER --network $OPENCANARY_NETWORK --user $ACCOUNT_UID:$ACCOUNT_GID \\
UNIT
    cat <<UNIT
 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:size=1m --tmpfs /var/tmp:size=1m,mode=1777 \\
 --dns $OPENCANARY_DNS --memory 256m --pids-limit 64 --ulimit fsize=16777216 --sysctl net.ipv6.conf.all.disable_ipv6=1 --log-driver none \\
 -v $CONFIG_DIR/$OPENCANARY_CONF:/etc/opencanaryd/opencanary.conf:ro -v $STATE_ROOT/$OPENCANARY_INSTANCE/log:/var/log/opencanary \\
UNIT
    while read -r _ proto number; do
        case "$proto" in
            udp) echo " -p $ADDRESS:$number:$number/udp \\" ;;
            *) echo " -p $ADDRESS:$number:$number \\" ;;
        esac
    done <"$ports"
    cat <<UNIT
 --entrypoint $OPENCANARY_TWISTD $OPENCANARY_IMAGE -noy /opencanary/bin/opencanary.tac --pidfile /tmp/oc.pid
ExecStop=-$DOCKER_PATH stop -t 10 $OPENCANARY_CONTAINER
ExecStopPost=-$DOCKER_PATH rm -f $OPENCANARY_CONTAINER
ExecStopPost=$DOCKER_PATH rm -f $OPENCANARY_CONTAINER
ExecStopPost=-$IPTABLES_PATH -w 5 -D DOCKER-USER -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP
ExecStopPost=-$IPTABLES_PATH -w 5 -D INPUT -i $OPENCANARY_BRIDGE -m conntrack --ctstate NEW -j DROP

[Install]
WantedBy=multi-user.target
UNIT
}

installed_opencanary_ports() {
    local unit="$DEST$UNIT_DIR/$OPENCANARY_UNIT"
    if [ -f "$unit" ]; then
        sed -nE 's#^ -p [0-9.]+:([0-9]+):[0-9]+/udp \\$#udp \1#p; s#^ -p [0-9.]+:([0-9]+):[0-9]+ \\$#tcp \1#p' "$unit"
    fi
}

refuse_busy_opencanary_ports() {
    local proto number listening
    listening="$("$DEST/usr/bin/ss" -H -ltnu)" || fail "ss could not list the listening sockets"
    installed_opencanary_ports >"$WORK/installed-ports"
    while read -r _ proto number; do
        if ! grep -Fxq -- "$proto $number" "$WORK/installed-ports"; then
            ! awk -v proto="$proto" -v number="$number" -v address="$ADDRESS" '
                $1 == proto {
                    count = split($5, parts, ":")
                    local_port = parts[count]
                    local_address = substr($5, 1, length($5) - length(local_port) - 1)
                    if (local_port == number && (local_address == address || local_address == "0.0.0.0" || local_address == "*" || local_address == "[::]")) found = 1
                }
                END { exit !found }' <<<"$listening" ||
                fail "the port $number/$proto is already bound on $ADDRESS or on every address: move that service to another port or address, or choose another --address, before installing"
        fi
    done <"$WORK/ports"
}

refuse_overlapping_opencanary_network() {
    local routes
    routes="$("$DEST/usr/bin/ip" -4 -o route show)" || fail "ip could not list the routes"
    ! grep -E "^${OPENCANARY_SUBNET_PREFIX//./\\.}" <<<"$routes" | grep -qv "dev $OPENCANARY_BRIDGE" ||
        fail "a route overlaps the canary network $OPENCANARY_SUBNET: free that range first"
}

check_loaded_opencanary_unit() {
    check_loaded_unit "$OPENCANARY_UNIT" "$OPENCANARY_UNIT"
    check_property "$OPENCANARY_UNIT" Restart "on-failure "
}

digest_of() {
    cat "$@" | sha256sum | cut -d' ' -f1
}

installed_digests() {
    local program="$1" settings="$2"
    local program_digest settings_digest units_digest
    shift 2
    program_digest="$(digest_of "$program")"
    settings_digest="$(digest_of "$settings")"
    units_digest="$(digest_of "$@")"
    printf '%s %s %s\n' "$program_digest" "$settings_digest" "$units_digest"
}

instance_digests() {
    case "$1" in
        "$KEA_INSTANCE") installed_digests "$DEST$BIN_DIR/$KEA_BINARY" "$DEST$CONFIG_DIR/$1.yaml" "$DEST$UNIT_DIR/$KEA_UNIT" ;;
        "$CANARY_INSTANCE") installed_digests "$DEST$BIN_DIR/$CANARY_BINARY" "$DEST$CONFIG_DIR/$1.yaml" "$DEST$UNIT_DIR/$CANARY_UNIT" ;;
        *)
            installed_digests "$DEST$BIN_DIR/$COLLECTOR_BINARY" "$DEST$CONFIG_DIR/$1.yaml" "$DEST$UNIT_DIR/$COLLECTOR_UNIT" "$DEST$UNIT_DIR/$HEALTH_UNIT" \
                "$DEST$UNIT_DIR/$HEALTH_TIMER"
            ;;
    esac
}

record_holds() {
    local record="$DEST$CONFIG_DIR/$1$RECORD_SUFFIX" expected="$2"
    [ -f "$record" ] && head -c "$((RECORD_MAX_BYTES + 1))" "$record" | cmp -s - "$expected"
}

write_record() {
    place_file "$2" "$DEST$CONFIG_DIR/$1$RECORD_SUFFIX" 644
}

remove_record() {
    rm -f "$DEST$CONFIG_DIR/$1$RECORD_SUFFIX"
}

forget_changed_files() {
    local instance="$1"
    if [ -f "$DEST$CONFIG_DIR/$instance$RECORD_SUFFIX" ] && ! record_holds "$instance" "$WORK/timer-mark"; then
        instance_digests "$instance" >"$WORK/in-place" 2>/dev/null && record_holds "$instance" "$WORK/in-place" || remove_record "$instance"
    fi
}

unit_reading() {
    "$SYSTEMCTL" show -p MainPID,ActiveState,NRestarts "$1"
}

reading_is_up() {
    local reading=$'\n'"$1"$'\n'
    [[ $reading == *$'\nActiveState=active\n'* ]] && [[ $reading =~ $'\nMainPID='[1-9][0-9]*$'\n' ]] && [[ $reading =~ $'\nNRestarts='[0-9]+$'\n' ]]
}

wait_until_stable() {
    local unit="$1"
    local current previous attempt stable=0
    current="$(unit_reading "$unit")" || current=""
    for ((attempt = 0; attempt < STABLE_ATTEMPTS && stable == 0; attempt++)); do
        "$SLEEP" "$STABLE_WAIT_SECONDS"
        previous="$current"
        current="$(unit_reading "$unit")" || current=""
        if [ "$current" = "$previous" ] && reading_is_up "$current"; then stable=1; fi
    done
    [ "$stable" -eq 1 ]
}

bring_up() {
    local unit="$1" action="$2"
    "$SYSTEMCTL" "$action" "$unit" && wait_until_stable "$unit"
}

start_stopped_timer() {
    local timer="$STOPPED_TIMER"
    if [ -n "$timer" ]; then
        if "$SYSTEMCTL" start "$timer"; then
            STOPPED_TIMER=""
        else
            FAILED=1
            echo "site-install: $timer could not be started again" >&2
        fi
    fi
}

start_marked_timer() {
    STOPPED_TIMER=""
    if record_holds "$1" "$WORK/timer-mark"; then
        STOPPED_TIMER="$2"
        start_stopped_timer
    fi
}

finish() {
    start_stopped_timer
    rm -rf "$WORK"
}

restart_unit() {
    local instance="$1" unit="$2" action="$3" expected="$4" timer="${5:-}"
    if [ -n "$timer" ] && { "$SYSTEMCTL" is-active --quiet "$timer" || record_holds "$instance" "$WORK/timer-mark"; }; then
        write_record "$instance" "$WORK/timer-mark"
        STOPPED_TIMER="$timer"
        "$SYSTEMCTL" stop "$timer"
    else
        STOPPED_TIMER=""
    fi
    settle_unit "$instance" "$unit" "$action" "$expected"
}

settle_unit() {
    local instance="$1" unit="$2" action="$3" expected="$4"
    if bring_up "$unit" "$action"; then
        start_stopped_timer
        [ -n "$STOPPED_TIMER" ] || write_record "$instance" "$expected"
    else
        start_stopped_timer
        [ -n "$STOPPED_TIMER" ] || remove_record "$instance"
        FAILED=1
        echo "site-install: the files are in place, but $unit does not stay up: see journalctl -u $unit" >&2
    fi
}

apply_unit() {
    local instance="$1" unit="$2" expected="$3" timer="${4:-}"
    if record_holds "$instance" "$expected"; then
        settle_unit "$instance" "$unit" start "$expected"
    else
        restart_unit "$instance" "$unit" restart "$expected" "$timer"
    fi
    STOPPED_TIMER="$timer"
    start_stopped_timer
}

apply_other_listener() {
    local instance="$1"
    local unit="ostyr-site-collector@$1.service" timer="ostyr-site-collector-health@$1.timer" expected="$WORK/$1$RECORD_SUFFIX"
    local state
    instance_digests "$instance" >"$expected"
    if ! record_holds "$instance" "$expected"; then
        state="$(unit_property "$unit" ActiveState)"
        case "$state" in
            active | activating)
                restart_unit "$instance" "$unit" try-restart "$expected" "$timer"
                ! record_holds "$instance" "$expected" || echo "restarted: $unit (it shares the program)"
                ;;
            *)
                start_marked_timer "$instance" "$timer"
                [ -n "$STOPPED_TIMER" ] || remove_record "$instance"
                echo "$unit: not running, left as it is"
                ;;
        esac
    fi
}

apply_listeners() {
    local instance
    instance_digests "$INSTANCE" >"$WORK/$INSTANCE$RECORD_SUFFIX"
    apply_unit "$INSTANCE" "ostyr-site-collector@$INSTANCE.service" "$WORK/$INSTANCE$RECORD_SUFFIX" "ostyr-site-collector-health@$INSTANCE.timer"
    for instance in "${KNOWN_INSTANCES[@]}"; do
        if [ "$instance" != "$INSTANCE" ] && [ -f "$DEST$CONFIG_DIR/$instance.yaml" ]; then
            apply_other_listener "$instance"
        fi
    done
}

opencanary_record() {
    {
        cat "$WORK/candidate.json"
        printf '%s\n%s\n%s:%s\n' "$OPENCANARY_IMAGE" "$ADDRESS" "$ACCOUNT_UID" "$ACCOUNT_GID"
        printf 'port tcp 1\n' >"$WORK/dummy-ports"
        render_opencanary_unit "$WORK/dummy-ports"
    } | sha256sum | cut -d' ' -f1
}

check_opencanary_installed_files() {
    local name
    for name in "$OPENCANARY_CONF" "$OPENCANARY_ADDRESS_FILE" "$OPENCANARY_RECORD_FILE"; do
        if exists_or_link "$DEST$CONFIG_DIR/$name"; then
            { [ -f "$DEST$CONFIG_DIR/$name" ] && [ ! -L "$DEST$CONFIG_DIR/$name" ]; } || fail "$CONFIG_DIR/$name is not a regular file"
        fi
    done
    if [ -f "$DEST$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE" ]; then
        [ "$(cat "$DEST$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE")" = "$ADDRESS" ] ||
            fail "$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE names another address than --address $ADDRESS: remove $CONFIG_DIR/$OPENCANARY_ADDRESS_FILE deliberately to change it"
    fi
}

install_opencanary() {
    local unit="$DEST$UNIT_DIR/$OPENCANARY_UNIT"
    local conf="$DEST$CONFIG_DIR/$OPENCANARY_CONF"
    local digest
    read_opencanary_config
    check_opencanary_installed_files
    ensure_account
    check_instance_directory
    digest="$(opencanary_record)"
    printf '%s\n' "$digest" >"$WORK/record"
    if record_holds "$INSTANCE" "$WORK/record" && [ -f "$unit" ] && [ -f "$conf" ]; then
        cp "$unit" "$WORK/render/$OPENCANARY_UNIT"
        if service_managed && ! "$SYSTEMCTL" is-active --quiet "$OPENCANARY_UNIT"; then
            check_opencanary_daemon
            ensure_opencanary_image
        fi
    else
        check_opencanary_daemon
        ensure_opencanary_image
        validate_opencanary_config
        render_opencanary_unit "$WORK/ports" >"$WORK/render/$OPENCANARY_UNIT"
        refuse_busy_opencanary_ports
        refuse_overlapping_opencanary_network
        [ -d "$DEST$BIN_DIR" ] || install -d -o root -g root -m 0755 "$DEST$BIN_DIR"
        [ -d "$DEST$UNIT_DIR" ] || install -d -o root -g root -m 0755 "$DEST$UNIT_DIR"
        [ -d "$DEST$CONFIG_DIR" ] || install -d -o root -g root -m 0755 "$DEST$CONFIG_DIR"
        [ -d "$DEST$STATE_ROOT" ] || install -d -o root -g root -m 0755 "$DEST$STATE_ROOT"
        [ -d "$DEST$STATE_ROOT/$INSTANCE" ] || install -d -o root -g root -m 0755 "$DEST$STATE_ROOT/$INSTANCE"
        [ -d "$DEST$STATE_ROOT/$INSTANCE/log" ] || install -d -o "$ACCOUNT_UID" -g "$ACCOUNT_GID" -m 0755 "$DEST$STATE_ROOT/$INSTANCE/log"
        printf '%s\n' "$ADDRESS" >"$WORK/address"
        remove_record "$INSTANCE"
        place_file "$WORK/opencanary.conf" "$conf" 644
        place_file "$WORK/address" "$DEST$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE" 644
        place_file "$WORK/render/$OPENCANARY_UNIT" "$unit" 644
    fi
    stat -c '%n %u:%g %a' "$DEST$CONFIG_DIR" "$conf" "$DEST$CONFIG_DIR/$OPENCANARY_ADDRESS_FILE" "$unit"
    if service_managed; then
        "$SYSTEMCTL" daemon-reload
        check_loaded_opencanary_unit
        "$SYSTEMCTL" enable "$OPENCANARY_UNIT"
        apply_unit "$INSTANCE" "$OPENCANARY_UNIT" "$WORK/record"
    fi
}

install_canary() {
    local binary="$DEST$BIN_DIR/$CANARY_BINARY" settings="$DEST$CONFIG_DIR/$INSTANCE.yaml" unit="$DEST$UNIT_DIR/$CANARY_UNIT"
    place_file "$WORK/stage$BIN_DIR/$CANARY_BINARY" "$binary" 755
    place_file "$WORK/settings.yaml" "$settings" 640 "$ACCOUNT_GID"
    place_file "$WORK/render/$CANARY_UNIT" "$unit" 644
    stat -c '%n %u:%g %a' "$DEST$CONFIG_DIR" "$settings" "$binary" "$unit"
    if service_managed; then
        "$SYSTEMCTL" daemon-reload
        check_loaded_canary_unit
        "$SYSTEMCTL" enable "$CANARY_UNIT"
        instance_digests "$INSTANCE" >"$WORK/$INSTANCE$RECORD_SUFFIX"
        apply_unit "$INSTANCE" "$CANARY_UNIT" "$WORK/$INSTANCE$RECORD_SUFFIX"
    fi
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
ADDRESS=""
CONFIG_ARG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --kind) [ $# -ge 2 ] || fail "$USAGE"; KIND="$2"; shift 2 ;;
        --listen) [ $# -ge 2 ] || fail "$USAGE"; LISTEN="$2"; shift 2 ;;
        --source) [ $# -ge 2 ] || fail "$USAGE"; SOURCES+=("$2"); shift 2 ;;
        --any) ANY=1; shift ;;
        --lease-file) [ $# -ge 2 ] || fail "$USAGE"; LEASE_FILES+=("$2"); shift 2 ;;
        --address) [ $# -ge 2 ] || fail "$USAGE"; ADDRESS="$2"; shift 2 ;;
        --config) [ $# -ge 2 ] || fail "$USAGE"; CONFIG_ARG="$2"; shift 2 ;;
        --port) fail "--port is refused: --listen holds the port of a listener, and the ports of the canary are in the --config file of the kind opencanary" ;;
        --tenant) fail "--tenant is refused: the tenant is the one of $AGENT_CONFIG" ;;
        *) fail "$USAGE" ;;
    esac
done
instance_of_kind "$KIND"
LEAVES=("${STATE_LEAVES[@]}")
[ "$KIND" = opencanary ] || [ -z "$ADDRESS$CONFIG_ARG" ] || fail "--address and --config are for the kind opencanary only"
if [ "$KIND" = kea ]; then
    LEAVES=("${KEA_STATE_LEAVES[@]}")
    check_kea_arguments
elif [ "$KIND" = opencanary ]; then
    LEAVES=(log)
    check_opencanary_arguments
elif [ "$KIND" = canary ]; then
    LEAVES=("${CANARY_STATE_LEAVES[@]}")
    check_canary_arguments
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
STOPPED_TIMER=""
FAILED=0
trap finish EXIT
chmod 0700 "$WORK"
mkdir "$WORK/stage" "$WORK/render"
printf '%s\n' "$TIMER_MARK" >"$WORK/timer-mark"
cp -a "$SOURCE/." "$WORK/stage/"
refuse_unsafe_entries "$WORK/stage"
! grep -qvxE "$SUMS_LINE" "$WORK/stage/SHA256SUMS" || fail "SHA256SUMS holds a line that is not '<64 hex>  <path>'"
[ "$(sed -E 's/^[0-9a-f]{64}  //' "$WORK/stage/SHA256SUMS" | sort)" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the four installed files"
(cd "$WORK/stage" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"

if [ "$KIND" = opencanary ]; then
    : >"$WORK/settings.yaml"
elif [ "$KIND" = kea ]; then
    render_kea_settings >"$WORK/settings.yaml"
    render_kea_unit >"$WORK/render/$KEA_UNIT"
elif [ "$KIND" = canary ]; then
    read_canary_address
    check_canary_log_directory
    check_canary_state_ancestors
    render_canary_settings >"$WORK/settings.yaml"
    render_canary_unit >"$WORK/render/$CANARY_UNIT"
else
    render_settings >"$WORK/settings.yaml"
    render_collector_unit >"$WORK/render/$COLLECTOR_UNIT"
    render_health_unit >"$WORK/render/$HEALTH_UNIT"
    render_health_timer >"$WORK/render/$HEALTH_TIMER"
fi
check_destinations
if [ "$KIND" = opencanary ]; then
    install_opencanary
    exit "$FAILED"
fi
ensure_account
check_instance_directory
for_each_record forget_changed_files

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
        instance_digests "$INSTANCE" >"$WORK/$INSTANCE$RECORD_SUFFIX"
        apply_unit "$INSTANCE" "$KEA_UNIT" "$WORK/$INSTANCE$RECORD_SUFFIX"
    fi
elif [ "$KIND" = canary ]; then
    install_canary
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
        apply_listeners
    fi
fi
exit "$FAILED"
