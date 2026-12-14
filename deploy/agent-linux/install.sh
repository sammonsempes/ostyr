#!/bin/bash -p
# Usage: deploy/agent-linux/install.sh [--restart-running] <stage dir> [<bundle dir> <bundle sha256>]      (as root, on the endpoint; the stage is the output of build.sh)
# SHA256SUMS must name exactly the three installed files, one line each (checked on the copy before sha256sum -c, which ignores lines it cannot read).
# The stage must be owned by root and writable by root only at every level, itself and every ancestor included; it is refused by name otherwise.
# It is first copied into a fresh root-owned 0700 directory; the copy is checked (entry types, owners, modes, links, sizes, SHA256SUMS) and the
# installation reads only the copy. Files are written beside their name and moved over it, root:root 0644 or 0755, then the owner and mode of every
# path the agent checks is printed. The interpreter is /bin/bash -p and PATH is fixed first (no BASH_ENV, imported function or caller PATH reaches it). AGENT_INSTALL_ROOT (default empty) prefixes every destination, for the static test only.
# With a bundle (T1054, backlog/V0.md) the bundle is checked like the stage and copied to its own root 0700 directory: exactly agent.crt agent.key
# platform-ca.pem enrol.yaml, the manifest digest recomputed on the copy, enrol.yaml by regexes, certificate and key cross-checked with openssl. Only when
# stage and bundle are valid is anything written: the settings, the credentials, /var/lib/ostyr-agent and the ostyr-agent-linux.service unit, and the
# service is started; a running refuse-stop agent keeps its old binary unless --restart-running (first argument) kills it for systemd to restart. Without a bundle only the binary and the kernel object are installed (the lab profile does that).
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 022

fail() {
    echo "agent-linux-install: $1" >&2
    exit 1
}

readonly USAGE="usage: install.sh [--restart-running] <stage dir> [<bundle dir> <bundle sha256>] (the flag needs a bundle and comes first)"
RESTART_RUNNING=0
if [ "${1:-}" = --restart-running ]; then
    RESTART_RUNNING=1
    shift
    [ $# -eq 3 ] || fail "$USAGE"
fi
readonly RESTART_RUNNING
[ $# -eq 1 ] || [ $# -eq 3 ] || fail "$USAGE"
readonly STAGE_ARG="$1"
readonly BUNDLE_ARG="${2:-}"
readonly DIGEST_ARG="${3:-}"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly WORK_PARENT=/run
readonly MAX_ENTRY_BYTES=134217728
readonly OBJECT_DIR=/usr/lib/ostyr/ebpf
readonly BINARY=/usr/local/bin/ostyr-agent-linux
readonly SYSTEMCTL="$DEST/usr/bin/systemctl"
readonly PROC_DIR="$DEST/proc"
readonly OPENSSL=/usr/bin/openssl
readonly UNIT_NAME=ostyr-agent-linux.service
readonly LAB_UNIT_NAME=ostyr-linux-agent.service
readonly CONFIG_DIR=/etc/ostyr
readonly STATE_DIR=/var/lib/ostyr-agent
readonly UNIT_DIR=/etc/systemd/system
readonly OTHER_UNIT_DIRS=(/etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system
    /etc/systemd/system.control /run/systemd/system.control /run/systemd/transient
    /etc/systemd/system.attached /run/systemd/system.attached /run/systemd/generator /run/systemd/generator.early /run/systemd/generator.late)
readonly MAX_ENROL_BYTES=1024
readonly MAX_DNS_BYTES=253
readonly MAX_OCTET=255
readonly MAX_PORT=65535
readonly START_WAIT_SECONDS=3
readonly RESTART_WAIT_ATTEMPTS=20
readonly RESTART_POLL_SECONDS=1
readonly OLD_BINARY_LINE="ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop"
readonly BUNDLE_EXPECTED='agent.crt agent.key platform-ca.pem enrol.yaml, plus an optional command-keys.yaml'
readonly BUNDLE_REQUIRED='agent.crt agent.key platform-ca.pem enrol.yaml'
readonly KEYS_NAME=command-keys.yaml
readonly KEYS_MARKER_NAME=command-keys.issued
readonly MAX_KEYS_BYTES=512
readonly KEYS_LINE_COUNT=7
readonly KEYS_ALLOWED_BYTES='a-z0-9_ :,\n[]-'
readonly KEYS_PUBLIC_KEY_LINE='    public_key: [0-9a-f]{64}'
readonly MARKER_RE='^[0-9a-f]{64}$'
HAS_KEYS=0
readonly SUMS_LINE='[0-9a-f]{64}  usr/[A-Za-z0-9._/-]+'
readonly EXPECTED_SUMS='usr/lib/ostyr/ebpf/LICENSE-exec.o
usr/lib/ostyr/ebpf/exec.o
usr/local/bin/ostyr-agent-linux'
readonly IPV4_PORT_RE='^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}):([1-9][0-9]{0,4})$'
readonly DNS_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
readonly NUMERIC_TAIL_RE='(^|\.)[0-9]+$'
readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly ENROL_KEYS=(server server_name tenant agent_id)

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

check_bundle_keys() {
    local file="$1"
    local i
    local -a lines
    local -a fixed=('keys:' '  - id: routine-1' '    class: routine')
    [ "$(stat -c %s "$file")" -le "$MAX_KEYS_BYTES" ] || fail "$KEYS_NAME is larger than $MAX_KEYS_BYTES bytes"
    [ "$(tr -d "$KEYS_ALLOWED_BYTES" <"$file" | wc -c)" -eq 0 ] || fail "$KEYS_NAME holds a byte outside the allowed set"
    [ "$(wc -l <"$file")" -eq "$KEYS_LINE_COUNT" ] && [ "$(tail -c 1 "$file" | wc -l)" -eq 1 ] || fail "$KEYS_NAME is not exactly $KEYS_LINE_COUNT LF-terminated lines"
    mapfile -t lines <"$file"
    for i in 0 1 2; do
        [ "${lines[i]}" = "${fixed[i]}" ] || fail "$KEYS_NAME line $((i + 1)) is not '${fixed[i]}'"
    done
    [[ ${lines[3]} =~ ^$KEYS_PUBLIC_KEY_LINE$ ]] || fail "$KEYS_NAME line 4 is not a 64 hex digit public_key"
    [[ ${lines[4]} =~ ^'    not_before: '([1-9][0-9]{0,18})$ ]] || fail "$KEYS_NAME line 5 is not a not_before"
    KEYS_NOT_BEFORE="${BASH_REMATCH[1]}"
    [[ ${lines[5]} =~ ^'    not_after: '([1-9][0-9]{0,18})$ ]] || fail "$KEYS_NAME line 6 is not a not_after"
    KEYS_NOT_AFTER="${BASH_REMATCH[1]}"
    [ "${lines[6]}" = '    actions: [ping, collect_status]' ] || fail "$KEYS_NAME line 7 is not the scope [ping, collect_status]"
    number_is_below "$KEYS_NOT_BEFORE" "$KEYS_NOT_AFTER" || fail "$KEYS_NAME not_before is not before not_after"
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
    cat <<'UNIT'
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
ExecStartPre=/usr/bin/install -d -m 0700 /var/lib/ostyr-agent/source/shell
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

render_linux_yaml() {
    cat <<YAML
agent_file: /etc/ostyr/agent.yaml
export_path: $STATE_DIR/tetragon-absent/tetragon.log
cursor_file: $STATE_DIR/source/cursor
audit_file: $STATE_DIR/linux-audit.log
exec_probe:
  enabled: true
sensor:
  window_seconds: 240
  interval_seconds: 30
  max_restarts_per_hour: 0
YAML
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

check_destinations() {
    local directory unit_directory
    for directory in "$DEST/etc" "$DEST/var/lib"; do
        if [ -d "$directory" ]; then refuse_unsafe_ancestors "$directory"; fi
    done
    check_config_dir "$DEST$CONFIG_DIR"
    check_root_dir "$DEST$STATE_DIR" 700
    check_root_dir "$DEST$STATE_DIR/source" 700
    check_root_dir "$DEST$STATE_DIR/source/shell" 700
    if [ -e "$DEST$CONFIG_DIR/shell.yaml" ] || [ -L "$DEST$CONFIG_DIR/shell.yaml" ]; then
        fail "a shell.yaml from an earlier install is present: remove it or keep it deliberately"
    fi
    check_keys_file "$DEST$CONFIG_DIR/$KEYS_NAME"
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

stop_if_allowed() {
    local refuse_manual_stop
    refuse_manual_stop="$(unit_property RefuseManualStop)" || fail "RefuseManualStop unknown"
    case "$refuse_manual_stop" in
        yes) RUNNING_OLD=1 ;;
        no) "$SYSTEMCTL" stop "$UNIT_NAME" || fail "systemctl stop $UNIT_NAME failed" ;;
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
    "$SYSTEMCTL" kill --kill-whom=main --signal=SIGTERM "$UNIT_NAME" || fail "systemctl kill $UNIT_NAME failed"
    while [ "$replaced" -eq 0 ] && [ "$attempt" -lt "$RESTART_WAIT_ATTEMPTS" ]; do
        sleep "$RESTART_POLL_SECONDS"
        attempt=$((attempt + 1))
        if agent_is_replaced "$old_pid" "$old_restarts"; then replaced=1; fi
    done
    [ "$replaced" -eq 1 ] || fail "$UNIT_NAME did not come back with the new binary, see journalctl -u ostyr-agent-linux"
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
        mv -fT "$temporary" "$target"
    fi
}

keys_may_be_replaced() {
    local keys="$1" marker="$2"
    local installed_digest
    installed_digest="$(sha256sum <"$keys" | cut -d' ' -f1)"
    [ "$installed_digest" = "$(printf 'keys: []\n' | sha256sum | cut -d' ' -f1)" ] ||
        { [ -e "$marker" ] && [ "$installed_digest" = "$(head -n 1 "$marker")" ]; }
}

place_keys() {
    local keys="$DEST$CONFIG_DIR/$KEYS_NAME" marker="$DEST$CONFIG_DIR/$KEYS_MARKER_NAME"
    local present=1
    if [ ! -e "$keys" ] && [ ! -L "$keys" ]; then present=0; fi
    if [ "$present" -eq 0 ] || { [ "$HAS_KEYS" -eq 1 ] && keys_may_be_replaced "$keys" "$marker"; }; then
        place_file "$BUNDLE_COPY/render/$KEYS_NAME" "$keys" 644
        if [ "$HAS_KEYS" -eq 1 ]; then place_file "$BUNDLE_COPY/render/$KEYS_MARKER_NAME" "$marker" 644; fi
    elif ! cmp -s "$BUNDLE_COPY/render/$KEYS_NAME" "$keys"; then
        echo "agent-linux-install: warning: $(quoted "$keys") holds keys this bundle did not issue, it was kept" >&2
    fi
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ ! -L "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is a symbolic link"
[ -d "$STAGE_ARG" ] || fail "the stage $(quoted "$STAGE_ARG") is not a directory"
SOURCE="$(realpath "$STAGE_ARG")"
readonly SOURCE
refuse_unsafe_ancestors "$SOURCE"
refuse_unsafe_entries "$SOURCE"

COPY="$(mktemp -d "$WORK_PARENT/ostyr-agent-install.XXXXXX")"
readonly COPY
BUNDLE_COPY=""
RUNNING_OLD=0
trap 'rm -rf "$COPY" ${BUNDLE_COPY:+"$BUNDLE_COPY"}' EXIT
chmod 0700 "$COPY"
cp -a "$SOURCE/." "$COPY/"
refuse_unsafe_entries "$COPY"
! LC_ALL=C grep -qvxE "$SUMS_LINE" "$COPY/SHA256SUMS" || fail "SHA256SUMS holds a line that is not '<64 hex>  <path>'"
[ "$(sed -E 's/^[0-9a-f]{64}  //' "$COPY/SHA256SUMS" | LC_ALL=C sort)" = "$EXPECTED_SUMS" ] || fail "SHA256SUMS does not name exactly the three installed files"
(cd "$COPY" && sha256sum -c --strict --quiet SHA256SUMS) || fail "the stage does not match its SHA256SUMS"

if [ -n "$BUNDLE_ARG" ]; then
    [ ! -L "$BUNDLE_ARG" ] || fail "the bundle $(quoted "$BUNDLE_ARG") is a symbolic link"
    [ -d "$BUNDLE_ARG" ] || fail "the bundle $(quoted "$BUNDLE_ARG") is not a directory"
    [[ $DIGEST_ARG =~ ^[0-9a-f]{64}$ ]] || fail "the bundle digest is not 64 lowercase hex digits"
    BUNDLE_SOURCE="$(realpath "$BUNDLE_ARG")"
    readonly BUNDLE_SOURCE
    refuse_unsafe_ancestors "$BUNDLE_SOURCE"
    refuse_unsafe_entries "$BUNDLE_SOURCE"
    refuse_bundle_shape "$BUNDLE_SOURCE"
    BUNDLE_COPY="$(mktemp -d "$WORK_PARENT/ostyr-bundle-install.XXXXXX")"
    readonly BUNDLE_COPY
    chmod 0700 "$BUNDLE_COPY"
    cp -a "$BUNDLE_SOURCE/." "$BUNDLE_COPY/"
    refuse_unsafe_entries "$BUNDLE_COPY"
    refuse_bundle_shape "$BUNDLE_COPY"
    [ "$(manifest_digest "$BUNDLE_COPY")" = "$DIGEST_ARG" ] || fail "the bundle does not match the digest given"
    if [ "$HAS_KEYS" -eq 1 ]; then check_bundle_keys "$BUNDLE_COPY/$KEYS_NAME"; fi
    check_enrol "$BUNDLE_COPY"
    check_credentials "$BUNDLE_COPY" "$ENROL_TENANT" "$ENROL_AGENT_ID"
    check_destinations
    mkdir "$BUNDLE_COPY/render"
    render_agent_yaml >"$BUNDLE_COPY/render/agent.yaml"
    if [ "$HAS_KEYS" -eq 1 ]; then
        cat "$BUNDLE_COPY/$KEYS_NAME" >"$BUNDLE_COPY/render/$KEYS_NAME"
        sha256sum <"$BUNDLE_COPY/$KEYS_NAME" | cut -d' ' -f1 >"$BUNDLE_COPY/render/$KEYS_MARKER_NAME"
    else
        printf 'keys: []\n' >"$BUNDLE_COPY/render/$KEYS_NAME"
    fi
    render_linux_yaml >"$BUNDLE_COPY/render/linux.yaml"
    render_unit >"$BUNDLE_COPY/render/$UNIT_NAME"
    if service_managed && "$SYSTEMCTL" is-active --quiet "$UNIT_NAME"; then
        stop_if_allowed
    fi
fi

install -d -o root -g root -m 0755 "$DEST/usr/lib/ostyr"
install -d -o root -g root -m 0755 "$DEST$OBJECT_DIR"
install -o root -g root -m 0644 "$COPY/usr/lib/ostyr/ebpf/exec.o" "$DEST$OBJECT_DIR/.exec.o.new"
mv -f "$DEST$OBJECT_DIR/.exec.o.new" "$DEST$OBJECT_DIR/exec.o"
install -o root -g root -m 0644 "$COPY/usr/lib/ostyr/ebpf/LICENSE-exec.o" "$DEST$OBJECT_DIR/.LICENSE-exec.o.new"
mv -f "$DEST$OBJECT_DIR/.LICENSE-exec.o.new" "$DEST$OBJECT_DIR/LICENSE-exec.o"
[ -d "$DEST/usr/local/bin" ] || install -d -o root -g root -m 0755 "$DEST/usr/local/bin"
install -o root -g root -m 0755 "$COPY/usr/local/bin/ostyr-agent-linux" "$DEST/usr/local/bin/.ostyr-agent-linux.new"
mv -f "$DEST/usr/local/bin/.ostyr-agent-linux.new" "$DEST$BINARY"
(cd "$COPY" && sed -e "s# usr/# $DEST/usr/#" SHA256SUMS | sha256sum -c --strict --quiet) || fail "an installed file does not match the stage copy"
stat -c '%n %U:%G %a' "$DEST/usr" "$DEST/usr/lib" "$DEST/usr/lib/ostyr" "$DEST$OBJECT_DIR" "$DEST$OBJECT_DIR/exec.o" "$DEST$BINARY"

if [ -n "$BUNDLE_ARG" ]; then
    [ -d "$DEST/etc" ] || install -d -o root -g root -m 0755 "$DEST/etc"
    [ -d "$DEST$UNIT_DIR" ] || install -d -o root -g root -m 0755 "$DEST$UNIT_DIR"
    [ -d "$DEST/var/lib" ] || install -d -o root -g root -m 0755 "$DEST/var/lib"
    refuse_unsafe_ancestors "$DEST/etc"
    refuse_unsafe_ancestors "$DEST/var/lib"
    ensure_config_dir "$DEST$CONFIG_DIR"
    ensure_root_dir "$DEST$STATE_DIR" 700
    ensure_root_dir "$DEST$STATE_DIR/source" 700
    ensure_root_dir "$DEST$STATE_DIR/source/shell" 700
    place_file "$BUNDLE_COPY/agent.key" "$DEST$CONFIG_DIR/agent.key" 600
    place_file "$BUNDLE_COPY/agent.crt" "$DEST$CONFIG_DIR/agent.crt" 644
    place_file "$BUNDLE_COPY/platform-ca.pem" "$DEST$CONFIG_DIR/platform-ca.pem" 644
    place_file "$BUNDLE_COPY/render/agent.yaml" "$DEST$CONFIG_DIR/agent.yaml" 644
    place_keys
    place_file "$BUNDLE_COPY/render/linux.yaml" "$DEST$CONFIG_DIR/linux.yaml" 644
    place_file "$BUNDLE_COPY/render/$UNIT_NAME" "$DEST$UNIT_DIR/$UNIT_NAME" 644
    stat -c '%n %U:%G %a' "$DEST$CONFIG_DIR" "$DEST$CONFIG_DIR/agent.key" "$DEST$CONFIG_DIR/agent.crt" "$DEST$CONFIG_DIR/agent.yaml" \
        "$DEST$CONFIG_DIR/command-keys.yaml" "$DEST$CONFIG_DIR/linux.yaml" "$DEST$UNIT_DIR/$UNIT_NAME" "$DEST$STATE_DIR"
    if service_managed; then
        "$SYSTEMCTL" daemon-reload
        "$SYSTEMCTL" enable "$UNIT_NAME"
        "$SYSTEMCTL" start "$UNIT_NAME"
        sleep "$START_WAIT_SECONDS"
        "$SYSTEMCTL" is-active --quiet "$UNIT_NAME" || fail "ostyr-agent-linux did not start, see journalctl -u ostyr-agent-linux"
        if [ "$RUNNING_OLD" -eq 1 ] && [ "$RESTART_RUNNING" -eq 1 ]; then
            restart_running_agent
        elif [ "$RUNNING_OLD" -eq 1 ]; then
            echo "$OLD_BINARY_LINE"
        fi
    fi
fi
