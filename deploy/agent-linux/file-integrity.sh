#!/bin/bash -p
# Usage: deploy/agent-linux/file-integrity.sh <stage dir>      (as root, on the endpoint, after install.sh with a bundle; the stage is the output of file-integrity-stage.sh)
#        deploy/agent-linux/file-integrity.sh --uninstall
# R01FM2, R01FM3: installs the pinned Tetragon as the unit tetragon.service with the policies of the watched-path list, then turns the agent's `fim` section on.
# tetragon.pin and tetragon.service beside this script are part of it: the tarball is checked against that pin, not only against the SHA256SUMS of the stage.
# Everything is read once into a root-only private directory and only that copy is used. A host that cannot run it, and any other Tetragon, is refused by name
# before anything is written. The list and the section are placed only once every policy is read back as enabled; else the previous policies are put back.
# A marker written last says what runs: a run that was killed is repaired by the next one. The agent is never stopped or restarted, it reloads its settings.
# Two flocks, in root-only 0700 directories under /run: ours, then the one of install.sh, which rewrites linux.yaml too.
# Exit 0: done; 1: refused, or the previous policies run again, or a command failed or a signal came: read the message; 3: file monitoring is OFF on this host.
# AGENT_INSTALL_ROOT (default empty) prefixes every path, tools included, for the test only.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
unset TAR_OPTIONS GZIP POSIXLY_CORRECT
umask 022

readonly USAGE="usage: file-integrity.sh <stage dir> | --uninstall"
readonly DEST="${AGENT_INSTALL_ROOT:-}"
readonly UNIT_NAME=tetragon.service
readonly UNIT_FILE="$DEST/etc/systemd/system/$UNIT_NAME"
readonly SYSTEMCTL="$DEST/usr/bin/systemctl"
readonly JOURNALCTL="$DEST/usr/bin/journalctl"
readonly FINDMNT="$DEST/usr/bin/findmnt"
readonly UMOUNT="$DEST/usr/bin/umount"
readonly SOCKETS="$DEST/usr/bin/ss"
readonly UNAME="$DEST/usr/bin/uname"
readonly DISK_FREE="$DEST/usr/bin/df"
readonly LIBRARY_DIR="$DEST/usr/local/lib/ostyr"
readonly INSTALL_DIR="$LIBRARY_DIR/tetragon"
readonly STATE_DIR="$DEST/var/lib/ostyr-agent"
readonly EXPORT_DIR="$STATE_DIR/tetragon-absent"
readonly MARKER="$STATE_DIR/file-integrity.applied"
readonly CONFIG_DIR="$DEST/etc/ostyr"
readonly POLICY_DIR="$CONFIG_DIR/tetragon-policies"
readonly AGENT_CONF="$CONFIG_DIR/linux.yaml"
readonly RUN_DIR="$DEST/run/tetragon"
readonly CGROUP_MOUNT="$RUN_DIR/cgroup2"
readonly PID_FILE="$RUN_DIR/tetragon.pid"
readonly SOCKET_DIR="$DEST/run/ostyr-tetragon"
readonly LOCK_DIR="$DEST/run/ostyr-file-integrity"
readonly AGENT_LOCK_DIR="$DEST/run/ostyr-agent-install"
readonly AGENT_UNIT=ostyr-agent-linux.service
readonly AGENT_AUDIT="$STATE_DIR/linux-audit.log"
readonly TABLE_NAME=fim-roles.yaml
readonly TABLE_FILE="$CONFIG_DIR/$TABLE_NAME"
readonly PLANTED_FILE="$CONFIG_DIR/fim-planted.tsv"
readonly FIM_SECTION=$'fim:\n  table: /etc/ostyr/fim-roles.yaml\n  role: homelab\n  planted: /etc/ostyr/fim-planted.tsv'
readonly FIM_SECTION_LINES=4
readonly POLICY_NAME_RE='^ostyr-fim[a-z]{0,2}-homelab\.yaml$'
readonly UNIT_DIRS=(/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early /etc/systemd/system
    /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system /usr/lib/systemd/system
    /lib/systemd/system /run/systemd/generator.late)
readonly FOREIGN_PATHS=(/etc/tetragon /usr/lib/tetragon /usr/local/lib/tetragon /usr/local/bin/tetragon)
# The SHA-256 of every unit an earlier version of this script installed: a change of tetragon.service adds the old one here, or the upgrade refuses it as foreign.
readonly PREVIOUS_UNIT_DIGESTS=(00cc8bfa45c5b02e35ce6697255a3f688dee86cf6ea8004b8889dc2f81938b32)
readonly MIN_KERNEL_MAJOR=6
readonly MIN_KERNEL_MINOR=8
readonly MIN_FREE_KIB=1048576
readonly MAX_PIN_BYTES=1024
readonly MAX_SUMS_BYTES=8192
readonly MAX_TABLE_BYTES=65536
readonly MAX_POLICY_BYTES=65536
readonly MAX_POLICIES=24
readonly MAX_SETTINGS_BYTES=1048576
readonly MAX_NAMED_FILES=20
readonly MAX_UNIT_BYTES=8192
readonly MAX_PID_BYTES=32
readonly MAX_MEMBERS=1000
readonly MAX_UNPACKED_BLOCKS=1048576
readonly READY_SECONDS=180
readonly POLL_SECONDS=2
readonly ANSWER_SECONDS=10
readonly RELOAD_SECONDS=60
readonly OFF_STATUS=3
readonly MAX_UNMOUNTS=5
readonly LOG_LINES=20
readonly LOG_LINE_BYTES=300
readonly RESTART_WINDOW_SECONDS=40
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
work_dir=""
config_work=""
unproven=0

fail() {
    echo "file-integrity: $1" >&2
    exit 1
}

quoted() {
    printf '%q' "$1"
}

is_present() {
    [ -e "$1" ] || [ -L "$1" ]
}

# The flag goes last: a run ended between the two renames comes back here through cleanup and finishes them.
restore_policies() {
    if is_present "$config_work/old"; then
        if is_present "$POLICY_DIR"; then mv -T "$POLICY_DIR" "$config_work/refused"; fi
        mv -T "$config_work/old" "$POLICY_DIR"
    fi
    unproven=0
}

# A second signal must not end this between the two renames of restore_policies: the next run removes the only copy of the old policies.
cleanup() {
    trap '' TERM INT HUP
    if [ "$unproven" -eq 1 ]; then restore_policies; fi
    if [ -n "$config_work" ]; then rm -rf --one-file-system -- "$config_work"; fi
    if [ -n "$work_dir" ]; then rm -rf --one-file-system -- "$work_dir"; fi
}

digest_of() {
    local sum
    sum="$(sha256sum <"$1")"
    printf '%s' "${sum%% *}"
}

refuse_unsafe_ancestors() {
    local directory="$1" owner mode
    while :; do
        [ ! -L "$directory" ] || fail "$(quoted "$directory") is a symbolic link"
        [ -d "$directory" ] || fail "$(quoted "$directory") is not a directory"
        owner="$(stat -c %u "$directory")"
        mode="$(stat -c %a "$directory")"
        [ "$owner" -eq 0 ] || fail "$(quoted "$directory") is not owned by root"
        [ $((8#$mode & 8#022)) -eq 0 ] || fail "$(quoted "$directory") is group- or other-writable (mode $mode)"
        [ "$directory" != / ] || break
        directory="$(dirname "$directory")"
    done
}

check_root_file() {
    { [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c '%u %h' "$1")" = "0 1" ] && [ $((8#$(stat -c %a "$1") & 8#022)) -eq 0 ] && [ "$(stat -c %s "$1")" -le "$2" ]; } ||
        fail "$(quoted "$1") is not a regular root-owned file of at most $2 bytes with one link, closed to group and other writes"
}

check_directory() {
    { [ ! -L "$1" ] && [ -d "$1" ] && [ "$(stat -c '%u %a' "$1")" = "0 $2" ]; } || fail "$(quoted "$1") is not a root 0$2 directory: another user may have made it, look at it and remove it"
}

# take_lock <directory> <script that uses it>
take_lock() {
    local file="$1/lock" descriptor
    [ ! -L "$1" ] || fail "$(quoted "$1") is a symbolic link"
    [ -e "$1" ] || mkdir -m 0700 -- "$1" || [ -d "$1" ] || fail "cannot create $(quoted "$1")"
    check_directory "$1" 700
    [ ! -L "$file" ] || fail "$(quoted "$file") is a symbolic link"
    [ -e "$file" ] || (umask 077 && : >>"$file") || fail "cannot create $(quoted "$file")"
    { [ -f "$file" ] && [ "$(stat -c '%u %h %a' "$file")" = '0 1 600' ]; } || fail "$(quoted "$file") is not a regular root 0600 file with one link"
    exec {descriptor}>>"$file"
    /usr/bin/flock -n "$descriptor" || fail "another $2 is running: run the same command again later"
}

unit_is_ours() {
    local digest known
    { [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c %u "$1")" -eq 0 ]; } || return 1
    digest="$(digest_of "$1")"
    for known in "$(digest_of "$SCRIPT_DIR/$UNIT_NAME")" "${PREVIOUS_UNIT_DIGESTS[@]}"; do
        if [ "$digest" = "$known" ]; then return 0; fi
    done
    return 1
}

property() {
    "$SYSTEMCTL" show -P "$1" "$UNIT_NAME"
}

refuse_foreign_unit() {
    local directory path
    for directory in "${UNIT_DIRS[@]}"; do
        path="$DEST$directory/$UNIT_NAME"
        ! is_present "$path.d" || fail "$directory/$UNIT_NAME.d changes the unit: remove it first"
        if is_present "$path" && ! { [ "$path" = "$UNIT_FILE" ] && unit_is_ours "$path"; }; then
            fail "$directory/$UNIT_NAME is not the unit of this script: another Tetragon is installed, nothing was changed"
        fi
    done
}

# What a killed run leaves under a directory, by the exact name mktemp gave it: leftovers <directory> <type> <name> <random characters> [find action...]
leftovers() {
    if [ -d "$1" ]; then find "$1" -mindepth 1 -maxdepth 1 -regextype posix-extended -type "$2" -regex ".*/\\.${3//./\\.}\\.[A-Za-z0-9]{$4}" "${@:5}"; fi
}

every_leftover() {
    leftovers "$LIBRARY_DIR" d file-integrity 8 "$@"
    leftovers "$(dirname "$UNIT_FILE")" f "$UNIT_NAME" 6 "$@"
    leftovers "$STATE_DIR" f file-integrity.applied 6 "$@"
    leftovers "$CONFIG_DIR" d file-integrity 8 "$@"
}

# Every Tetragon, whatever its unit is called, writes its pid here and refuses to start while that pid lives.
refuse_other_daemon() {
    local pid main
    is_present "$PID_FILE" || return 0
    if [ -f "$PID_FILE" ] && pid="$(head -c "$MAX_PID_BYTES" "$PID_FILE")" && [[ $pid =~ ^[1-9][0-9]{0,9}$ ]]; then
        main="$(property MainPID)"
        if [ "$pid" != "$main" ]; then
            [ ! -d "$DEST/proc/$pid" ] || fail "/run/tetragon/tetragon.pid names the live process $pid, which is not $UNIT_NAME: another Tetragon runs ($1); stop it first, or remove that file if the process is no Tetragon"
            echo "file-integrity: /run/tetragon/tetragon.pid names the process $pid, which has ended: ignored"
        fi
    else
        echo "file-integrity: /run/tetragon/tetragon.pid does not hold a pid: ignored"
    fi
}

refuse_unfit_host() {
    local release lockdown path free
    [ "$("$UNAME" -m)" = x86_64 ] || fail "this processor is not x86_64: the pinned Tetragon does not run here"
    release="$("$UNAME" -r)"
    [[ $release =~ ^([0-9]{1,4})\.([0-9]{1,4})([^0-9].*)?$ ]] || fail "the kernel version cannot be read"
    { [ "${BASH_REMATCH[1]}" -gt "$MIN_KERNEL_MAJOR" ] || { [ "${BASH_REMATCH[1]}" -eq "$MIN_KERNEL_MAJOR" ] && [ "${BASH_REMATCH[2]}" -ge "$MIN_KERNEL_MINOR" ]; }; } ||
        fail "the kernel ${BASH_REMATCH[1]}.${BASH_REMATCH[2]} is older than $MIN_KERNEL_MAJOR.$MIN_KERNEL_MINOR: file integrity is not available on this host"
    [ -f "$DEST/sys/kernel/btf/vmlinux" ] || fail "/sys/kernel/btf/vmlinux does not exist: this kernel has no BTF"
    if [ -e "$DEST/sys/kernel/security/lockdown" ]; then
        lockdown="$(cat "$DEST/sys/kernel/security/lockdown")"
        case "$lockdown" in
            *'[confidentiality]'*) fail "the kernel lockdown is [confidentiality]: it refuses the probes of Tetragon" ;;
            *'[integrity]'*) echo "file-integrity: the kernel lockdown is [integrity] (Secure Boot): accepted" ;;
        esac
    fi
    { [ -f "$AGENT_CONF" ] && [ ! -L "$AGENT_CONF" ]; } || fail "/etc/ostyr/linux.yaml does not exist: install the agent with a bundle first"
    for path in "${FOREIGN_PATHS[@]}"; do
        ! is_present "$DEST$path" || fail "$path exists: another Tetragon is installed, nothing was changed"
    done
    for path in /usr/local /var/lib; do
        free="$("$DISK_FREE" --output=avail -k "$DEST$path" | tail -n 1)" || free=""
        { [[ $free =~ ^[0-9]+$ ]] && [ "$free" -ge "$MIN_FREE_KIB" ]; } || fail "less than 1 GiB is free under $path"
    done
}

read_pin() {
    local -a lines
    readarray -t lines <"$1"
    [ "${#lines[@]}" -eq 5 ] || fail "tetragon.pin does not hold exactly five lines"
    [[ ${lines[0]} =~ ^version\ (v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$ ]] || fail "line 1 of tetragon.pin is not a version"
    PIN_VERSION="${BASH_REMATCH[1]}"
    PIN_TARBALL="tetragon-$PIN_VERSION-amd64.tar.gz"
    [ "${lines[1]}" = "url https://github.com/cilium/tetragon/releases/download/$PIN_VERSION/$PIN_TARBALL" ] || fail "line 2 of tetragon.pin is not the release URL of $PIN_VERSION"
    [[ ${lines[2]} =~ ^sha256\ ([0-9a-f]{64})$ ]] || fail "line 3 of tetragon.pin is not a SHA-256"
    PIN_SHA256="${BASH_REMATCH[1]}"
    [[ ${lines[3]} =~ ^bytes\ ([1-9][0-9]{0,9})$ ]] || fail "line 4 of tetragon.pin is not a size"
    PIN_BYTES="${BASH_REMATCH[1]}"
    [[ ${lines[4]} =~ ^objects\ ([1-9][0-9]{0,3})$ ]] || fail "line 5 of tetragon.pin is not a number of objects"
    PIN_OBJECTS="${BASH_REMATCH[1]}"
}

make_work_dir() {
    refuse_unsafe_ancestors "$DEST/usr/local/lib"
    [ -e "$LIBRARY_DIR" ] || [ -L "$LIBRARY_DIR" ] || mkdir -m 0755 -- "$LIBRARY_DIR"
    refuse_unsafe_ancestors "$LIBRARY_DIR"
    every_leftover -exec rm -rf --one-file-system -- {} +
    work_dir="$(mktemp -d "$LIBRARY_DIR/.file-integrity.XXXXXXXX")"
    make_config_work
}

# What replaces a file of /etc/ostyr is prepared beside it, so that it takes its place by a rename.
make_config_work() {
    config_work="$(mktemp -d "$CONFIG_DIR/.file-integrity.XXXXXXXX")"
}

copy_stage() {
    local tarball="$1/$PIN_TARBALL" name
    { [ ! -L "$tarball" ] && [ -f "$tarball" ] && [ "$(stat -c %s "$tarball")" -eq "$PIN_BYTES" ]; } || fail "the stage does not hold $PIN_TARBALL, a regular file of $PIN_BYTES bytes"
    check_root_file "$1/SHA256SUMS" "$MAX_SUMS_BYTES"
    check_root_file "$tarball" "$PIN_BYTES"
    check_root_file "$1/$TABLE_NAME" "$MAX_TABLE_BYTES"
    find "$1/policies" -mindepth 1 -maxdepth 1 -printf '%f\n' | head -n "$((MAX_POLICIES + 1))" | sort >"$work_dir/names" || fail "the policies of the stage cannot be listed"
    { [ -s "$work_dir/names" ] && [ "$(wc -l <"$work_dir/names")" -le "$MAX_POLICIES" ]; } || fail "the stage does not hold 1 to $MAX_POLICIES policies"
    ! grep -Evq "$POLICY_NAME_RE" "$work_dir/names" || fail "the stage holds something other than policies of the role homelab"
    head -c "$((PIN_BYTES + 1))" "$tarball" >"$work_dir/tarball"
    cat "$1/SHA256SUMS" >"$work_dir/sums"
    cat "$1/$TABLE_NAME" >"$config_work/$TABLE_NAME"
    mkdir -m 0755 "$config_work/policies"
    while read -r name; do
        check_root_file "$1/policies/$name" "$MAX_POLICY_BYTES"
        cat "$1/policies/$name" >"$config_work/policies/$name"
    done <"$work_dir/names"
    printf '%s  %s\n' "$PIN_SHA256" "$PIN_TARBALL" | cmp -s - <(head -n 1 "$work_dir/sums") || fail "the SHA256SUMS of the stage does not name the pinned tarball: make the stage again"
    (cd "$config_work" && sha256sum "$TABLE_NAME" policies/*.yaml) | cmp -s - <(tail -n +2 "$work_dir/sums") || fail "the watched-path list or a policy does not match the SHA256SUMS of the stage: make the stage again"
    [ "$(digest_of "$work_dir/tarball")" = "$PIN_SHA256" ] || fail "the tarball does not have the SHA-256 of tetragon.pin"
    : >"$config_work/fim-planted.tsv"
    chmod 0600 "$config_work/fim-planted.tsv"
}

# One line per entry under a tree, itself included: type, owner, group, mode, links of a file, name, then the digest of each file.
tree_state() {
    (cd "$1" && find . -type f -printf 'f %U %G %m %n %P\n' -o -printf '%y %U %G %m - %P\n' | sort && find . -type f -print0 | sort -z | xargs -0 -r sha256sum --)
}

unpack() {
    local prefix="tetragon-$PIN_VERSION-amd64/usr/local" listing="$work_dir/listing" new="$work_dir/new" count
    timeout 120 tar -tzf "$work_dir/tarball" 2>/dev/null | head -n "$((MAX_MEMBERS + 1))" >"$listing" || fail "the tarball cannot be listed (is the disk full?), nothing was changed"
    [ "$(wc -l <"$listing")" -le "$MAX_MEMBERS" ] || fail "the tarball holds more than $MAX_MEMBERS members"
    ! grep -Evq '^[A-Za-z0-9._/-]+$' "$listing" || fail "the tarball holds a member with an unexpected name"
    ! grep -Eq '^/|(^|/)\.\.(/|$)' "$listing" || fail "the tarball holds a member that leaves its directory"
    grep -Ex "$prefix/(bin/(tetragon|tetra)|lib/tetragon/bpf/[^/]+)" "$listing" >"$work_dir/members" || fail "the tarball does not hold Tetragon"
    ! grep -Evq '/bin/(tetragon|tetra)$|/[A-Za-z0-9_][A-Za-z0-9_.-]*\.o$' "$work_dir/members" || fail "the tarball holds something other than objects in bpf"
    count="$(sort -u "$work_dir/members" | wc -l)"
    { [ "$count" -eq "$((PIN_OBJECTS + 2))" ] && [ "$(wc -l <"$work_dir/members")" -eq "$count" ]; } || fail "the tarball does not hold exactly tetragon, tetra and $PIN_OBJECTS objects, once each"
    mkdir -m 0700 "$work_dir/raw" "$new" "$new/bpf"
    (ulimit -f "$MAX_UNPACKED_BLOCKS" && tar -xzf "$work_dir/tarball" -C "$work_dir/raw" --no-same-owner --no-same-permissions --no-recursion --no-wildcards --verbatim-files-from --files-from "$work_dir/members") ||
        fail "the tarball cannot be unpacked (is the disk full?), nothing was changed"
    [ -z "$(find "$work_dir/raw" ! -type d ! -type f -print -quit)" ] || fail "the tarball holds a member that is not a regular file"
    [ -z "$(find "$work_dir/raw" -type f -links +1 -print -quit)" ] || fail "the tarball holds a member with more than one link"
    find "$work_dir/raw" -type f -printf '%P\n' | sort | cmp -s - <(sort "$work_dir/members") || fail "what was unpacked is not the list of the wanted members"
    mv -T "$work_dir/raw/$prefix/bin/tetragon" "$new/tetragon"
    mv -T "$work_dir/raw/$prefix/bin/tetra" "$new/tetra"
    find "$work_dir/raw/$prefix/lib/tetragon/bpf" -type f -exec mv -t "$new/bpf" -- {} +
    chown -R 0:0 "$new"
    chmod 0755 "$new" "$new/bpf" "$new/tetragon" "$new/tetra"
    find "$new/bpf" -type f -exec chmod 0644 -- {} +
}

place_unit() {
    local temporary
    temporary="$(mktemp "$(dirname "$UNIT_FILE")/.$UNIT_NAME.XXXXXX")"
    if ! { cat "$work_dir/unit" >"$temporary" && chmod 0644 "$temporary" && chown 0:0 "$temporary" && mv -fT "$temporary" "$UNIT_FILE"; }; then
        rm -f -- "$temporary"
        fail "cannot write $UNIT_FILE"
    fi
}

tetra_says() {
    timeout "$ANSWER_SECONDS" "$INSTALL_DIR/tetra" --server-address "unix://$SOCKET_DIR/tetragon.sock" "$@" 2>/dev/null
}

daemon_answers() {
    local answer
    answer="$(tetra_says status)" && [ "$answer" = "Health Status: running" ]
}

# One line "<name> <state>" for each policy of the daemon, sorted. A table with other columns is a failure, never an empty list.
loaded_policies() {
    local listing
    listing="$(tetra_says tracingpolicy list)" && awk 'NR == 1 && ($2 != "NAME" || $4 != "STATE") { exit 1 } NR > 1 { print $2, $4 }' <<<"$listing" | sort
}

# The policies of a directory as loaded_policies prints them once they all run: the names of its files, never a number.
expected_policies() {
    find "$POLICY_DIR" -mindepth 1 -maxdepth 1 -name '*.yaml' -printf '%f\n' | sed 's/\.yaml$/ enabled/' | sort
}

last_log_lines() {
    echo "file-integrity: the last $LOG_LINES log lines of $UNIT_NAME:"
    { "$JOURNALCTL" -u "$UNIT_NAME" -n "$LOG_LINES" -o cat --no-pager 2>&1 || true; } | tr -c '[:print:]\n' '?' | tail -n "$LOG_LINES" | cut -c "1-$LOG_LINE_BYTES"
}

# Stopped first, said after: a reader that has gone ends this script at its first line of output.
stop_and_fail() {
    local stopped=1
    rm -f -- "$MARKER"
    "$SYSTEMCTL" disable --now --quiet "$UNIT_NAME" || stopped=0
    last_log_lines >&2
    if [ "$stopped" -eq 1 ]; then
        echo "file-integrity: $1: it was stopped and disabled, file monitoring is OFF on this host" >&2
    else
        echo "file-integrity: $1; it could not be stopped and disabled, do it by hand: file monitoring is OFF on this host" >&2
    fi
    exit "$OFF_STATUS"
}

# Status 1: the daemon or a policy does not come up (PROBLEM says which). With a policy that does not load the daemon ends and starts in a loop, so a listing that shows an error is kept. A daemon that is not ours alone, or that listens, is stopped at once.
read_back() {
    local deadline=$((SECONDS + READY_SECONDS)) ready=0 pid="" sockets expected current loaded="" missing
    expected="$(expected_policies)"
    PROBLEM="Tetragon does not answer after $READY_SECONDS s"
    while [ "$ready" -eq 0 ] && [ "$SECONDS" -lt "$deadline" ]; do
        pid="$(property MainPID)"
        if current="$(loaded_policies)"; then
            case "$loaded" in *error*) ;; *) loaded="$current" ;; esac
            if [ "$(property ActiveState)" = active ] && [[ $pid =~ ^[1-9][0-9]*$ ]] && daemon_answers && [ "$(property MainPID)" = "$pid" ]; then
                if [ "$current" = "$expected" ]; then ready=1; else PROBLEM="the policies are not the expected ones after $READY_SECONDS s"; fi
            fi
        fi
        [ "$ready" -eq 1 ] || sleep "$POLL_SECONDS"
    done
    if [ "$ready" -eq 0 ]; then
        missing="$(comm -3 <(printf '%s\n' "$expected") <(printf '%s\n' "$loaded") | tr -d '\t' | sed '/^$/d' | tr -c '[:print:]\n' '?' | head -n "$MAX_POLICIES" | cut -c "1-$LOG_LINE_BYTES" | tr '\n' ',')"
        PROBLEM="$PROBLEM (missing or unexpected: ${missing%,})"
        return 1
    fi
    [ "$(property FragmentPath)" = "$UNIT_FILE" ] || stop_and_fail "systemd runs another unit file than $UNIT_FILE"
    [ -z "$(property DropInPaths)" ] || stop_and_fail "a drop-in changes $UNIT_NAME"
    sockets="$("$SOCKETS" -H -ltunp)" || stop_and_fail "the listening sockets cannot be read"
    if grep -qE "[(,]pid=$pid," <<<"$sockets"; then stop_and_fail "Tetragon listens on the network"; fi
    READY_PID="$pid"
}

restart_and_read() {
    PROBLEM="Tetragon cannot be started"
    "$SYSTEMCTL" restart "$UNIT_NAME" && read_back
}

# The policies that ran before this run come back, or none on a first install: the agent's list was not replaced yet, so both still say the same.
go_back() {
    local problem="$PROBLEM"
    rm -f -- "$MARKER"
    last_log_lines >"$work_dir/log"
    restore_policies
    restart_and_read || stop_and_fail "$problem; the previous policies do not come back either: $PROBLEM"
    cat "$work_dir/log" >&2
    if [ -n "$(expected_policies)" ]; then
        fail "$problem: the previous policies run again (pid $READY_PID), the watched-path list and linux.yaml were not changed"
    else
        echo "file-integrity: $problem: Tetragon runs without any policy, file changes are not seen on this server, linux.yaml was not changed: file monitoring is OFF on this host" >&2
        exit "$OFF_STATUS"
    fi
}

# absent, other, or the number of the first line of our own section: one `fim` key, exactly our lines, and nothing of the operator's below them.
fim_section() {
    awk -v section="$FIM_SECTION" -v count="$FIM_SECTION_LINES" '
        /^["'"'"']?fim["'"'"']?[ \t]*:/ { keys++; first = NR }
        { line[NR] = $0 }
        END {
            split(section, wanted, "\n")
            ours = keys == 1
            for (i = 1; i <= count; i++) if (line[first + i - 1] != wanted[i]) ours = 0
            for (i = first + count; i <= NR && line[i] ~ /^[ \t]*(#|$)/; i++);
            if (line[i] ~ /^[ \t]/) ours = 0
            print keys == 0 ? "absent" : ours ? first : "other"
        }
    ' "$AGENT_CONF"
}

# place_settings <new content>: linux.yaml by a rename, with the owner and the mode it had; the agent reloads it by itself.
place_settings() {
    chmod "$(stat -c %a "$AGENT_CONF")" "$1"
    chown "$(stat -c %u:%g "$AGENT_CONF")" "$1"
    mv -fT "$1" "$AGENT_CONF"
}

# The agent watches linux.yaml only: a new list is seen through its date.
turn_on_in_agent() {
    local section
    section="$(fim_section)"
    if [ "$section" = absent ]; then
        { cat "$AGENT_CONF" && if [ -n "$(tail -c 1 "$AGENT_CONF")" ]; then echo; fi && printf '%s\n' "$FIM_SECTION"; } >"$config_work/linux.yaml"
        place_settings "$config_work/linux.yaml"
        echo "file-integrity: fim section added to /etc/ostyr/linux.yaml (the agent applies it by live reload)"
    else
        if [ "$section" = other ]; then echo "file-integrity: the existing fim section of /etc/ostyr/linux.yaml is not the one of this script: kept as it is, check its table, role and planted"; fi
        if [ "$1" -eq 1 ]; then touch -- "$AGENT_CONF"; fi
    fi
}

write_marker() {
    local temporary
    temporary="$(mktemp "$STATE_DIR/.file-integrity.applied.XXXXXX")"
    if ! { printf '%s' "$1" >"$temporary" && chmod 0600 "$temporary" && mv -fT "$temporary" "$MARKER"; }; then
        rm -f -- "$temporary"
        fail "cannot write $MARKER"
    fi
}

daemon_text() {
    printf 'pin %s\nunit %s\nfiles %s\npolicies %s\n.' "$(digest_of "$work_dir/pin")" "$(digest_of "$UNIT_FILE")" "$(tree_state "$INSTALL_DIR" | sha256sum | cut -d ' ' -f 1)" \
        "$(tree_state "$POLICY_DIR" | sha256sum | cut -d ' ' -f 1)"
}

agent_text() {
    printf 'table %s\nplanted %s\n.' "$(digest_of "$config_work/$TABLE_NAME")" "$(digest_of "$config_work/fim-planted.tsv")"
}

# is_placed <prepared file> <its place> <mode>
is_placed() {
    [ -f "$2" ] && [ "$(stat -c '%u:%g %a %h' "$2")" = "0:0 $3 1" ] && cmp -s "$1" "$2"
}

# Whole names, separated by NUL: a name may hold a newline, then the name of a policy of the stage.
name_unknown_policies() {
    local name
    comm -z -23 <(find "$POLICY_DIR" -mindepth 1 -maxdepth 1 -printf '%f\0' | sort -z) <(tr '\n' '\0' <"$work_dir/names" | sort -z) | while IFS= read -r -d '' name; do
        echo "file-integrity: /etc/ostyr/tetragon-policies/$(quoted "$name") is not in the stage: removed"
    done | head -n "$MAX_NAMED_FILES" || true
}

# Two renames: a daemon that starts between them finds no directory; the marker is gone, so the next run repairs it. The flag comes before them: from the first one on, the
# only copy of the old policies is in the work directory, which cleanup removes.
exchange_policies() {
    unproven=1
    if is_present "$POLICY_DIR"; then mv -T "$POLICY_DIR" "$config_work/old"; else mkdir -m 0755 "$config_work/old"; fi
    mv -T "$config_work/policies" "$POLICY_DIR"
}

install_all() {
    local stage="$1" wanted running daemon agent path before="" placed=0 changed=0
    refuse_unfit_host
    refuse_foreign_unit
    refuse_other_daemon "nothing was changed"
    [ -d "$stage" ] || fail "the stage $(quoted "$stage") is not a directory"
    stage="$(cd "$stage" && pwd -P)"
    refuse_unsafe_ancestors "$stage/policies"
    check_root_file "$SCRIPT_DIR/tetragon.pin" "$MAX_PIN_BYTES"
    check_root_file "$SCRIPT_DIR/$UNIT_NAME" "$MAX_UNIT_BYTES"
    refuse_unsafe_ancestors "$STATE_DIR"
    refuse_unsafe_ancestors "$CONFIG_DIR"
    refuse_unsafe_ancestors "$(dirname "$UNIT_FILE")"
    if is_present "$EXPORT_DIR"; then check_directory "$EXPORT_DIR" 700; fi
    if is_present "$POLICY_DIR"; then check_directory "$POLICY_DIR" 755; fi
    if is_present "$MARKER"; then check_root_file "$MARKER" "$MAX_PIN_BYTES"; fi
    check_root_file "$AGENT_CONF" "$MAX_SETTINGS_BYTES"
    [ ! -g "$CONFIG_DIR" ] || fail "/etc/ostyr gives its group to new files (set-group-ID bit): run chmod g-s /etc/ostyr"
    for path in "$TABLE_FILE" "$PLANTED_FILE"; do [ -L "$path" ] || [ ! -d "$path" ] || fail "$(quoted "$path") is a directory"; done
    make_work_dir
    cat "$SCRIPT_DIR/tetragon.pin" >"$work_dir/pin"
    cat "$SCRIPT_DIR/$UNIT_NAME" >"$work_dir/unit"
    read_pin "$work_dir/pin"
    copy_stage "$stage"
    unpack

    wanted="$(tree_state "$work_dir/new")"
    running="$(property ActiveState)"
    if [ -L "$INSTALL_DIR" ] || [ ! -d "$INSTALL_DIR" ] || [ "$(tree_state "$INSTALL_DIR")" != "$wanted" ]; then
        changed=1
        rm -f -- "$MARKER"
        if is_present "$INSTALL_DIR"; then mv -T "$INSTALL_DIR" "$work_dir/old"; fi
        mv -T "$work_dir/new" "$INSTALL_DIR"
    fi
    if ! cmp -s "$work_dir/unit" "$UNIT_FILE" || [ "$(stat -c '%u:%g %a' "$UNIT_FILE")" != "0:0 644" ]; then
        changed=1
        rm -f -- "$MARKER"
        place_unit
    fi
    is_present "$EXPORT_DIR" || mkdir -m 0700 -- "$EXPORT_DIR"
    if ! is_present "$POLICY_DIR" || [ "$(tree_state "$POLICY_DIR")" != "$(tree_state "$config_work/policies")" ]; then
        changed=1
        rm -f -- "$MARKER"
        if is_present "$POLICY_DIR"; then name_unknown_policies; fi
        exchange_policies
    fi
    daemon="$(daemon_text)"
    agent="$(agent_text)"
    if [ -f "$MARKER" ]; then before="$(cat "$MARKER" && printf .)"; fi
    if is_placed "$config_work/$TABLE_NAME" "$TABLE_FILE" 644 && is_placed "$config_work/fim-planted.tsv" "$PLANTED_FILE" 600 && [ "$before" = "${daemon%.}$agent" ]; then placed=1; else rm -f -- "$MARKER"; fi
    "$SYSTEMCTL" daemon-reload
    "$SYSTEMCTL" enable --quiet "$UNIT_NAME"
    if [ "$changed" -eq 0 ] && [[ $before == "${daemon%.}table "* ]]; then
        if [ "$running" != active ]; then "$SYSTEMCTL" start "$UNIT_NAME" || stop_and_fail "Tetragon cannot be started"; fi
        read_back || go_back
    else
        if [ "$running" = active ]; then echo "file-integrity: Tetragon restarts, file changes are not seen for about $RESTART_WINDOW_SECONDS s"; fi
        restart_and_read || go_back
        changed=1
    fi
    unproven=0
    if [ "$placed" -eq 0 ]; then
        mv -fT "$config_work/$TABLE_NAME" "$TABLE_FILE"
        mv -fT "$config_work/fim-planted.tsv" "$PLANTED_FILE"
    fi
    turn_on_in_agent "$((1 - placed))"
    if [ "$placed" -eq 0 ]; then write_marker "${daemon%.}${agent%.}"; fi
    if [ "$changed" -eq 0 ]; then
        echo "file-integrity: Tetragon $PIN_VERSION was already installed, it was not restarted (pid $READY_PID), $(wc -l <"$work_dir/names") policies enabled"
    else
        echo "file-integrity: Tetragon $PIN_VERSION runs (pid $READY_PID), no listening socket, $(wc -l <"$work_dir/names") policies enabled"
    fi
}

unmount_cgroup() {
    local attempts=0
    while "$FINDMNT" -rn -o TARGET --mountpoint "$CGROUP_MOUNT" >/dev/null && [ "$attempts" -lt "$MAX_UNMOUNTS" ]; do
        "$UMOUNT" "$CGROUP_MOUNT" || true
        attempts=$((attempts + 1))
    done
    ! "$FINDMNT" -rn -o TARGET --mountpoint "$CGROUP_MOUNT" >/dev/null || fail "$CGROUP_MOUNT is still mounted: nothing below $RUN_DIR was removed, unmount it and run --uninstall again"
}

# The section goes first and the agent is waited for: with it, the agent would report the end of the daemon as a loss of its sensor.
turn_off_in_agent() {
    local first="$1" size=0 deadline applied=0
    if [ -f "$AGENT_AUDIT" ] && [ ! -L "$AGENT_AUDIT" ]; then size="$(stat -c %s "$AGENT_AUDIT")"; fi
    make_config_work
    sed "$first,$((first + FIM_SECTION_LINES - 1))d" "$AGENT_CONF" >"$config_work/linux.yaml"
    place_settings "$config_work/linux.yaml"
    if [ "$("$SYSTEMCTL" show -P ActiveState "$AGENT_UNIT")" = active ]; then
        deadline=$((SECONDS + RELOAD_SECONDS))
        while [ "$applied" -eq 0 ] && [ "$SECONDS" -lt "$deadline" ]; do
            if tail -c "+$((size + 1))" "$AGENT_AUDIT" 2>/dev/null | grep '"action":"config\.reload",.*agent_linux\.fim_role' >/dev/null; then applied=1; else sleep 1; fi
        done
        if [ "$applied" -eq 1 ]; then echo "file-integrity: the agent applied linux.yaml without the fim section"; else echo "file-integrity: the agent did not say within $RELOAD_SECONDS s that it applied linux.yaml: it may report that its sensor stopped"; fi
    fi
}

uninstall_all() {
    local path found=0 section=absent
    local -a paths=("$RUN_DIR" "$SOCKET_DIR" "$INSTALL_DIR" "$POLICY_DIR" "$EXPORT_DIR" "$MARKER" "$TABLE_FILE" "$PLANTED_FILE")
    refuse_foreign_unit
    refuse_other_daemon "nothing was changed"
    for path in "$UNIT_FILE" "${paths[@]}"; do if is_present "$path"; then found=1; fi; done
    if [ -n "$(every_leftover)" ]; then found=1; fi
    if is_present "$AGENT_CONF"; then
        check_root_file "$AGENT_CONF" "$MAX_SETTINGS_BYTES"
        section="$(fim_section)"
        [ "$section" = absent ] || found=1
    fi
    if [ "$found" -eq 0 ]; then
        echo "file-integrity: nothing to remove"
        return 0
    fi
    for path in "$LIBRARY_DIR" "$CONFIG_DIR" "$STATE_DIR"; do if is_present "$path"; then refuse_unsafe_ancestors "$path"; fi; done
    [ "$section" != other ] || fail "the fim section of /etc/ostyr/linux.yaml is not the one of this script: it was kept and nothing was removed; remove it first, its files go with this command"
    [ "$section" = absent ] || turn_off_in_agent "$section"
    if is_present "$UNIT_FILE"; then "$SYSTEMCTL" disable --now --quiet "$UNIT_NAME"; fi
    if [ "$(property MainPID)" != 0 ]; then "$SYSTEMCTL" stop "$UNIT_NAME"; fi
    rm -f -- "$UNIT_FILE"
    "$SYSTEMCTL" daemon-reload
    refuse_other_daemon "$UNIT_NAME was removed, its files are still there"
    unmount_cgroup
    rm -rf --one-file-system -- "${paths[@]}"
    every_leftover -exec rm -rf --one-file-system -- {} +
    path="$(every_leftover)"
    [ -z "$path" ] || fail "$(quoted "$path") is still there"
    for path in "$UNIT_FILE" "${paths[@]}"; do ! is_present "$path" || fail "$(quoted "$path") is still there"; done
    [ "$(property LoadState)" = not-found ] || fail "systemd still knows $UNIT_NAME"
    [ "$(property MainPID)" = 0 ] || fail "a Tetragon process is left"
    [ -z "$(find "$DEST/proc" -mindepth 2 -maxdepth 2 -path '*/[0-9]*/exe' -lname "$INSTALL_DIR/*" -print -quit 2>/dev/null)" ] || fail "a process of $INSTALL_DIR is left"
    echo "file-integrity: Tetragon is removed, with its unit, its files, its policies, its export file, the watched-path list and the fim section"
}

{ [ $# -eq 1 ] && [ -n "$1" ]; } || fail "$USAGE"
{ [ "$1" = --uninstall ] || [[ $1 != -* ]]; } || fail "$USAGE"
[ "$(id -u)" -eq 0 ] || fail "run as root"
refuse_unsafe_ancestors "$SCRIPT_DIR"
trap cleanup EXIT
take_lock "$LOCK_DIR" file-integrity.sh
take_lock "$AGENT_LOCK_DIR" install.sh
if [ "$1" = --uninstall ]; then uninstall_all; else install_all "$1"; fi
