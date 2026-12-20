#!/bin/bash -p
# Usage: sudo deploy/compose/fetch-feeds.sh      (root, on the compose host; once a day by cron or a systemd timer, see README.md)
# Fetches the OSV Debian and Ubuntu archives, the CISA KEV catalogue and the EPSS scores into feeds/, writes one pin file per archive and tells `vuln` to reload.
# curl, gzip and the header copy run as an unprivileged uid (setsid, no terminal, timeout -s KILL); their output flows through pipes into files ROOT created; root never opens a path in the
# staging directory, kills every process of the child through a per-run cgroup v2 cgroup.kill written by root (a stopper of uid 61199 cannot stop it), hashes ITS OWN file and renames it.
# An archive is accepted only if its x-goog-hash md5 (same response) matches. No feed publishes a SHA-256: the pin proves the file is the one this script fetched, not that the source is honest.
# A feed that fails leaves its files and the others untouched; every feed is tried and the exit status is non-zero if one failed. A rerun with unchanged content rewrites nothing and sends no SIGHUP.
set -euo pipefail
PATH=/usr/bin:/bin
source_path="${BASH_SOURCE[0]}"
SELF="$(cd "${source_path%/*}/" && pwd -P)/${source_path##*/}"
readonly SELF
if [ "${OSTYR_FETCH_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_FETCH_CLEAN=1 /bin/bash -p "$SELF" "$@"
fi
export LC_ALL=C
umask 077
ulimit -c 0

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly COMPOSE_DIR
readonly FEEDS_DIR="$COMPOSE_DIR/feeds"
readonly LOCK_DIR=/run/ostyr-fetch-feeds
readonly LOCK_FILE=/run/ostyr-fetch-feeds/lock
readonly STAGE_PARENT=/var/lib/ostyr-fetch-feeds
readonly STAGE_DIR=/var/lib/ostyr-fetch-feeds/stage
readonly OWNER_UID=0
readonly FETCH_UID=61199
readonly TEMP_PREFIX=.fetch-feeds.
readonly ROOT_HOME=/root
readonly CURL=/usr/bin/curl
readonly SETPRIV=/usr/bin/setpriv
readonly GZIP=/usr/bin/gzip
readonly OPENSSL=/usr/bin/openssl
readonly DOCKER=/usr/bin/docker
readonly TIMEOUT=/usr/bin/timeout
readonly SETSID=/usr/bin/setsid
readonly PGREP=/usr/bin/pgrep
readonly HEAD=/usr/bin/head
readonly GETENT=/usr/bin/getent
readonly AWK=/usr/bin/awk
readonly SUBUID_FILE=/etc/subuid
readonly SUBGID_FILE=/etc/subgid
readonly DEV_NULL=/dev/null
readonly HEADERS_FILE=/run/ostyr-fetch-feeds/headers
readonly ERROR_FILE=/run/ostyr-fetch-feeds/errors
readonly ENV_BIN=/usr/bin/env
readonly FLOCK=/usr/bin/flock
readonly MKDIR=/usr/bin/mkdir
readonly RMDIR=/usr/bin/rmdir
readonly TEE=/usr/bin/tee
readonly UNSHARE=/usr/bin/unshare
readonly MOUNT=/usr/bin/mount
readonly FIND=/usr/bin/find
readonly STAT=/usr/bin/stat
readonly READLINK=/usr/bin/readlink
readonly BASH_BIN=/bin/bash
readonly SANDBOX_MODE=--sandbox-child
readonly SANDBOX_TARGETS=(/tmp /var/tmp /dev/shm /run/lock)
readonly SANDBOX_OPTIONAL_TARGETS=(/var/crash /run/screen /run/cloud-init/tmp)
readonly MQUEUE_TARGET=/dev/mqueue
readonly SANDBOX_TMPFS_SIZE=64m
readonly SANDBOX_TMPFS_INODES=4096
readonly PROBE_FILE=/run/ostyr-fetch-feeds/probe
readonly PROBE_CAP_BYTES=8192
readonly PROBE_SECONDS=60
readonly CGROUP_ROOT=/sys/fs/cgroup
readonly CGROUP_PARENT="$CGROUP_ROOT/ostyr-fetch-feeds"
readonly CGROUP_LEAF="$CGROUP_PARENT/run"
readonly CGROUP_FS_TYPE=cgroup2fs
readonly FIXED_PATH=/usr/bin:/bin
readonly OSV_DEBIAN_URL=https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip
readonly OSV_UBUNTU_URL=https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip
readonly KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
readonly EPSS_BASE_URL=https://epss.empiricalsecurity.com
readonly EPSS_CURRENT_URL=https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
readonly EPSS_LOCATION_RE='^epss_scores-[0-9]{4}-[0-9]{2}-[0-9]{2}\.csv\.gz$'
readonly BROWSER_AGENT='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
readonly OSV_CAP_BYTES=2147483648
readonly KEV_CAP_BYTES=8388608
readonly EPSS_GZ_CAP_BYTES=33554432
readonly EPSS_CAP_BYTES=134217728
readonly REDIRECT_CAP_BYTES=4096
readonly CONNECT_TIMEOUT_SECONDS=20
readonly SPEED_LIMIT_BYTES=10240
readonly SPEED_TIME_SECONDS=60
readonly OSV_MAX_TIME_SECONDS=3600
readonly SMALL_MAX_TIME_SECONDS=300
readonly HEADER_CAP_BYTES=4096
readonly ERROR_CAP_BYTES=4096
readonly HEADER_FSIZE_BLOCKS=64
readonly FETCH_PROCESS_LIMIT=64
readonly HEADER_TIMEOUT_SECONDS=10
readonly WATCHDOG_GRACE_SECONDS=30
readonly CGROUP_WAIT_ATTEMPTS=50
readonly PGREP_SECONDS=5
readonly READER_GRACE_SECONDS=15
readonly DOCKER_RELOAD_SECONDS=60
readonly CGROUP_WAIT_PAUSE_SECONDS=0.2
readonly GROUP_OTHER_WRITE=$((8#022))
readonly MD5_TOKEN_RE='^md5=([A-Za-z0-9+/]{22}==)$'
readonly CRC_TOKEN_RE='^crc32c=[A-Za-z0-9+/]{6}==$'

changed=0
failures=0
child_accepted_status=0

say() {
    printf 'fetch-feeds: %s\n' "$*"
}

complain() {
    printf 'fetch-feeds: error: %s\n' "$*" >&2
}

clean() {
    "$ENV_BIN" -i PATH="$FIXED_PATH" HOME="$ROOT_HOME" "$@"
}

fetch_uid_has_processes() {
    local status=0
    "$TIMEOUT" -s KILL "$PGREP_SECONDS" "$PGREP" -U "$FETCH_UID" >"$DEV_NULL" 2>&1 || status=$?
    [[ "$status" -ne 1 ]]
}

cgroup_kill() {
    printf '1\n' | "$TEE" "$CGROUP_LEAF/cgroup.kill" >"$DEV_NULL"
}

cgroup_empty() {
    grep -qx 'populated 0' "$CGROUP_LEAF/cgroup.events"
}

leaf_gone() {
    [[ ! -d "$CGROUP_LEAF" ]] || { cgroup_empty && "$RMDIR" -- "$CGROUP_LEAF" >"$DEV_NULL" 2>&1; }
}

reap_round() {
    leaf_gone && ! fetch_uid_has_processes
}

reap_leaf() {
    local attempt=0 unsettled=1
    [[ -d "$CGROUP_LEAF" ]] || return 0
    cgroup_kill || { complain "cannot write $CGROUP_LEAF/cgroup.kill: the processes of uid $FETCH_UID are not killed"; return 1; }
    reap_round && unsettled=0
    while (( unsettled == 1 && attempt < CGROUP_WAIT_ATTEMPTS )); do
        sleep "$CGROUP_WAIT_PAUSE_SECONDS"
        reap_round && unsettled=0
        attempt=$((attempt + 1))
    done
    if (( unsettled == 1 )); then
        complain "$CGROUP_LEAF is still populated or uid $FETCH_UID still has processes after $CGROUP_WAIT_ATTEMPTS rounds: nothing of the stage was read"
        return 1
    fi
}

new_leaf() {
    reap_leaf || return 1
    "$MKDIR" -- "$CGROUP_LEAF" >"$DEV_NULL" 2>&1 || { complain "cannot create $CGROUP_LEAF"; return 1; }
    [[ -e "$CGROUP_LEAF/cgroup.kill" ]] || { complain "$CGROUP_LEAF has no cgroup.kill: a kernel of at least 5.14 with cgroup v2 is required"; "$RMDIR" -- "$CGROUP_LEAF" >"$DEV_NULL" 2>&1 || true; return 1; }
}

require_cgroup2() {
    local type
    type="$(stat -f -c '%T' -- "$CGROUP_ROOT")" || { complain "cannot read the file system type of $CGROUP_ROOT"; return 1; }
    [[ "$type" == "$CGROUP_FS_TYPE" ]] || { complain "$CGROUP_ROOT is not a cgroup v2 mount (type $type): cgroup v2 is required, refusing to run"; return 1; }
    "$MKDIR" -p -- "$CGROUP_PARENT" >"$DEV_NULL" 2>&1 || { complain "cannot create $CGROUP_PARENT (a read-only cgroup file system, a container?): refusing to run"; return 1; }
    check_directory "$CGROUP_PARENT" || { complain "$CGROUP_PARENT is not a root-owned directory, not group or other writable"; return 1; }
}

sandbox_targets() {
    local target
    printf '%s\n' "${SANDBOX_TARGETS[@]}"
    for target in "${SANDBOX_OPTIONAL_TARGETS[@]}"; do
        if [[ -d "$target" && ! -L "$target" ]]; then
            printf '%s\n' "$target"
        fi
    done
}

sandbox_mount_type() {
    "$STAT" -f -c '%T' -- "$1"
}

sandbox_child() {
    local target targets
    shift
    [[ "${1:-}" == -- ]] || { complain "the sandbox mode needs -- before the command"; return 1; }
    shift
    [[ "$("$READLINK" -- /proc/self/ns/mnt)" != "$("$READLINK" -- /proc/1/ns/mnt)" ]] \
        || { complain "the sandbox mode runs outside a new mount namespace: refusing to run"; return 1; }
    cd / || { complain "cannot enter the root directory: refusing to run"; return 1; }
    [[ "$(pwd -P)" == / ]] || { complain "the working directory is not the root directory: refusing to run"; return 1; }
    mapfile -t targets < <(sandbox_targets)
    for target in "${targets[@]}"; do
        "$MOUNT" -n -t tmpfs -o "size=$SANDBOX_TMPFS_SIZE,nr_inodes=$SANDBOX_TMPFS_INODES,mode=1777,nosuid,nodev,noexec" tmpfs "$target" \
            || { complain "cannot mount a private tmpfs over $target: refusing to run"; return 1; }
    done
    "$MOUNT" -n -t mqueue -o nosuid,nodev,noexec mqueue "$MQUEUE_TARGET" || { complain "cannot mount a private mqueue over $MQUEUE_TARGET: refusing to run"; return 1; }
    for target in "${targets[@]}"; do
        [[ "$(sandbox_mount_type "$target")" == tmpfs ]] || { complain "$target is not a private tmpfs after the mount: refusing to run"; return 1; }
    done
    [[ "$(sandbox_mount_type "$MQUEUE_TARGET")" == mqueue ]] || { complain "$MQUEUE_TARGET is not a private mqueue after the mount: refusing to run"; return 1; }
    exec "$ENV_BIN" -i PATH="$FIXED_PATH" "$@"
}

cleanup() {
    find "$FEEDS_DIR" -maxdepth 1 -name "${TEMP_PREFIX}*" -type f -delete
    if reap_leaf; then
        rm -rf --one-file-system -- "$STAGE_DIR"
    fi
    rm -f -- "$HEADERS_FILE" "$ERROR_FILE" "$PROBE_FILE"
}

[ "$(id -u)" -eq 0 ] || { complain "run as root"; exit 1; }
[[ "${1:-}" != "$SANDBOX_MODE" ]] || sandbox_child "$@" || exit 1

check_directory() {
    local kind owner mode
    kind="$(stat -c '%F' -- "$1")" || return 1
    owner="$(stat -c '%u' -- "$1")" || return 1
    mode="$(stat -c '%a' -- "$1")" || return 1
    [[ "$kind" == directory && "$owner" == "$OWNER_UID" ]] && (( (8#$mode & GROUP_OTHER_WRITE) == 0 ))
}

check_file() {
    local kind owner mode
    kind="$(stat -c '%F' -- "$1")" || return 1
    owner="$(stat -c '%u' -- "$1")" || return 1
    mode="$(stat -c '%a' -- "$1")" || return 1
    [[ "$kind" == 'regular file' || "$kind" == 'regular empty file' ]] && [[ "$owner" == "$OWNER_UID" ]] && (( (8#$mode & GROUP_OTHER_WRITE) == 0 ))
}

refuse_unsafe_destination() {
    if [[ -e "$1" || -L "$1" ]] && ! check_file "$1"; then
        complain "$1 is a symlink, not a regular file, not owned by uid $OWNER_UID or group or other writable: nothing was changed for it"
        return 1
    fi
}

range_holds_fetch_uid() {
    [[ -r "$1" ]] && "$AWK" -F: -v uid="$FETCH_UID" '($2 + 0) <= uid && uid < ($2 + 0) + ($3 + 0) { found = 1 } END { exit found ? 0 : 1 }' "$1"
}

refuse_shared_uid() {
    if "$GETENT" passwd "$FETCH_UID" >"$DEV_NULL" 2>&1 || range_holds_fetch_uid "$SUBUID_FILE" || range_holds_fetch_uid "$SUBGID_FILE"; then
        complain "uid $FETCH_UID has a passwd entry or lies in a subuid or subgid range: it is dedicated to this script, refusing to kill its processes"
        return 1
    fi
}

prepare_lock() {
    install -d -m 0700 -o "$OWNER_UID" -g "$OWNER_UID" "$LOCK_DIR" || return 1
    check_directory "$LOCK_DIR" || { complain "$LOCK_DIR is not a root-owned directory"; return 1; }
}

sandbox_preflight() {
    local listing expected unexpected target targets
    [[ -x "$UNSHARE" && -x "$MOUNT" && -x "$FIND" ]] \
        || { complain "$UNSHARE, $MOUNT or $FIND is missing: cannot create a private mount and IPC namespace for uid $FETCH_UID: refusing to run"; return 1; }
    child_accepted_status=1
    run_capped "$PROBE_SECONDS" "$DEV_NULL" "$PROBE_FILE" "$PROBE_CAP_BYTES" "$FIND" / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print \
        || { child_accepted_status=0; complain "cannot create a private mount and IPC namespace for uid $FETCH_UID, or its writable directories could not be listed: refusing to run"; return 1; }
    child_accepted_status=0
    listing="$(tr -c '[:print:]\n' '?' <"$PROBE_FILE")" || return 1
    expected="$(sandbox_targets)"
    unexpected="$(grep -vxF -f <(printf '%s\n%s\n' "$expected" "$MQUEUE_TARGET") <<<"$listing" | head -n 1)" || true
    [[ -z "$unexpected" ]] || { complain "uid $FETCH_UID can write $unexpected outside its private mounts: refusing to run"; return 1; }
    mapfile -t targets <<<"$expected"
    for target in "${targets[@]}" "$MQUEUE_TARGET"; do
        grep -qxF -- "$target" <<<"$listing" || { complain "the private mount over $target is not seen by uid $FETCH_UID (the sandbox said: $(error_text)): refusing to run"; return 1; }
    done
}

prepare_directories() {
    install -d -m 0711 -o "$OWNER_UID" -g "$OWNER_UID" "$STAGE_PARENT" || return 1
    check_directory "$STAGE_PARENT" || { complain "$STAGE_PARENT is not a root-owned directory"; return 1; }
    check_directory "$FEEDS_DIR" || { complain "$FEEDS_DIR must be a root-owned directory, not a symlink, not group or other writable (run init.sh)"; return 1; }
    require_cgroup2 || return 1
    new_leaf || return 1
    reap_leaf || return 1
    rm -rf --one-file-system -- "$STAGE_DIR"
    find "$FEEDS_DIR" -maxdepth 1 -name "${TEMP_PREFIX}*" -type f -delete
    sandbox_preflight || return 1
}

new_stage() {
    reap_leaf || return 1
    rm -rf --one-file-system -- "$STAGE_DIR"
    install -d -m 0700 -o "$FETCH_UID" -g "$FETCH_UID" "$STAGE_DIR"
}

new_temp() {
    local path
    path="$(mktemp "$FEEDS_DIR/${TEMP_PREFIX}XXXXXX")" || return 1
    printf '%s' "$path"
}

remove_temps() {
    find "$FEEDS_DIR" -maxdepth 1 -name "${TEMP_PREFIX}*" -type f -delete
}

fetch_uid_command() {
    local seconds="$1"
    shift
    (
        exec {lock_descriptor}>&-
        printf '%s\n' "$BASHPID" >"$CGROUP_LEAF/cgroup.procs" || exit 1
        ulimit -u "$FETCH_PROCESS_LIMIT" -f "$HEADER_FSIZE_BLOCKS"
        cd / || exit 1
        exec "$ENV_BIN" -i PATH="$FIXED_PATH" "$TIMEOUT" -s KILL "$seconds" "$UNSHARE" --mount --ipc --propagation private -- "$BASH_BIN" -p "$SELF" "$SANDBOX_MODE" -- \
            "$SETSID" "$SETPRIV" --reuid="$FETCH_UID" --regid="$FETCH_UID" --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs "$@"
    )
}

start_watchdog() {
    local budget=$(( $1 + WATCHDOG_GRACE_SECONDS ))
    (
        exec {lock_descriptor}>&-
        local elapsed=0
        while (( elapsed < budget )); do
            sleep 1
            elapsed=$((elapsed + 1))
        done
        cgroup_kill || true
    ) >"$DEV_NULL" 2>&1 <"$DEV_NULL" &
    watchdog_pid=$!
}

stop_watchdog() {
    kill "$watchdog_pid" >"$DEV_NULL" 2>&1 || true
    wait "$watchdog_pid" >"$DEV_NULL" 2>&1 || true
}

error_text() {
    "$HEAD" -c "$ERROR_CAP_BYTES" <"$ERROR_FILE" | tr -c '[:print:]' '?'
}

run_capped() {
    local seconds="$1" input="$2" output="$3" cap="$4" statuses size reader_seconds failed=0
    shift 4
    reader_seconds=$((seconds + READER_GRACE_SECONDS))
    new_leaf || return 1
    : >"$ERROR_FILE"
    start_watchdog "$seconds"
    set +e
    { fetch_uid_command "$seconds" "$@" <"$input" 2>&1 1>&3 3>&- | "$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c "$ERROR_CAP_BYTES" >"$ERROR_FILE"; } 3>&1 \
        | "$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c "$((cap + 1))" >"$output"
    statuses=("${PIPESTATUS[@]}")
    set -e
    stop_watchdog
    [[ ( "${statuses[0]}" -eq 0 || "${statuses[0]}" -eq "$child_accepted_status" ) && "${statuses[1]}" -eq 0 ]] || { failed=1; complain "child or reader failed (status ${statuses[0]}, ${statuses[1]}; 124 or 137 is a deadline): $(error_text)"; }
    reap_leaf || failed=1
    (( failed == 0 )) || return 1
    size="$(stat -c '%s' -- "$output")" || return 1
    (( size <= cap )) || { complain "the output is over its cap of $cap bytes: refused"; return 1; }
}

stage_fetch() {
    local url="$1" cap="$2" max_time="$3" body="$4" agent="${5:-}"
    local agent_arguments=()
    [[ -z "$agent" ]] || agent_arguments=(--user-agent "$agent")
    new_stage || return 1
    run_capped "$max_time" "$DEV_NULL" "$body" "$cap" "$CURL" --disable --proto =https --tlsv1.2 --max-redirs 0 --silent --show-error --max-filesize "$cap" \
        --connect-timeout "$CONNECT_TIMEOUT_SECONDS" --speed-limit "$SPEED_LIMIT_BYTES" --speed-time "$SPEED_TIME_SECONDS" --max-time "$max_time" \
        "${agent_arguments[@]}" --dump-header "$STAGE_DIR/headers" --output - -- "$url" || { complain "download of $url failed"; return 1; }
    run_capped "$HEADER_TIMEOUT_SECONDS" "$DEV_NULL" "$HEADERS_FILE" "$HEADER_CAP_BYTES" "$HEAD" -c "$HEADER_CAP_BYTES" "$STAGE_DIR/headers" \
        || { complain "the headers of $url could not be read"; return 1; }
}

headers_text() {
    "$HEAD" -c "$HEADER_CAP_BYTES" <"$HEADERS_FILE" | tr -d '\r'
}

require_status() {
    local text lines
    text="$(headers_text)" || return 1
    lines="$(grep -c '^HTTP/' <<<"$text")" || true
    [[ "$lines" == 1 ]] && grep -qE "^HTTP/[0-9.]+ $1( |\$)" <<<"$text" || { complain "$2: the answer is not exactly one HTTP $1 status"; return 1; }
}

goog_md5() {
    local text tokens token md5s=() md5
    text="$(headers_text)" || return 1
    tokens="$(sed -n -E 's/^x-goog-hash:[ ]*//Ip' <<<"$text" | tr ',' '\n' | sed -E 's/^[ ]+//; s/[ ]+$//')" || return 1
    [[ -n "$tokens" ]] || { complain "$1: no x-goog-hash header, refusing the archive"; return 1; }
    while IFS= read -r token; do
        if [[ "$token" =~ $MD5_TOKEN_RE ]]; then
            md5s+=("${BASH_REMATCH[1]}")
        elif [[ ! "$token" =~ $CRC_TOKEN_RE ]]; then
            complain "$1: a x-goog-hash token has an unknown form, refusing the archive"
            return 1
        fi
    done <<<"$tokens"
    [[ "${#md5s[@]}" -eq 1 ]] || { complain "$1: x-goog-hash holds ${#md5s[@]} md5 values, want exactly one, refusing the archive"; return 1; }
    md5="${md5s[0]}"
    printf '%s' "$md5"
}

digest_of() {
    local line
    line="$(sha256sum -- "$1")" || return 1
    printf '%s' "${line%% *}"
}

publish() {
    chmod 0644 -- "$1" || return 1
    mv -fT -- "$1" "$2"
}

fetch_osv() {
    local name="$1" url="$2" archive="$FEEDS_DIR/$1.zip" pin="$FEEDS_DIR/$1.sha256" expected_md5 own_copy actual_md5 digest current_digest current_pin pin_temp
    say "$name: fetching $url"
    refuse_unsafe_destination "$archive" && refuse_unsafe_destination "$pin" || return 1
    own_copy="$(new_temp)" || return 1
    stage_fetch "$url" "$OSV_CAP_BYTES" "$OSV_MAX_TIME_SECONDS" "$own_copy" || return 1
    require_status 200 "$name" || return 1
    expected_md5="$(goog_md5 "$name")" || return 1
    actual_md5="$("$OPENSSL" md5 -binary <"$own_copy" | base64)" || return 1
    [[ "$actual_md5" == "$expected_md5" ]] || { complain "$name: the md5 of the download ($actual_md5) differs from x-goog-hash ($expected_md5): the old file stays"; return 1; }
    digest="$(digest_of "$own_copy")" || return 1
    current_digest=""
    [[ ! -f "$archive" ]] || current_digest="$(digest_of "$archive")" || return 1
    current_pin=""
    [[ ! -f "$pin" ]] || current_pin="$(head -c 65 <"$pin" | tr -d '\n')" || true
    if [[ "$digest" == "$current_digest" && "$digest" == "$current_pin" ]]; then
        say "$name: unchanged ($digest)"
    else
        pin_temp="$(new_temp)" || return 1
        printf '%s\n' "$digest" >"$pin_temp"
        [[ "$digest" == "$current_digest" ]] || publish "$own_copy" "$archive" || return 1
        publish "$pin_temp" "$pin" || return 1
        changed=1
        say "$name: written $(stat -c '%s' -- "$archive") bytes, sha256 $digest"
    fi
}

publish_if_different() {
    local name="$1" own_copy="$2" destination="$FEEDS_DIR/$1"
    if [[ -f "$destination" ]] && cmp -s -- "$own_copy" "$destination"; then
        say "$name: unchanged"
    else
        publish "$own_copy" "$destination" || return 1
        changed=1
        say "$name: written $(stat -c '%s' -- "$destination") bytes"
    fi
}

fetch_kev() {
    local own_copy
    say "kev.json: fetching $KEV_URL"
    refuse_unsafe_destination "$FEEDS_DIR/kev.json" || return 1
    own_copy="$(new_temp)" || return 1
    stage_fetch "$KEV_URL" "$KEV_CAP_BYTES" "$SMALL_MAX_TIME_SECONDS" "$own_copy" "$BROWSER_AGENT" || return 1
    require_status 200 kev.json || return 1
    publish_if_different kev.json "$own_copy"
}

epss_location() {
    local text locations count
    text="$(headers_text)" || return 1
    locations="$(sed -n -E 's/^location:[ ]*//Ip' <<<"$text")" || return 1
    count="$(grep -c . <<<"$locations")" || true
    [[ "$count" == 1 && "$locations" =~ $EPSS_LOCATION_RE ]] || { complain "epss.csv: the redirect of $EPSS_CURRENT_URL is not one dated file name: refused"; return 1; }
    printf '%s' "$locations"
}

fetch_epss() {
    local location redirect_copy gz_copy own_copy
    say "epss.csv: fetching $EPSS_CURRENT_URL"
    refuse_unsafe_destination "$FEEDS_DIR/epss.csv" || return 1
    redirect_copy="$(new_temp)" || return 1
    stage_fetch "$EPSS_CURRENT_URL" "$REDIRECT_CAP_BYTES" "$SMALL_MAX_TIME_SECONDS" "$redirect_copy" || return 1
    require_status 302 epss.csv || return 1
    location="$(epss_location)" || return 1
    gz_copy="$(new_temp)" || return 1
    stage_fetch "$EPSS_BASE_URL/$location" "$EPSS_GZ_CAP_BYTES" "$SMALL_MAX_TIME_SECONDS" "$gz_copy" || return 1
    require_status 200 epss.csv || return 1
    own_copy="$(new_temp)" || return 1
    run_capped "$SMALL_MAX_TIME_SECONDS" "$gz_copy" "$own_copy" "$EPSS_CAP_BYTES" "$GZIP" -dc || { complain "epss.csv: gzip refused the download"; return 1; }
    publish_if_different epss.csv "$own_copy"
}

run_feed() {
    if "$@"; then
        :
    else
        failures=$((failures + 1))
        complain "$* failed; the other feeds are still tried"
    fi
    remove_temps
}

reload_vuln() {
    (exec {lock_descriptor}>&-; cd "$COMPOSE_DIR" && clean "$TIMEOUT" -s KILL "$DOCKER_RELOAD_SECONDS" "$DOCKER" compose kill -s HUP vuln) || { complain "docker compose kill -s HUP vuln failed"; return 1; }
    say "sent SIGHUP to vuln: it reads the new pins and files at its next round (at most round_seconds later, 3600 by default), or restart it to start at once"
}

refuse_shared_uid || exit 1
prepare_lock || exit 1
exec {lock_descriptor}>"$LOCK_FILE" || { complain "cannot open $LOCK_FILE"; exit 1; }
"$FLOCK" -n "$lock_descriptor" || { complain "another fetch-feeds run holds $LOCK_FILE"; exit 1; }
trap cleanup EXIT
prepare_directories || exit 1

run_feed fetch_osv osv-debian "$OSV_DEBIAN_URL"
run_feed fetch_osv osv-ubuntu "$OSV_UBUNTU_URL"
run_feed fetch_kev
run_feed fetch_epss
if [[ "$changed" -eq 1 ]]; then
    run_feed reload_vuln
else
    say "nothing changed: no SIGHUP"
fi
if [[ "$failures" -ne 0 ]]; then
    complain "$failures step(s) failed"
    exit 1
fi
say "done"
