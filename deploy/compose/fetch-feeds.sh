#!/bin/bash -p
# Usage: sudo deploy/compose/fetch-feeds.sh      (root, on the compose host; once a day by the timer that feeds-timer.sh installs)
# Fetches the OSV Debian and Ubuntu archives, the CISA KEV catalogue and the EPSS scores into feeds/, writes one pin file per archive and tells `vuln` to reload (reload.sh).
# curl, gzip and the header copy run as an unprivileged uid (setsid, no terminal, timeout -s KILL); their output flows through pipes into files ROOT created; root never opens a path in the
# staging directory, kills every process of the child through a per-run cgroup v2 cgroup.kill written by root (a stopper of uid 61199 cannot stop it), hashes ITS OWN file and renames it.
# An archive is accepted only if its x-goog-hash md5 (same response) matches. No feed publishes a SHA-256: the pin proves the file is the one this script fetched, not that the source is honest.
# A feed that fails leaves its files and the others untouched; every feed is tried and the exit status is non-zero if one failed. A rerun with unchanged content rewrites nothing and sends no SIGHUP.
# Threat-intel feeds (R01TI3): Feodo, URLhaus and ThreatFox (abuse.ch Auth-Key; ThreatFox is a zip of one member, inflated in the sandbox) and the OTX subscribed pulses go to intel-feeds/ with a .pin (sha256, bytes, fetch time) each, no SIGHUP (the intel service re-reads its files).
# No feed publishes a SHA-256 for these either: the pin proves the file is the one this script fetched. A key file is root 0600 under secrets/, read once through its descriptor; the key reaches the
# unprivileged curl only as a --config on a pipe (never argv, environment, a log line or the pin), every curl message of a keyed download is replaced by a fixed text, and a feed with no key file is skipped by name.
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
readonly INTEL_DIR="$COMPOSE_DIR/intel-feeds"
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly ABUSECH_KEY_FILE="$SECRETS_DIR/abusech_auth_key"
readonly OTX_KEY_FILE="$SECRETS_DIR/otx_api_key"
readonly LOCK_DIR=/run/ostyr-fetch-feeds
readonly LOCK_FILE=/run/ostyr-fetch-feeds/lock
readonly STAGE_PARENT=/var/lib/ostyr-fetch-feeds
readonly STAGE_DIR=/var/lib/ostyr-fetch-feeds/stage
readonly STAMP_FILE=/var/lib/ostyr-fetch-feeds/last-success
readonly OWNER_UID=0
readonly FETCH_UID=61199
readonly TEMP_PREFIX=.fetch-feeds.
readonly ROOT_HOME=/root
readonly CURL=/usr/bin/curl
readonly SETPRIV=/usr/bin/setpriv
readonly GZIP=/usr/bin/gzip
readonly OPENSSL=/usr/bin/openssl
readonly RELOAD="$COMPOSE_DIR/reload.sh"
readonly TIMEOUT=/usr/bin/timeout
readonly SETSID=/usr/bin/setsid
readonly PGREP=/usr/bin/pgrep
readonly HEAD=/usr/bin/head
readonly TAIL=/usr/bin/tail
readonly OD=/usr/bin/od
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
readonly JQ=/usr/bin/jq
readonly DATE=/usr/bin/date
readonly UNSHARE=/usr/bin/unshare
readonly MOUNT=/usr/bin/mount
readonly PERL=/usr/bin/perl
readonly TRUE_BIN=/usr/bin/true
readonly STAT=/usr/bin/stat
readonly READLINK=/usr/bin/readlink
readonly BASH_BIN=/bin/bash
readonly SANDBOX_MODE=--sandbox-child
readonly SANDBOX_TARGETS=(/tmp /var/tmp /dev/shm /run/lock)
readonly SANDBOX_OPTIONAL_TARGETS=(/var/crash /run/screen /run/cloud-init/tmp)
readonly MQUEUE_TARGET=/dev/mqueue
readonly SANDBOX_TMPFS_SIZE=64m
readonly SANDBOX_TMPFS_INODES=4096
readonly PREFLIGHT_SECONDS=60
readonly MOUNTINFO=/proc/self/mountinfo
readonly MAX_MOUNTS=8192
readonly MOUNT_LINE_RE='^[^ ]+ [^ ]+ [^ ]+ [^ ]+ ([^ ]+) ([^ ]+) '
readonly SHARED_MOUNT_RE=' (shared|master):'
readonly READONLY_PROGRAM='my $attr = pack("Q4", 1, 0, 0, 0); my $path = "/"; my $done = syscall(442, -100, $path, 0x8000, $attr, length $attr); $done == 0 or die "mount_setattr: $!\n";'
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
readonly FEODO_URL=https://feodotracker.abuse.ch/downloads/ipblocklist.csv
readonly URLHAUS_KEYED_URL=https://urlhaus-api.abuse.ch/v2/files/exports/@KEY@/recent.csv
readonly THREATFOX_KEYED_URL=https://threatfox-api.abuse.ch/v2/files/exports/@KEY@/full.csv.zip
readonly OTX_BASE_URL=https://otx.alienvault.com/api/v1/pulses/subscribed
readonly FEODO_HEADER_LINE='"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"'
readonly URLHAUS_HEADER_LINE='# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter'
readonly THREATFOX_HEADER_LINE='# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"'
readonly ZIP_START_BYTES=4
readonly ZIP_START_HEX=504b0304
readonly ZIP_END_BYTES=22
readonly ZIP_END_RE='^504b05060000000001000100[0-9a-f]{16}0000$'
readonly KEY_RE='^[A-Za-z0-9]{1,128}$'
readonly OTX_SINCE_RE='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$'
readonly BROWSER_AGENT='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
readonly OSV_CAP_BYTES=2147483648
readonly KEV_CAP_BYTES=8388608
readonly EPSS_GZ_CAP_BYTES=33554432
readonly EPSS_CAP_BYTES=134217728
readonly REDIRECT_CAP_BYTES=4096
readonly FEODO_CAP_BYTES=8388608
readonly URLHAUS_CAP_BYTES=67108864
readonly THREATFOX_ZIP_CAP_BYTES=67108864
readonly THREATFOX_CAP_BYTES=134217728
readonly OTX_PAGE_CAP_BYTES=8388608
readonly OTX_DOCUMENT_CAP_BYTES=67108864
readonly NEXT_CAP_BYTES=2048
readonly OTX_PAGE_PROGRAM='[limit(2; inputs)] | if length != 1 then error("not exactly one JSON value") elif (.[0] | type) != "object" then error("not a page object") elif (.[0] | has("next") | not) then error("no next field") elif .[0].next == null then "last" elif .[0].next == $expected then "more" else error("unexpected next") end'
readonly KEY_READ_BYTES=129
readonly KEY_MODE_REFUSED=$((8#177))
readonly SECRETS_MODE_REFUSED=$((8#077))
readonly HEADER_SCAN_BYTES=8192
readonly OTX_PAGE_LIMIT=50
readonly MAX_OTX_PAGES=20
readonly OTX_WINDOW_DAYS=30
readonly URLHAUS_MAX_TIME_SECONDS=600
readonly THREATFOX_MAX_TIME_SECONDS=600
readonly OTX_PAGE_SECONDS=120
readonly OTX_TOTAL_SECONDS=900
readonly JQ_SECONDS=60
readonly POLITE_SECONDS=300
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
readonly RELOAD_SECONDS=60
readonly CGROUP_WAIT_PAUSE_SECONDS=0.2
readonly GROUP_OTHER_WRITE=$((8#022))
readonly MD5_TOKEN_RE='^md5=([A-Za-z0-9+/]{22}==)$'
readonly CRC_TOKEN_RE='^crc32c=[A-Za-z0-9+/]{6}==$'

changed=0
failures=0
redact_errors=0
key_text=""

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

load_mounts() {
    mapfile -t -n "$((MAX_MOUNTS + 1))" mount_lines <"$MOUNTINFO" || { complain "cannot read $MOUNTINFO: refusing to run"; return 1; }
    (( ${#mount_lines[@]} > 0 )) || { complain "$MOUNTINFO is empty: refusing to run"; return 1; }
    (( ${#mount_lines[@]} <= MAX_MOUNTS )) || { complain "$MOUNTINFO holds more than $MAX_MOUNTS mounts: refusing to run"; return 1; }
}

refuse_shared_mounts() {
    local mount_lines line
    load_mounts || return 1
    for line in "${mount_lines[@]}"; do
        [[ ! "${line%% - *}" =~ $SHARED_MOUNT_RE ]] || { complain "a mount of the sandbox is still tied to the host, refusing to run: ${line%% - *}"; return 1; }
    done
}

is_listed() {
    local wanted="$1" entry unlisted=1
    shift
    for entry in "$@"; do
        [[ "$entry" != "$wanted" ]] || unlisted=0
    done
    return "$unlisted"
}

require_private_mounts() {
    local mount_lines line point options target count root_is_readonly=0 writable=()
    load_mounts || return 1
    for line in "${mount_lines[@]}"; do
        [[ "$line" =~ $MOUNT_LINE_RE ]] || { complain "$MOUNTINFO holds a line of an unknown form: refusing to run"; return 1; }
        point="${BASH_REMATCH[1]}"
        options="${BASH_REMATCH[2]}"
        if [[ ",$options," == *,ro,* ]]; then
            [[ "$point" != / ]] || root_is_readonly=1
        elif is_listed "$point" "$@"; then
            writable+=("$point")
        else
            complain "a mount is still writable in the sandbox, refusing to run: $point"
            return 1
        fi
    done
    (( root_is_readonly == 1 )) || { complain "$MOUNTINFO holds no read-only entry for /: refusing to run"; return 1; }
    for target in "$@"; do
        count=0
        for point in "${writable[@]}"; do
            [[ "$point" != "$target" ]] || count=$((count + 1))
        done
        (( count == 1 )) || { complain "the private mount over $target is seen writable $count times, not once: refusing to run"; return 1; }
    done
}

sandbox_child() {
    local target targets writable own_namespace first_namespace
    shift
    [[ "${1:-}" == -- ]] || { complain "the sandbox mode needs -- before the command"; return 1; }
    shift
    own_namespace="$("$READLINK" -- /proc/self/ns/mnt)" && first_namespace="$("$READLINK" -- /proc/1/ns/mnt)" || { complain "cannot read the mount namespaces: refusing to run"; return 1; }
    [[ "$own_namespace" != "$first_namespace" ]] || { complain "the sandbox mode runs outside a new mount namespace: refusing to run"; return 1; }
    cd / || { complain "cannot enter the root directory: refusing to run"; return 1; }
    [[ "$(pwd -P)" == / ]] || { complain "the working directory is not the root directory: refusing to run"; return 1; }
    refuse_shared_mounts || return 1
    mapfile -t targets < <(sandbox_targets)
    writable=("${targets[@]}" "$MQUEUE_TARGET")
    clean "$PERL" -e "$READONLY_PROGRAM" || { complain "cannot make every mount of the sandbox read-only: refusing to run"; return 1; }
    if [[ -d "$STAGE_DIR" && ! -L "$STAGE_DIR" ]]; then
        "$MOUNT" -n --bind "$STAGE_DIR" "$STAGE_DIR" || { complain "cannot bind the staging directory in the sandbox: refusing to run"; return 1; }
        "$MOUNT" -n -o remount,bind,rw,nosuid,nodev,noexec none "$STAGE_DIR" || { complain "cannot make the staging directory writable in the sandbox: refusing to run"; return 1; }
        writable+=("$STAGE_DIR")
    fi
    for target in "${targets[@]}"; do
        "$MOUNT" -n -t tmpfs -o "size=$SANDBOX_TMPFS_SIZE,nr_inodes=$SANDBOX_TMPFS_INODES,mode=1777,nosuid,nodev,noexec" tmpfs "$target" \
            || { complain "cannot mount a private tmpfs over $target: refusing to run"; return 1; }
    done
    "$MOUNT" -n -t mqueue -o nosuid,nodev,noexec mqueue "$MQUEUE_TARGET" || { complain "cannot mount a private mqueue over $MQUEUE_TARGET: refusing to run"; return 1; }
    for target in "${targets[@]}"; do
        [[ "$(sandbox_mount_type "$target")" == tmpfs ]] || { complain "$target is not a private tmpfs after the mount: refusing to run"; return 1; }
    done
    [[ "$(sandbox_mount_type "$MQUEUE_TARGET")" == mqueue ]] || { complain "$MQUEUE_TARGET is not a private mqueue after the mount: refusing to run"; return 1; }
    require_private_mounts "${writable[@]}" || return 1
    exec "$ENV_BIN" -i PATH="$FIXED_PATH" "$@"
}

cleanup() {
    find "$FEEDS_DIR" -maxdepth 1 -name "${TEMP_PREFIX}*" -type f -delete
    if reap_leaf; then
        rm -rf --one-file-system -- "$STAGE_DIR"
    fi
    rm -f -- "$HEADERS_FILE" "$ERROR_FILE"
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
    [[ -x "$UNSHARE" && -x "$MOUNT" && -x "$PERL" ]] \
        || { complain "$UNSHARE, $MOUNT or $PERL is missing: cannot create a private mount and IPC namespace for uid $FETCH_UID: refusing to run"; return 1; }
    run_capped "$PREFLIGHT_SECONDS" "$DEV_NULL" "$DEV_NULL" 0 "$TRUE_BIN" \
        || { complain "the sandbox of uid $FETCH_UID (private mounts, every other file system read-only) cannot be made: refusing to run"; return 1; }
}

prepare_directories() {
    install -d -m 0711 -o "$OWNER_UID" -g "$OWNER_UID" "$STAGE_PARENT" || return 1
    check_directory "$STAGE_PARENT" || { complain "$STAGE_PARENT is not a root-owned directory"; return 1; }
    check_directory "$FEEDS_DIR" || { complain "$FEEDS_DIR must be a root-owned directory, not a symlink, not group or other writable (run init.sh)"; return 1; }
    [[ -x "$JQ" ]] || { complain "$JQ is missing (install the jq package): refusing to run"; return 1; }
    require_cgroup2 || return 1
    new_leaf || return 1
    find "$FEEDS_DIR" -maxdepth 1 -name "${TEMP_PREFIX}*" -type f -delete
    new_stage || return 1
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
        local descriptor number
        for descriptor in /proc/self/fd/*; do
            number="${descriptor##*/}"
            (( number <= 2 )) || eval "exec $number>&-"
        done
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
    if (( redact_errors == 1 )); then
        printf '%s' 'the output of a keyed download is withheld'
        return 0
    fi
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
    { fetch_uid_command "$seconds" "$@" <"$input" 2>&1 1>&3 3>&- | "$TIMEOUT" -s KILL "$reader_seconds" "$TEE" -p "$DEV_NULL" | "$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c "$ERROR_CAP_BYTES" >"$ERROR_FILE"; } 3>&1 \
        | "$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c "$((cap + 1))" >"$output"
    statuses=("${PIPESTATUS[@]}")
    set -e
    stop_watchdog
    [[ "${statuses[0]}" -eq 0 && "${statuses[1]}" -eq 0 ]] || { failed=1; complain "child or reader failed (status ${statuses[0]}, ${statuses[1]}; 124 or 137 is a deadline): $(error_text)"; }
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
    read_headers "$url"
}

curl_config() {
    printf 'url = "%s"\n' "${2//@KEY@/$key_text}"
    [[ "$1" != otx ]] || printf 'header = "X-OTX-API-KEY: %s"\n' "$key_text"
}

stage_fetch_keyed() {
    local display_url="$1" cap="$2" max_time="$3" body="$4" kind="$5" template="$6"
    new_stage || return 1
    redact_errors=1
    run_capped "$max_time" /dev/stdin "$body" "$cap" "$CURL" --disable --proto =https --tlsv1.2 --max-redirs 0 --silent --show-error --max-filesize "$cap" \
        --connect-timeout "$CONNECT_TIMEOUT_SECONDS" --speed-limit "$SPEED_LIMIT_BYTES" --speed-time "$SPEED_TIME_SECONDS" --max-time "$max_time" \
        --config - --dump-header "$STAGE_DIR/headers" --output - < <(curl_config "$kind" "$template") || { redact_errors=0; complain "download of $display_url failed"; return 1; }
    redact_errors=0
    read_headers "$display_url"
}

read_headers() {
    local url="$1"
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

require_intel_dir() {
    check_directory "$INTEL_DIR" || { complain "$INTEL_DIR must be a root-owned directory, not a symlink, not group or other writable (run init.sh)"; return 1; }
}

read_key_descriptor() {
    local file="$1" descriptor="$2" proc="/proc/self/fd/$2" facts kind owner mode links size text
    [[ ! -L "$file" && "$file" -ef "$proc" ]] || { complain "$file is a symlink or is not the file that was opened: refused"; return 1; }
    facts="$(stat -L -c '%F|%u|%a|%h|%s' -- "$proc")" || return 1
    IFS='|' read -r kind owner mode links size <<<"$facts"
    [[ "$kind" == 'regular file' && "$owner" == "$OWNER_UID" && "$links" == 1 ]] || { complain "$file is not a regular file owned by uid $OWNER_UID with one link: refused"; return 1; }
    (( (8#$mode & KEY_MODE_REFUSED) == 0 )) || { complain "$file gives rights to a group or to others, or an execute bit: refused"; return 1; }
    (( size >= 1 && size <= KEY_READ_BYTES )) || { complain "$file is empty or longer than $KEY_READ_BYTES bytes: refused"; return 1; }
    text="$("$HEAD" -c "$KEY_READ_BYTES" <&"$descriptor"; printf x)"
    text="${text%x}"
    (( ${#text} == size )) || { complain "$file holds a byte the shell cannot keep: refused"; return 1; }
    [[ "$text" != *$'\n' ]] || text="${text%$'\n'}"
    [[ "$text" =~ $KEY_RE ]] || { complain "$file does not hold exactly one line of 1 to 128 letters and digits: refused"; return 1; }
    key_text="$text"
}

read_key() {
    local file="$1" descriptor status=0 secrets_facts secrets_kind secrets_owner secrets_mode
    key_text=""
    [[ -e "$SECRETS_DIR" || -L "$SECRETS_DIR" ]] || return 2
    [[ ! -L "$SECRETS_DIR" ]] || { complain "$SECRETS_DIR must be a root-owned directory with no group or other rights: refused"; return 1; }
    secrets_facts="$(stat -c '%F|%u|%a' -- "$SECRETS_DIR")" || return 1
    IFS='|' read -r secrets_kind secrets_owner secrets_mode <<<"$secrets_facts"
    [[ "$secrets_kind" == directory && "$secrets_owner" == "$OWNER_UID" ]] && (( (8#$secrets_mode & SECRETS_MODE_REFUSED) == 0 )) \
        || { complain "$SECRETS_DIR must be a root-owned directory with no group or other rights: refused"; return 1; }
    [[ -e "$file" || -L "$file" ]] || return 2
    [[ -f "$file" ]] || { complain "$file is not a regular file: refused"; return 1; }
    exec {descriptor}<"$file" || { complain "cannot open $file"; return 1; }
    read_key_descriptor "$file" "$descriptor" || status=1
    exec {descriptor}<&-
    return "$status"
}

load_key_or_skip() {
    local label="$1" file="$2" status=0
    read_key "$file" || status=$?
    if (( status == 2 )); then
        say "$label: skipped, $file is absent"
    fi
    return "$status"
}

polite_skip() {
    local stamp="$LOCK_DIR/last-$1" now modified age
    [[ -f "$stamp" && ! -L "$stamp" ]] || return 1
    now="$("$DATE" +%s)" || return 1
    modified="$(stat -c '%Y' -- "$stamp")" || return 1
    age=$((now - modified))
    (( age >= 0 && age < POLITE_SECONDS )) || return 1
    say "$1: skipped, fetched $age s ago (at most one fetch every $POLITE_SECONDS s)"
}

stamp_success() {
    local now
    now="$("$DATE" +%s)" || return 1
    touch -d "@$now" -- "$LOCK_DIR/last-$1"
}

require_header_line() {
    local label="$1" file="$2" expected="$3" text
    text="$("$HEAD" -c "$HEADER_SCAN_BYTES" -- "$file" | tr -d '\r')" || return 1
    grep -qxF -- "$expected" <<<"$text" || { complain "$label: the expected header line is absent (an error page?): the old file stays"; return 1; }
}

publish_intel() {
    local file_name="$1" own_copy="$3" file="$INTEL_DIR/$1" pin="$INTEL_DIR/$2" digest bytes fetched current_digest="" current_pin="" pin_temp
    digest="$(digest_of "$own_copy")" || return 1
    [[ ! -f "$file" ]] || current_digest="$(digest_of "$file")" || return 1
    [[ ! -f "$pin" ]] || current_pin="$("$HEAD" -n 1 <"$pin" | tr -d '\n')" || true
    if [[ "$digest" == "$current_digest" && "sha256 $digest" == "$current_pin" ]]; then
        say "$file_name: unchanged ($digest)"
    else
        bytes="$(stat -c '%s' -- "$own_copy")" || return 1
        fetched="$("$DATE" -u +%Y-%m-%dT%H:%M:%SZ)" || return 1
        pin_temp="$(new_temp)" || return 1
        printf 'sha256 %s\nbytes %s\nfetched %s\n' "$digest" "$bytes" "$fetched" >"$pin_temp"
        [[ "$digest" == "$current_digest" ]] || publish "$own_copy" "$file" || return 1
        publish "$pin_temp" "$pin" || return 1
        say "$file_name: written $bytes bytes, sha256 $digest"
    fi
}

fetch_feodo() {
    local own_copy
    polite_skip feodo && return 0
    say "feodo.csv: fetching $FEODO_URL"
    require_intel_dir || return 1
    refuse_unsafe_destination "$INTEL_DIR/feodo.csv" && refuse_unsafe_destination "$INTEL_DIR/feodo.pin" || return 1
    own_copy="$(new_temp)" || return 1
    stage_fetch "$FEODO_URL" "$FEODO_CAP_BYTES" "$SMALL_MAX_TIME_SECONDS" "$own_copy" || return 1
    require_status 200 feodo.csv || return 1
    require_header_line feodo.csv "$own_copy" "$FEODO_HEADER_LINE" || return 1
    publish_intel feodo.csv feodo.pin "$own_copy" || return 1
    stamp_success feodo
}

fetch_urlhaus() {
    local own_copy status=0 display_url="${URLHAUS_KEYED_URL//@KEY@/<key>}"
    polite_skip urlhaus && return 0
    load_key_or_skip urlhaus.csv "$ABUSECH_KEY_FILE" || status=$?
    (( status != 2 )) || return 0
    (( status == 0 )) || return 1
    say "urlhaus.csv: fetching $display_url"
    require_intel_dir || return 1
    refuse_unsafe_destination "$INTEL_DIR/urlhaus.csv" && refuse_unsafe_destination "$INTEL_DIR/urlhaus.pin" || return 1
    own_copy="$(new_temp)" || return 1
    stage_fetch_keyed "$display_url" "$URLHAUS_CAP_BYTES" "$URLHAUS_MAX_TIME_SECONDS" "$own_copy" abusech "$URLHAUS_KEYED_URL" || return 1
    require_status 200 urlhaus.csv || return 1
    require_header_line urlhaus.csv "$own_copy" "$URLHAUS_HEADER_LINE" || return 1
    publish_intel urlhaus.csv urlhaus.pin "$own_copy" || return 1
    stamp_success urlhaus
}

hex_text() {
    "$OD" -An -v -tx1 | tr -d ' \n'
}

require_single_member_zip() {
    local label="$1" file="$2" start end
    start="$("$HEAD" -c "$ZIP_START_BYTES" -- "$file" | hex_text)" || return 1
    end="$("$TAIL" -c "$ZIP_END_BYTES" -- "$file" | hex_text)" || return 1
    [[ "$start" == "$ZIP_START_HEX" && "$end" =~ $ZIP_END_RE ]] || { complain "$label: the download is not a whole zip archive of exactly one member: the old file stays"; return 1; }
}

unpack_threatfox() {
    local zip_copy="$1" own_copy="$2" status=0 size
    run_capped "$SMALL_MAX_TIME_SECONDS" "$zip_copy" "$own_copy" "$THREATFOX_CAP_BYTES" "$GZIP" -dc || status=1
    if (( status != 0 )); then
        size="$(stat -c '%s' -- "$own_copy")" || return 1
        if (( size > THREATFOX_CAP_BYTES )); then
            complain "threatfox.csv: the unpacked export passes its cap of $THREATFOX_CAP_BYTES bytes: the old file stays"
        else
            complain "threatfox.csv: the archive was not unpacked (gzip refused it, or its deadline passed): the old file stays"
        fi
    fi
    (( status == 0 ))
}

fetch_threatfox() {
    local zip_copy own_copy status=0 display_url="${THREATFOX_KEYED_URL//@KEY@/<key>}"
    polite_skip threatfox && return 0
    load_key_or_skip threatfox.csv "$ABUSECH_KEY_FILE" || status=$?
    (( status != 2 )) || return 0
    (( status == 0 )) || return 1
    say "threatfox.csv: fetching $display_url"
    require_intel_dir || return 1
    refuse_unsafe_destination "$INTEL_DIR/threatfox.csv" && refuse_unsafe_destination "$INTEL_DIR/threatfox.pin" || return 1
    zip_copy="$(new_temp)" && own_copy="$(new_temp)" || return 1
    stage_fetch_keyed "$display_url" "$THREATFOX_ZIP_CAP_BYTES" "$THREATFOX_MAX_TIME_SECONDS" "$zip_copy" abusech "$THREATFOX_KEYED_URL" || return 1
    require_status 200 threatfox.csv || return 1
    require_single_member_zip threatfox.csv "$zip_copy" || return 1
    unpack_threatfox "$zip_copy" "$own_copy" || return 1
    require_header_line threatfox.csv "$own_copy" "$THREATFOX_HEADER_LINE" || return 1
    publish_intel threatfox.csv threatfox.pin "$own_copy" || return 1
    stamp_success threatfox
}

otx_seconds() {
    local started="$1" limit="$2" remaining
    remaining=$((OTX_TOTAL_SECONDS - (SECONDS - started)))
    (( remaining > 0 )) || { complain "otx.json: the total deadline of $OTX_TOTAL_SECONDS s has passed"; return 1; }
    printf '%s' "$(( remaining < limit ? remaining : limit ))"
}

otx_page() {
    local url="$1" page_copy="$2" verdict_copy="$3" started="$4" expected_next="$5" seconds
    seconds="$(otx_seconds "$started" "$OTX_PAGE_SECONDS")" || return 1
    stage_fetch_keyed "$url" "$OTX_PAGE_CAP_BYTES" "$seconds" "$page_copy" otx "$url" || return 1
    require_status 200 otx.json || return 1
    seconds="$(otx_seconds "$started" "$JQ_SECONDS")" || return 1
    run_capped "$seconds" "$page_copy" "$verdict_copy" "$NEXT_CAP_BYTES" "$JQ" -ner --arg expected "$expected_next" "$OTX_PAGE_PROGRAM" \
        || { complain "otx.json: the page is not one JSON object with a readable next field: the old file stays"; return 1; }
}

fetch_otx() {
    local status=0 since page=1 finished=0 started="$SECONDS" total=1 size reserve url expected_next verdict joined page_copy next_copy
    polite_skip otx && return 0
    load_key_or_skip otx.json "$OTX_KEY_FILE" || status=$?
    (( status != 2 )) || return 0
    (( status == 0 )) || return 1
    say "otx.json: fetching $OTX_BASE_URL"
    require_intel_dir || return 1
    refuse_unsafe_destination "$INTEL_DIR/otx.json" && refuse_unsafe_destination "$INTEL_DIR/otx.pin" || return 1
    since="$("$DATE" -u -d "now - $OTX_WINDOW_DAYS days" +%Y-%m-%dT%H:%M:%S)" || return 1
    [[ "$since" =~ $OTX_SINCE_RE ]] || { complain "otx.json: the date text is not a plain UTC time: refused"; return 1; }
    since="${since//:/%3A}"
    url="$OTX_BASE_URL?limit=$OTX_PAGE_LIMIT&modified_since=$since"
    joined="$(new_temp)" && page_copy="$(new_temp)" && next_copy="$(new_temp)" || return 1
    printf '[' >"$joined"
    for page in $(seq 1 "$MAX_OTX_PAGES"); do
        (( finished == 0 )) || continue
        expected_next="$OTX_BASE_URL?limit=$OTX_PAGE_LIMIT&modified_since=$since&page=$((page + 1))"
        otx_page "$url" "$page_copy" "$next_copy" "$started" "$expected_next" || return 1
        verdict="$(<"$next_copy")"
        size="$(stat -c '%s' -- "$page_copy")" || return 1
        reserve=1
        (( page == 1 )) || reserve=2
        (( total + size + reserve <= OTX_DOCUMENT_CAP_BYTES )) || { complain "otx.json: the joined document would pass $OTX_DOCUMENT_CAP_BYTES bytes: the old file stays"; return 1; }
        (( page == 1 )) || printf ',' >>"$joined"
        cat -- "$page_copy" >>"$joined"
        total=$((total + size + reserve - 1))
        if [[ "$verdict" == last ]]; then
            finished=1
        elif (( page == MAX_OTX_PAGES )); then
            complain "otx.json: otx truncated at $MAX_OTX_PAGES pages: the old file stays"
            return 1
        elif [[ "$verdict" == more ]]; then
            url="$expected_next"
        else
            complain "otx.json: the verdict of page $page is neither last nor more: the old file stays"
            return 1
        fi
    done
    printf ']' >>"$joined"
    publish_intel otx.json otx.pin "$joined" || return 1
    stamp_success otx
}

run_feed() {
    if "$@"; then
        :
    else
        failures=$((failures + 1))
        complain "$* failed; the other feeds are still tried"
    fi
    key_text=""
    redact_errors=0
    remove_temps
}

reload_vuln() {
    (exec {lock_descriptor}>&-; clean "$TIMEOUT" -s KILL "$RELOAD_SECONDS" "$RELOAD" vuln <"$DEV_NULL") || { complain "reload.sh vuln failed: vuln reads the new files at its next round, or when it starts"; return 1; }
    say "sent SIGHUP to vuln: it reads the new pins and files at its next round (at most round_seconds later, 3600 by default), or restart it to start at once"
}

# stamp_run: the watch of the platform services tells when this file is too old. Written under the lock, only by a run in which nothing failed.
stamp_run() {
    rm -f -- "$STAMP_FILE.new" && "$DATE" -u +%Y%m%dT%H%M%SZ >"$STAMP_FILE.new" && mv -fT -- "$STAMP_FILE.new" "$STAMP_FILE" || { complain "$STAMP_FILE cannot be written"; return 1; }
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
run_feed fetch_feodo
run_feed fetch_urlhaus
run_feed fetch_threatfox
run_feed fetch_otx
if [[ "$changed" -eq 1 ]]; then
    run_feed reload_vuln
else
    say "nothing changed: no SIGHUP"
fi
if [[ "$failures" -ne 0 ]]; then
    complain "$failures step(s) failed"
    exit 1
fi
stamp_run || exit 1
say "done"
