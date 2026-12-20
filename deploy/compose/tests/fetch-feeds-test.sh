#!/usr/bin/env bash
# Usage: sudo fetch-feeds-test.sh [mutants]
# Runs a copy of fetch-feeds.sh in a scratch directory under target/ against a stub curl (fixtures with and without a good x-goog-hash), a stub setpriv, a stub docker and a scratch directory standing for the cgroup v2 root (stub mkdir, rmdir and tee).
# `mutants` runs the same checks against copies with one guard removed; each copy must fail at least one check.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$(dirname "$TESTS_DIR")/fetch-feeds.sh"
readonly TESTS_DIR SCRIPT
readonly FETCH_FEEDS_MUTANTS=(
    md5_compare_dropped
    md5_header_optional
    status_unchecked
    symlink_destination_allowed
    lock_dropped
    rerun_rewrites
    cap_unchecked
    location_unchecked
    max_time_dropped
    location_loosened
    setsid_dropped
    lock_fd_inherited
    watchdog_dropped
    uid_check_dropped
    timeout_dropped
    cleanup_before_lock
    hard_limits_dropped
    no_new_privs_dropped
    cleanup_rm_unconditional
    placement_dropped
    placement_root_pid
    placement_unchecked
    leaf_kill_dropped
    leaf_kill_unchecked
    leaf_empty_unchecked
    leaf_rmdir_ignored
    leaf_reap_after_child_dropped
    new_stage_guard_dropped
    stale_leaf_kept
    mkdir_failure_ignored
    kill_file_check_dropped
    fs_type_unchecked
    parent_unchecked
    outside_check_dropped
    watchdog_kill_dropped
    header_cap_raised
    reader_timeout_dropped
    reader_grace_dropped
    pgrep_timeout_dropped
    docker_timeout_dropped
    pgrep_timeout_masked
    sandbox_dropped
    ipc_dropped
    propagation_dropped
    mqueue_mount_dropped
    tmpfs_size_dropped
    tmpfs_inodes_dropped
    tmpfs_mount_unchecked
    mqueue_type_unchecked
    probe_dropped
    probe_extra_ignored
    probe_missing_ignored
    probe_status_any
    dispatch_after_trap
    unshare_check_dropped
    lock_target_dropped
    unshare_cwd_kept
    sandbox_cwd_kept
    sandbox_cwd_unchecked
    new_namespace_unchecked
)
readonly SMALL_CAP=2048
readonly HANG_GUARD_SECONDS=60
readonly READER_GRACE=4

mutant_expression() {
    case "$1" in
    md5_compare_dropped) printf '%s' 's/^    \[\[ "\$actual_md5" == "\$expected_md5" \]\] || .*$/    true/' ;;
    md5_header_optional) printf '%s' 's/\[\[ -n "\$tokens" \]\] || {.*$/true/; s/\[\[ "\${#md5s\[@\]}" -eq 1 \]\] || {.*$/true/; s/^    md5="\${md5s\[0\]}"$/    md5="${md5s[0]:-}"/' ;;
    status_unchecked) printf '%s' 's/^    \[\[ "\$lines" == 1 \]\] \&\& grep -qE .*$/    true/' ;;
    symlink_destination_allowed) printf '%s' 's/^    if \[\[ -e "\$1" || -L "\$1" \]\] \&\& ! check_file "\$1"; then$/    if false; then/' ;;
    lock_dropped) printf '%s' 's/^"\$FLOCK" -n .*$/true/' ;;
    rerun_rewrites) printf '%s' 's/^    if \[\[ "\$digest" == "\$current_digest" \&\& "\$digest" == "\$current_pin" \]\]; then$/    if false; then/; s/^    if \[\[ -f "\$destination" \]\] \&\& cmp -s .*$/    if false; then/' ;;
    cap_unchecked) printf '%s' 's/^    (( size <= cap )) || .*$/    true/' ;;
    location_unchecked) printf '%s' 's/^    \[\[ "\$count" == 1 \&\& "\$locations" =~ \$EPSS_LOCATION_RE \]\] || .*$/    true/' ;;
    max_time_dropped) printf '%s' 's/ --max-time "\$max_time"//' ;;
    location_loosened) printf '%s' "s/^readonly EPSS_LOCATION_RE=.*\$/readonly EPSS_LOCATION_RE='^epss_scores-.*'/" ;;
    setsid_dropped) printf '%s' 's/^            "\$SETSID" "\$SETPRIV"/            "$SETPRIV"/' ;;
    lock_fd_inherited) printf '%s' 's/^        exec {lock_descriptor}>&-$/        true/; s/(exec {lock_descriptor}>&-; /(/' ;;
    watchdog_dropped) printf '%s' 's/local budget=\$(( \$1 + WATCHDOG_GRACE_SECONDS ))/local budget=100000/' ;;
    placement_dropped) printf '%s' '/cgroup\.procs" || exit 1$/d' ;;
    placement_root_pid) printf '%s' 's/"\$BASHPID" >"\$CGROUP_LEAF/"$$" >"$CGROUP_LEAF/' ;;
    placement_unchecked) printf '%s' 's/cgroup\.procs" || exit 1$/cgroup.procs"/' ;;
    leaf_kill_dropped) printf '%s' 's/^    cgroup_kill || { complain "cannot write.*$/    true/' ;;
    leaf_kill_unchecked) printf '%s' 's/^    cgroup_kill || { complain "cannot write.*$/    cgroup_kill || true/' ;;
    leaf_empty_unchecked) printf '%s' "s/^    grep -qx 'populated 0' .*\$/    true/" ;;
    leaf_rmdir_ignored) printf '%s' 's/cgroup_empty \&\& "\$RMDIR" -- "\$CGROUP_LEAF" >"\$DEV_NULL" 2>&1;/cgroup_empty;/' ;;
    leaf_reap_after_child_dropped) printf '%s' 's/^    reap_leaf || failed=1$/    true/' ;;
    new_stage_guard_dropped) printf '%s' '/^new_stage() {$/{n;s/.*/    true/}' ;;
    stale_leaf_kept) printf '%s' '/^new_leaf() {$/{n;s/.*/    true/}' ;;
    mkdir_failure_ignored) printf '%s' 's/ || { complain "cannot create \$CGROUP_LEAF"; return 1; }/ || true/' ;;
    kill_file_check_dropped) printf '%s' 's/^    \[\[ -e "\$CGROUP_LEAF\/cgroup.kill" \]\] || .*$/    true/' ;;
    fs_type_unchecked) printf '%s' 's/^    \[\[ "\$type" == "\$CGROUP_FS_TYPE" \]\] || .*$/    true/' ;;
    parent_unchecked) printf '%s' 's/^    check_directory "\$CGROUP_PARENT" || .*$/    true/' ;;
    outside_check_dropped) printf '%s' 's/^    leaf_gone \&\& ! fetch_uid_has_processes$/    leaf_gone/' ;;
    watchdog_kill_dropped) printf '%s' 's/^        cgroup_kill || true$/        true/' ;;
    uid_check_dropped) printf '%s' 's/^refuse_shared_uid || exit 1$/true/' ;;
    timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$seconds" //' ;;
    cleanup_before_lock) printf '%s' 's/^prepare_lock || exit 1$/prepare_lock || exit 1; trap cleanup EXIT; prepare_directories || exit 1/' ;;
    hard_limits_dropped) printf '%s' 's/ulimit -u "\$FETCH_PROCESS_LIMIT" -f "\$HEADER_FSIZE_BLOCKS"/ulimit -S -u "$FETCH_PROCESS_LIMIT" -f "$HEADER_FSIZE_BLOCKS"/' ;;
    no_new_privs_dropped) printf '%s' 's/ --no-new-privs//g' ;;
    cleanup_rm_unconditional) printf '%s' 's/^    if reap_leaf; then$/    if true; then/' ;;
    reader_timeout_dropped) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD"/| "$HEAD"/g' ;;
    reader_grace_dropped) printf '%s' 's/^    reader_seconds=.*$/    reader_seconds=$seconds/' ;;
    pgrep_timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$PGREP_SECONDS" "\$PGREP"/"$PGREP"/' ;;
    docker_timeout_dropped) printf '%s' 's/clean "\$TIMEOUT" -s KILL "\$DOCKER_RELOAD_SECONDS" "\$DOCKER"/clean "$DOCKER"/' ;;
    pgrep_timeout_masked) printf '%s' 's/^    \[\[ "\$status" -ne 1 \]\]$/    [[ "$status" -eq 0 ]]/' ;;
    sandbox_dropped) printf '%s' 's/ "\$UNSHARE" --mount --ipc --propagation private -- "\$BASH_BIN" -p "\$SELF" "\$SANDBOX_MODE" -- \\$/ \\/; s/^            "\$SETSID"/            "$SETSID"/' ;;
    ipc_dropped) printf '%s' 's/--mount --ipc --propagation/--mount --propagation/' ;;
    propagation_dropped) printf '%s' 's/--ipc --propagation private -- "\$BASH_BIN"/--ipc -- "$BASH_BIN"/' ;;
    mqueue_mount_dropped) printf '%s' 's/^    "\$MOUNT" -n -t mqueue .*$/    true/' ;;
    tmpfs_size_dropped) printf '%s' 's/size=\$SANDBOX_TMPFS_SIZE,//' ;;
    tmpfs_inodes_dropped) printf '%s' 's/nr_inodes=\$SANDBOX_TMPFS_INODES,//' ;;
    tmpfs_mount_unchecked) printf '%s' 's/^        \[\[ "\$(sandbox_mount_type "\$target")" == tmpfs \]\] .*$/        true/' ;;
    mqueue_type_unchecked) printf '%s' 's/^    \[\[ "\$(sandbox_mount_type "\$MQUEUE_TARGET")" == mqueue \]\] .*$/    true/' ;;
    probe_dropped) printf '%s' 's/^    sandbox_preflight || return 1$/    true/' ;;
    probe_extra_ignored) printf '%s' 's/^    \[\[ -z "\$unexpected" \]\] .*$/    true/' ;;
    probe_missing_ignored) printf '%s' 's/grep -qxF -- "\$target" <<<"\$listing" || {.*$/true/' ;;
    probe_status_any) printf '%s' 's/^    child_accepted_status=1$/    child_accepted_status=2/' ;;
    dispatch_after_trap) printf '%s' 's/^\[\[ "\${1:-}" != "\$SANDBOX_MODE" \]\] .*$/true/; s/^trap cleanup EXIT$/trap cleanup EXIT; [[ "${1:-}" != "$SANDBOX_MODE" ]] || sandbox_child "$@" || exit 1/' ;;
    unshare_check_dropped) printf '%s' 's/^    \[\[ -x "\$UNSHARE" .*$/    true/' ;;
    lock_target_dropped) printf '%s' 's/^readonly SANDBOX_TARGETS=.*$/readonly SANDBOX_TARGETS=(\/tmp \/var\/tmp \/dev\/shm)/' ;;
    unshare_cwd_kept) printf '%s' '/^        cd \/ || exit 1$/d' ;;
    sandbox_cwd_kept) printf '%s' '/^    cd \/ || { complain "cannot enter/d' ;;
    sandbox_cwd_unchecked) printf '%s' 's/^    cd \/ || { complain "cannot enter.*$/    cd \/tmp || return 1/; /^    \[\[ "\$(pwd -P)" == \/ \]\].*$/d' ;;
    new_namespace_unchecked) printf '%s' '/^    \[\[ .*READLINK/,/new mount namespace: refusing/d' ;;
    header_cap_raised) printf '%s' 's/^readonly HEADER_CAP_BYTES=4096$/readonly HEADER_CAP_BYTES=60000/' ;;
    *) return 1 ;;
    esac
}

mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
exec 3>&2
work="$(mktemp -d "${CARGO_TARGET_DIR:-$PWD/target}/fetch-feeds-test.XXXXXX")"
readonly work
trap 'if [[ -z "${KEEP:-}" ]]; then rm -rf "$work"; fi' EXIT
chmod 0755 "$work"
failures=0
: >"$work/caller-stdin"

check() {
    if [[ "$2" == "$3" ]]; then
        printf 'ok: %s\n' "$1"
    else
        printf 'FAIL: %s (got %s, want %s)\n' "$1" "$2" "$3" >&2
        if [[ -n "${DEBUG:-}" ]]; then tail -n 8 "$work/err.log" >&2; fi
        failures=$((failures + 1))
    fi
}

md5_of() {
    openssl md5 -binary <"$1" | base64
}

make_fixtures() {
    local fixtures="$1"
    rm -rf "$fixtures"
    mkdir -p "$fixtures"
    local name
    for name in debian ubuntu; do
        printf 'archive-%s-%s\n' "$name" "$2" >"$fixtures/$name.body"
        printf 'HTTP/2 200 \r\ncontent-type: application/zip\r\nx-goog-hash: crc32c=RVRriQ==\r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$fixtures/$name.body")" >"$fixtures/$name.headers"
    done
    printf '{"vulnerabilities":[%s]}\n' "$2" >"$fixtures/kev.body"
    printf 'HTTP/2 200 \r\ncontent-type: application/json\r\n\r\n' >"$fixtures/kev.headers"
    : >"$fixtures/epss-redirect.body"
    printf 'HTTP/2 302 \r\nlocation: epss_scores-2026-12-18.csv.gz\r\n\r\n' >"$fixtures/epss-redirect.headers"
    printf '#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9 %s\n' "$2" | gzip -c >"$fixtures/epss-file.body"
    printf 'HTTP/2 200 \r\n\r\n' >"$fixtures/epss-file.headers"
}

install_stubs() {
    local stubs="$1"
    mkdir -p "$stubs"
    cat >"$stubs/curl" <<'STUB'
#!/bin/bash
set -eu
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
arguments=("$@")
mkdir -p "$STUB_DIR/calls"
(
    printf '%s\n' "${arguments[*]}" >"$STUB_DIR/calls/$$.curl"
    for descriptor in /proc/self/fd/*; do readlink "$descriptor"; done >"$STUB_DIR/calls/$$.fds" || true
    readlink /proc/self/fd/0 >"$STUB_DIR/calls/$$.stdin" || true
    printf '%s %s\n' "$(awk '{print $6}' /proc/self/stat)" "$$" >"$STUB_DIR/calls/$$.session"
    printf '%s %s\n' "$(ulimit -H -u)" "$(ulimit -H -f)" >"$STUB_DIR/calls/$$.limits"
)
header_file="" url=""
for ((i = 0; i < ${#arguments[@]}; i++)); do
    case "${arguments[i]}" in
    --dump-header) header_file="${arguments[i + 1]}" ;;
    esac
    url="${arguments[i]}"
done
case "$url" in
*/Debian/all.zip) name=debian ;;
*/Ubuntu/all.zip) name=ubuntu ;;
*known_exploited*) name=kev ;;
*epss_scores-current*) name=epss-redirect ;;
*csv.gz) name=epss-file ;;
*) exit 22 ;;
esac
[ ! -e "$STUB_DIR/fixtures/$name.fail" ] || exit 22
cp "$STUB_DIR/fixtures/$name.headers" "$header_file"
if [ -e "$STUB_DIR/fixtures/$name.fifo" ]; then rm -f "$header_file"; mkfifo "$header_file"; fi
if [ -e "$STUB_DIR/fixtures/$name.leftover" ]; then sleep 20 & echo $! >>"$STUB_DIR/leftover.pids"; fi
if [ -e "$STUB_DIR/fixtures/$name.holdpipes" ]; then sleep 20 & echo $! >>"$STUB_DIR/leftover.pids"; fi
if [ -e "$STUB_DIR/fixtures/$name.pgrephang" ]; then : >"$STUB_DIR/fixtures/pgrep.hang"; fi
if [ -e "$STUB_DIR/fixtures/$name.stuck" ]; then sleep 20 >/dev/null 2>&1 </dev/null & echo $! >>"$STUB_DIR/leftover.pids"; fi
cat "$STUB_DIR/fixtures/$name.body"
STUB
    cat >"$stubs/setpriv" <<'STUB'
#!/bin/bash
set -eu
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.setpriv"
pwd -P >"$STUB_DIR/calls/$$.setprivcwd"
while [[ "${1:-}" == --* ]]; do shift; done
exec "$@"
STUB
    cat >"$stubs/docker" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >>"$STUB_DIR/docker.log"
if [ -e "$STUB_DIR/fixtures/docker.hang" ]; then sleep 5; exit 0; fi
for descriptor in /proc/self/fd/*; do readlink "$descriptor"; done >>"$STUB_DIR/docker.fds" || true
STUB
    cat >"$stubs/mkdir" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
directory="${*: -1}"
if [ -e "$STUB_DIR/fixtures/mkdir.fail" ] && [ "${directory##*/}" = run ]; then exit 1; fi
/usr/bin/mkdir "$@" || exit 1
if [ "${directory##*/}" = run ]; then
    printf 'populated 0\n' >"$directory/cgroup.events"
    if [ -e "$STUB_DIR/fixtures/procs.unwritable" ]; then /usr/bin/mkdir "$directory/cgroup.procs"; else : >"$directory/cgroup.procs"; fi
    if [ ! -e "$STUB_DIR/fixtures/kill.absent" ]; then : >"$directory/cgroup.kill"; fi
fi
STUB
    cat >"$stubs/rmdir" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
directory="${*: -1}"
if [ -e "$STUB_DIR/fixtures/rmdir.busy" ]; then exit 1; fi
if [ -f "$directory/cgroup.procs" ]; then cat "$directory/cgroup.procs" >>"$STUB_DIR/procs.log"; fi
rm -rf "$directory"
STUB
    cat >"$stubs/tee" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
file="$1"
if [ -e "$STUB_DIR/fixtures/tee.fail" ]; then exit 1; fi
cat >"$file"
printf 'write %s\n' "$file" >>"$STUB_DIR/tee.log"
if [ "${file##*/}" = cgroup.kill ]; then
    directory="${file%/*}"
    if [ -e "$STUB_DIR/fixtures/kill.always" ] || { [ -e "$STUB_DIR/fixtures/kill.ineffective" ] && [ -s "$STUB_DIR/leftover.pids" ]; }; then
        printf 'populated 1\n' >"$directory/cgroup.events"
    else
        if [ ! -e "$STUB_DIR/fixtures/kill.outside" ]; then
            for pid in $(cat "$STUB_DIR/leftover.pids" 2>/dev/null); do
                if kill -KILL "$pid" 2>/dev/null; then printf 'killed %s\n' "$pid" >>"$STUB_DIR/killed.log"; fi
            done
        fi
        printf 'populated 0\n' >"$directory/cgroup.events"
    fi
fi
STUB
    cat >"$stubs/unshare" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.unshare"
pwd -P >"$STUB_DIR/calls/$$.unsharecwd"
if [ -e "$STUB_DIR/fixtures/unshare.fail" ]; then echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1; fi
position=0
for argument in "$@"; do
    position=$((position + 1))
    if [ "$argument" = -- ]; then break; fi
done
cd "$STUB_DIR"
if [ -e "$STUB_DIR/fixtures/unshare.nons" ]; then exec "${@:$((position + 1))}"; fi
exec /usr/bin/unshare --mount --propagation private -- "${@:$((position + 1))}"
STUB
    cat >"$stubs/mount" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$BASHPID.mount"
if [ -e "$STUB_DIR/fixtures/mount.fail" ] && [ "${*: -1}" = /var/tmp ]; then exit 1; fi
if [ -e "$STUB_DIR/fixtures/mount.failmq" ] && [ "${*: -1}" = /dev/mqueue ]; then exit 1; fi
exit 0
STUB
    cat >"$stubs/find" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/find.hang" ]; then sleep 20 >/dev/null 2>&1 </dev/null; fi
if [ -e "$STUB_DIR/fixtures/find.fail" ]; then exit 2; fi
if [ -e "$STUB_DIR/fixtures/find.nomq" ]; then printf '%s\n' /tmp /var/tmp /dev/shm /run/lock; else printf '%s\n' /tmp /var/tmp /dev/shm /run/lock /dev/mqueue; fi
if [ -e "$STUB_DIR/fixtures/find.extra" ]; then cat "$STUB_DIR/fixtures/find.extra"; fi
exit 1
STUB
    cat >"$stubs/stat" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
target="${*: -1}"
case "$target" in
/dev/mqueue) if [ -e "$STUB_DIR/fixtures/stat.wrongmq" ]; then echo ext4; else echo mqueue; fi ;;
/tmp | /var/tmp | /dev/shm | /run/lock) if [ -e "$STUB_DIR/fixtures/stat.wrong" ]; then echo ext4; else echo tmpfs; fi ;;
*) exec /usr/bin/stat "$@" ;;
esac
STUB
    cat >"$stubs/gzip" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/gzip.stuck" ]; then sleep 20 >/dev/null 2>&1 </dev/null & echo $! >>"$STUB_DIR/leftover.pids"; fi
exec /usr/bin/gzip "$@"
STUB
    cat >"$stubs/pgrep" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/pgrep.hang" ]; then
    for descriptor in /proc/self/fd/*; do number="${descriptor##*/}"; if [ "$number" -gt 2 ]; then eval "exec $number>&-"; fi; done
    sleep 5
    exit 1
fi
for pid in $(cat "$STUB_DIR/leftover.pids" 2>/dev/null); do
    state="$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null || true)"
    if [ -n "$state" ] && [ "$state" != Z ]; then exit 0; fi
done
exit 1
STUB
    cat >"$stubs/getent" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -e "$STUB_DIR/fixtures/passwd.entry" ]; then exit 0; fi
exit 2
STUB
    cat >"$stubs/timeout" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >"$STUB_DIR/calls/$$.timeout"
exec /usr/bin/timeout "$@"
STUB
    chmod 0755 "$stubs/timeout" "$stubs/curl" "$stubs/setpriv" "$stubs/docker" "$stubs/mkdir" "$stubs/rmdir" "$stubs/tee" "$stubs/gzip" "$stubs/pgrep" "$stubs/getent" "$stubs/unshare" "$stubs/mount" "$stubs/find" "$stubs/stat"
}

render_script() {
    local target="$1" mutant="${2:-}" stubs="$3"
    sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$work/compose\"|" \
        -e "s|^readonly LOCK_DIR=.*|readonly LOCK_DIR=$work/lock|" -e "s|^readonly LOCK_FILE=.*|readonly LOCK_FILE=$work/lock/lock|" \
        -e "s|^readonly STAGE_PARENT=.*|readonly STAGE_PARENT=$work/stage|" -e "s|^readonly STAGE_DIR=.*|readonly STAGE_DIR=$work/stage/stage|" \
        -e "s|^readonly FETCH_UID=.*|readonly FETCH_UID=0|" \
        -e "s|^readonly CURL=.*|readonly CURL=$stubs/curl|" -e "s|^readonly SETPRIV=.*|readonly SETPRIV=$stubs/setpriv|" \
        -e "s|^readonly DOCKER=.*|readonly DOCKER=$stubs/docker|" \
        -e "s|^readonly PGREP=.*|readonly PGREP=$stubs/pgrep|" -e "s|^readonly GETENT=.*|readonly GETENT=$stubs/getent|" \
        -e "s|^readonly SUBUID_FILE=.*|readonly SUBUID_FILE=$work/subuid|" -e "s|^readonly SUBGID_FILE=.*|readonly SUBGID_FILE=$work/subgid|" \
        -e "s|^readonly HEADERS_FILE=.*|readonly HEADERS_FILE=$work/lock/headers|" -e "s|^readonly ERROR_FILE=.*|readonly ERROR_FILE=$work/lock/errors|" \
        -e "s|^readonly HEADER_TIMEOUT_SECONDS=.*|readonly HEADER_TIMEOUT_SECONDS=1|" -e "s|^readonly WATCHDOG_GRACE_SECONDS=.*|readonly WATCHDOG_GRACE_SECONDS=1|" \
        -e "s|^readonly OSV_MAX_TIME_SECONDS=.*|readonly OSV_MAX_TIME_SECONDS=2|" -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=2|" \
        -e "s|^readonly CGROUP_WAIT_ATTEMPTS=.*|readonly CGROUP_WAIT_ATTEMPTS=3|" -e "s|^readonly CGROUP_WAIT_PAUSE_SECONDS=.*|readonly CGROUP_WAIT_PAUSE_SECONDS=0.05|" \
        -e "s|^readonly CGROUP_ROOT=.*|readonly CGROUP_ROOT=$work/cgroup|" -e "s|^readonly CGROUP_FS_TYPE=.*|readonly CGROUP_FS_TYPE=\${TEST_FS_TYPE:-$(stat -f -c %T "$work")}|" \
        -e "s|^readonly MKDIR=.*|readonly MKDIR=$stubs/mkdir|" -e "s|^readonly RMDIR=.*|readonly RMDIR=$stubs/rmdir|" -e "s|^readonly TEE=.*|readonly TEE=$stubs/tee|" \
        -e "s|^readonly PGREP_SECONDS=.*|readonly PGREP_SECONDS=1|" -e "s|^readonly READER_GRACE_SECONDS=.*|readonly READER_GRACE_SECONDS=$READER_GRACE|" \
        -e "s|^readonly DOCKER_RELOAD_SECONDS=.*|readonly DOCKER_RELOAD_SECONDS=1|" -e "s|^readonly TIMEOUT=.*|readonly TIMEOUT=$stubs/timeout|" -e "s|^readonly GZIP=.*|readonly GZIP=$stubs/gzip|" \
        -e "s|^readonly UNSHARE=.*|readonly UNSHARE=$stubs/unshare|" -e "s|^readonly MOUNT=.*|readonly MOUNT=$stubs/mount|" \
        -e "s|^readonly FIND=.*|readonly FIND=$stubs/find|" -e "s|^readonly STAT=.*|readonly STAT=$stubs/stat|" \
        -e "s|^readonly PROBE_FILE=.*|readonly PROBE_FILE=$work/lock/probe|" -e "s|^readonly PROBE_SECONDS=.*|readonly PROBE_SECONDS=2|" \
        -e "s|^readonly SANDBOX_OPTIONAL_TARGETS=.*|readonly SANDBOX_OPTIONAL_TARGETS=()|" \
        -e "s|^readonly OSV_CAP_BYTES=.*|readonly OSV_CAP_BYTES=\${TEST_OSV_CAP:-2147483648}|" \
        "$SCRIPT" >"$target"
    if [[ -n "$mutant" ]]; then
        cp -- "$target" "$target.plain"
        sed -i -e "$(mutant_expression "$mutant")" "$target"
        if cmp -s "$target.plain" "$target"; then
            printf 'FAIL: mutant %s changed nothing\n' "$mutant" >&3
            exit 1
        fi
    fi
    chmod 0755 "$target"
}

run_script() {
    local exit_status=0
    (cd "$work" && env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 STUB_DIR="$work/stubs" TEST_OSV_CAP="${TEST_OSV_CAP:-2147483648}" TEST_FS_TYPE="${TEST_FS_TYPE:-}" timeout -s KILL "$HANG_GUARD_SECONDS" /bin/bash -p "$work/compose/fetch-feeds.sh") \
        >"$work/out.log" 2>"$work/err.log" <"$work/caller-stdin" || exit_status=$?
    printf '%s' "$exit_status"
}

collect() {
    cat "$work/stubs/calls/"*".$1" >"$work/stubs/$2.log" 2>/dev/null || : >"$work/stubs/$2.log"
}

count_lines() {
    if [[ -f "$1" ]]; then wc -l <"$1" | tr -d ' '; else printf 0; fi
}

plant_leaf() {
    mkdir -p "$work/cgroup/ostyr-fetch-feeds/run"
    printf 'populated %s\n' "$1" >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.events"
    : >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.procs"
    : >"$work/cgroup/ostyr-fetch-feeds/run/cgroup.kill"
}

expect_refused_before_any_fetch() {
    local label="$1" message="$2" status curl_calls
    rm -rf "$work/stubs/calls" "$work/stubs/docker.log"
    status="$(run_script)"
    curl_calls="$(find "$work/stubs/calls" -name '*.curl' 2>/dev/null | wc -l | tr -d ' ')"
    check "$label: exit non-zero" "$status" 1
    check "$label: named" "$(grep -c -F -e "$message" "$work/err.log")" 1
    check "$label: no download was attempted" "$curl_calls" 0
}

sandbox_refusals() {
    local fixtures="$work/stubs/fixtures"
    make_fixtures "$fixtures" sandbox
    : >"$fixtures/unshare.fail"
    expect_refused_before_any_fetch "unshare failing" "unshare failed: Operation not permitted"
    rm -f "$fixtures/unshare.fail"
    sed -i "s|^readonly UNSHARE=.*|readonly UNSHARE=$work/missing/unshare|" "$work/compose/fetch-feeds.sh"
    expect_refused_before_any_fetch "unshare missing" "is missing: cannot create a private mount and IPC namespace for uid"
    sed -i "s|^readonly UNSHARE=.*|readonly UNSHARE=$work/stubs/unshare|" "$work/compose/fetch-feeds.sh"
    : >"$fixtures/unshare.nons"
    expect_refused_before_any_fetch "a sandbox mode outside a new mount namespace" "the sandbox mode runs outside a new mount namespace: refusing to run"
    rm -f "$fixtures/unshare.nons"
    : >"$fixtures/mount.fail"
    expect_refused_before_any_fetch "a failing tmpfs mount" "cannot mount a private tmpfs over /var/tmp: refusing to run"
    rm -f "$fixtures/mount.fail"
    : >"$fixtures/mount.failmq"
    expect_refused_before_any_fetch "a failing mqueue mount" "cannot mount a private mqueue over /dev/mqueue: refusing to run"
    rm -f "$fixtures/mount.failmq"
    : >"$fixtures/stat.wrong"
    expect_refused_before_any_fetch "a target that is not a tmpfs after the mount" "is not a private tmpfs after the mount: refusing to run"
    rm -f "$fixtures/stat.wrong"
    : >"$fixtures/stat.wrongmq"
    expect_refused_before_any_fetch "a mqueue that is not an mqueue after the mount" "is not a private mqueue after the mount: refusing to run"
    rm -f "$fixtures/stat.wrongmq"
    printf '%s\n' '/srv/other' >"$fixtures/find.extra"
    expect_refused_before_any_fetch "a directory the uid can write outside the mounts" "uid 0 can write /srv/other outside its private mounts: refusing to run"
    rm -f "$fixtures/find.extra"
    : >"$fixtures/find.nomq"
    expect_refused_before_any_fetch "a private mount the probe does not see" "the private mount over /dev/mqueue is not seen by uid"
    rm -f "$fixtures/find.nomq"
    : >"$fixtures/find.fail"
    expect_refused_before_any_fetch "a probe that fails" "or its writable directories could not be listed: refusing to run"
    rm -f "$fixtures/find.fail"
    : >"$fixtures/find.hang"
    expect_refused_before_any_fetch "a probe that hangs" "or its writable directories could not be listed: refusing to run"
    rm -f "$fixtures/find.hang"
    printf 'weird\001dir\n' >"$fixtures/find.extra"
    expect_refused_before_any_fetch "an unprintable path is shown with a placeholder" "uid 0 can write weird?dir outside its private mounts: refusing to run"
    rm -f "$fixtures/find.extra"
    check "a clean probe lets the run through" "$(run_script)" 0
}

run_all() {
    local mutant="${1:-}" status
    rm -rf "$work/compose" "$work/lock" "$work/stage" "$work/stubs" "$work/subuid" "$work/subgid" "$work/cgroup"
    mkdir -p "$work/compose/feeds" "$work/cgroup"
    chmod 0755 "$work/compose/feeds"
    install_stubs "$work/stubs"
    render_script "$work/compose/fetch-feeds.sh" "$mutant" "$work/stubs"
    make_fixtures "$work/stubs/fixtures" one
    local feeds="$work/compose/feeds"

    status="$(run_script)"
    check "first run exits 0" "$status" 0
    check "debian archive written" "$(cat "$feeds/osv-debian.zip" 2>/dev/null)" "$(cat "$work/stubs/fixtures/debian.body")"
    check "debian pin is the sha256 of the written file" "$(cat "$feeds/osv-debian.sha256" 2>/dev/null)" "$(sha256sum "$feeds/osv-debian.zip" | cut -d' ' -f1)"
    check "ubuntu pin is the sha256 of the written file" "$(cat "$feeds/osv-ubuntu.sha256" 2>/dev/null)" "$(sha256sum "$feeds/osv-ubuntu.zip" | cut -d' ' -f1)"
    check "kev written" "$(cat "$feeds/kev.json" 2>/dev/null)" "$(cat "$work/stubs/fixtures/kev.body")"
    check "epss gunzipped" "$(sed -n 2p "$feeds/epss.csv" 2>/dev/null)" "cve,epss,percentile"
    check "archive mode 0644" "$(stat -c %a "$feeds/osv-debian.zip" 2>/dev/null)" 644
    check "no temporary file left" "$(find "$feeds" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "one SIGHUP sent" "$(grep -c 'compose kill -s HUP vuln' "$work/stubs/docker.log" 2>/dev/null || true)" 1
    collect curl curl
    collect fds fds
    collect stdin stdin
    collect session session
    collect limits limits
    collect setpriv setpriv
    check "curl starts with --disable" "$(awk '{print $1}' "$work/stubs/curl.log" | sort -u | tr '\n' ' ')" "--disable "
    check "every curl call refuses redirects and plain http" "$(grep -c -e '--proto =https --tlsv1.2 --max-redirs 0' "$work/stubs/curl.log")" "$(count_lines "$work/stubs/curl.log")"
    check "kev call sends the browser agent" "$(grep -c -e '--user-agent Mozilla' "$work/stubs/curl.log")" 1
    check "every curl call has a --max-time" "$(grep -c -e '--max-time [0-9]' "$work/stubs/curl.log")" "$(count_lines "$work/stubs/curl.log")"
    check "no curl call inherits the lock descriptor" "$(grep -c "$work/lock/lock" "$work/stubs/fds.log")" 0
    check "the docker call does not inherit the lock descriptor" "$(grep -c "$work/lock/lock" "$work/stubs/docker.fds")" 0
    check "every curl call reads /dev/null" "$(sort -u "$work/stubs/stdin.log")" /dev/null
    check "every curl call is a session leader" "$(awk '$1 == $2' "$work/stubs/session.log" | wc -l | tr -d ' ')" "$(count_lines "$work/stubs/session.log")"

    check "every uid child has the hard limits (processes, file size)" "$(sort -u "$work/stubs/limits.log")" "64 64"
    check "every setpriv call drops groups, capabilities and privileges" "$(grep -c -e '--clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs' "$work/stubs/setpriv.log")" "$(count_lines "$work/stubs/setpriv.log")"
    check "every child is written to the leaf's cgroup.procs by its own subshell (one pid each, the pid of its timeout)" \
        "$(while read -r pid; do grep -c 'setsid' "$work/stubs/calls/$pid.timeout" 2>/dev/null || true; done <"$work/stubs/procs.log" | sort -u | tr '\n' ' ')" "1 "
    check "one pid is written for every uid child" "$(count_lines "$work/stubs/procs.log")" "$(count_lines "$work/stubs/curl.log" | awk '{print $1 + 0}' | awk -v headers="$(grep -c . "$work/stubs/curl.log")" '{print $1 + headers + 2}')"
    check "no leaf is left" "$(find "$work/cgroup" -mindepth 2 | wc -l | tr -d ' ')" 0

    collect timeout timeouts
    local child_min child_max reader_min reader_max
    child_min="$(grep -F 'setsid' "$work/stubs/timeouts.log" | awk '{print $3}' | sort -n | head -n 1)"
    child_max="$(grep -F 'setsid' "$work/stubs/timeouts.log" | awk '{print $3}' | sort -n | tail -n 1)"
    reader_min="$(awk '$4 ~ /\/head$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | head -n 1)"
    reader_max="$(awk '$4 ~ /\/head$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | tail -n 1)"
    check "every reader deadline is its child's max-time plus the grace (min)" "$reader_min" "$((child_min + READER_GRACE))"
    check "every reader deadline is its child's max-time plus the grace (max)" "$reader_max" "$((child_max + READER_GRACE))"
    check "every reader runs under a timeout" "$(awk '$4 ~ /\/head$/' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')" "$(( $(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l) * 2 ))"

    local placed_pid placed_count placed_ok=0 children
    children="$(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')"
    for placed_pid in $(cat "$work/stubs/procs.log" 2>/dev/null); do
        placed_count="$(grep -c 'setsid' "$work/stubs/calls/$placed_pid.timeout" 2>/dev/null || true)"
        placed_ok=$((placed_ok + ${placed_count:-0}))
    done
    check "every pid written to the leaf is the pid of a uid child's timeout" "$placed_ok" "$children"
    check "one pid is written per uid child" "$(count_lines "$work/stubs/procs.log")" "$(grep -F 'setsid' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')"
    check "the leaf is killed once per uid child and once at the start probe" "$(grep -c 'cgroup.kill' "$work/stubs/tee.log")" "$((children + 1))"

    collect unshare unshare
    collect unsharecwd unsharecwd
    collect setprivcwd setprivcwd
    check "every unshare starts from the root directory, not the caller's" "$(sort -u "$work/stubs/unsharecwd.log" | tr '\n' ' ')" "/ "
    check "every uid child runs from the root directory" "$(sort -u "$work/stubs/setprivcwd.log" | tr '\n' ' ')" "/ "
    collect mount mount
    local all_children_namespaced
    all_children_namespaced="$(grep -c -x -e '--mount --ipc --propagation private -- /bin/bash -p .*/compose/fetch-feeds.sh --sandbox-child -- /usr/bin/setsid .*setpriv .*' "$work/stubs/unshare.log" 2>/dev/null || true)"
    check "every uid child (probe included) runs through unshare --mount --ipc --propagation private" "$all_children_namespaced" "$children"
    check "no uid child is started outside the sandbox mode" "$(count_lines "$work/stubs/unshare.log")" "$children"
    check "every child mounts a capped tmpfs over each of the four targets" "$(grep -c -x -e '-n -t tmpfs -o size=64m,nr_inodes=4096,mode=1777,nosuid,nodev,noexec tmpfs /\(tmp\|var/tmp\|dev/shm\|run/lock\)' "$work/stubs/mount.log")" "$((children * 4))"
    check "every child mounts a private mqueue" "$(grep -c -x -e '-n -t mqueue -o nosuid,nodev,noexec mqueue /dev/mqueue' "$work/stubs/mount.log")" "$children"

    local inode_before
    inode_before="$(stat -c %i "$feeds/osv-debian.zip" 2>/dev/null)"
    status="$(run_script)"
    check "rerun exits 0" "$status" 0
    check "rerun rewrites nothing" "$(stat -c %i "$feeds/osv-debian.zip" 2>/dev/null)" "$inode_before"
    check "rerun sends no second SIGHUP" "$(count_lines "$work/stubs/docker.log")" 1

    make_fixtures "$work/stubs/fixtures" two
    printf 'corrupt\n' >"$work/stubs/fixtures/debian.body"
    local old_debian new_ubuntu
    old_debian="$(cat "$feeds/osv-debian.zip")"
    status="$(run_script)"
    check "corrupted archive: exit non-zero" "$status" 1
    check "corrupted archive: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"
    check "corrupted archive: old pin stays" "$(cat "$feeds/osv-debian.sha256")" "$(sha256sum "$feeds/osv-debian.zip" | cut -d' ' -f1)"
    check "corrupted archive: named error" "$(grep -c 'differs from x-goog-hash' "$work/err.log")" 1
    new_ubuntu="$(cat "$feeds/osv-ubuntu.zip")"
    check "corrupted archive: the other feeds were still tried" "$new_ubuntu" "$(cat "$work/stubs/fixtures/ubuntu.body")"
    check "corrupted archive: SIGHUP for the others" "$(count_lines "$work/stubs/docker.log")" 2

    make_fixtures "$work/stubs/fixtures" three
    printf 'HTTP/2 200 \r\ncontent-type: application/zip\r\n\r\n' >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "missing x-goog-hash: exit non-zero" "$status" 1
    check "missing x-goog-hash: named error" "$(grep -c 'no x-goog-hash header' "$work/err.log")" 1
    check "missing x-goog-hash: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" four
    printf 'HTTP/2 302 \r\nlocation: https://evil.example/all.zip\r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "redirect for an archive: exit non-zero" "$status" 1
    check "redirect for an archive: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" five
    printf 'HTTP/2 302 \r\nlocation: https://evil.example/x.csv.gz\r\n\r\n' >"$work/stubs/fixtures/epss-redirect.headers"
    local old_epss
    old_epss="$(cat "$feeds/epss.csv")"
    status="$(run_script)"
    check "epss redirect to another host: exit non-zero" "$status" 1
    check "epss redirect to another host: old file stays" "$(cat "$feeds/epss.csv")" "$old_epss"

    make_fixtures "$work/stubs/fixtures" fiveb
    printf 'HTTP/2 302 \r\nlocation: epss_scores-anything.csv.gz\r\n\r\n' >"$work/stubs/fixtures/epss-redirect.headers"
    status="$(run_script)"
    check "epss redirect to an undated name: exit non-zero" "$status" 1
    check "epss redirect to an undated name: old file stays" "$(cat "$feeds/epss.csv")" "$old_epss"

    make_fixtures "$work/stubs/fixtures" six
    rm -f "$feeds/osv-ubuntu.zip"
    ln -s "$work/victim" "$feeds/osv-ubuntu.zip"
    status="$(run_script)"
    check "symlink at a feed path: exit non-zero" "$status" 1
    check "symlink at a feed path: target never written" "$(test -e "$work/victim" && echo written || echo absent)" absent
    rm -f "$feeds/osv-ubuntu.zip"

    make_fixtures "$work/stubs/fixtures" seven
    : >"$work/stubs/fixtures/kev.fail"
    status="$(run_script)"
    check "a failed download: exit non-zero" "$status" 1
    rm -f "$work/stubs/fixtures/kev.fail"

    make_fixtures "$work/stubs/fixtures" eight
    TEST_OSV_CAP=$SMALL_CAP
    head -c $((SMALL_CAP + 100)) /dev/zero | tr '\0' 'a' >"$work/stubs/fixtures/debian.body"
    printf 'HTTP/2 200 \r\nx-goog-hash: md5=%s\r\n\r\n' "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "a body over the cap: exit non-zero" "$status" 1
    check "a body over the cap: named" "$(grep -c 'over its cap' "$work/err.log")" 1
    TEST_OSV_CAP=2147483648

    make_fixtures "$work/stubs/fixtures" nine
    mkdir -p "$work/lock" "$work/stage/stage"
    : >"$feeds/.fetch-feeds.keep"
    : >"$work/stage/stage/marker"
    (
        exec 8>"$work/lock/lock"
        flock -n 8
        status="$(run_script)"
        printf '%s' "$status" >"$work/locked.status"
    )
    check "a concurrent run is refused" "$(cat "$work/locked.status")" 1
    check "a concurrent run is named" "$(grep -c 'holds' "$work/err.log")" 1
    check "a refused run deletes no temporary file" "$(test -e "$feeds/.fetch-feeds.keep" && echo kept || echo deleted)" kept
    check "a refused run deletes no stage" "$(test -e "$work/stage/stage/marker" && echo kept || echo deleted)" kept
    rm -f "$feeds/.fetch-feeds.keep"

    local old_kev
    make_fixtures "$work/stubs/fixtures" ten
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.fifo"
    status="$(run_script)"
    check "a FIFO at headers: exit non-zero" "$status" 1
    check "a FIFO at headers: named" "$(grep -c 'headers of .* could not be read' "$work/err.log")" 1
    check "a FIFO at headers: old file stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kev.fifo"
    status="$(run_script)"
    check "after a FIFO the lock is free again" "$status" 0

    make_fixtures "$work/stubs/fixtures" eleven
    : >"$work/stubs/fixtures/kev.leftover"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a child left holding the pipe: the run ends" "$status" 0
    check "a child left holding the pipe: it was killed by the leaf write" "$(count_lines "$work/stubs/killed.log" | awk '{print ($1 >= 1)}')" 1
    check "a child left holding the pipe: none is left" "$("$work/stubs/pgrep" >/dev/null && echo alive || echo gone)" gone
    rm -f "$work/stubs/fixtures/kev.leftover"

    make_fixtures "$work/stubs/fixtures" twelve
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a child that survives the kill: exit non-zero" "$status" 1
    check "a child that survives the kill: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a child that survives the kill: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a child that survives the kill: the stage is kept, not removed" "$(test -e "$work/stage/stage/headers" && echo kept || echo removed)" kept
    check "a child that survives the kill: the populated leaf stays" "$(test -d "$work/cgroup/ostyr-fetch-feeds/run" && echo kept || echo removed)" kept
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a populated leaf the next run kills, removes it and succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" lastchild
    old_epss="$(cat "$feeds/epss.csv")"
    : >"$work/stubs/fixtures/gzip.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a leftover of the last child of a feed that the kill does not empty: exit non-zero" "$status" 1
    check "a leftover of the last child of a feed: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leftover of the last child of a feed: the feed is not published" "$(cat "$feeds/epss.csv")" "$old_epss"
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/gzip.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after it the next run kills the leaf and succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" stopper
    : >"$work/stubs/fixtures/kev.stuck"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a stopper left in the leaf is killed by the root write: the feed succeeds" "$status" 0
    check "a stopper left in the leaf: it was killed" "$(count_lines "$work/stubs/killed.log" | awk '{print ($1 >= 1)}')" 1
    check "a stopper left in the leaf: kev written" "$(cat "$feeds/kev.json")" "$(cat "$work/stubs/fixtures/kev.body")"
    check "a stopper left in the leaf: no leaf is left" "$(find "$work/cgroup" -mindepth 2 | wc -l | tr -d ' ')" 0
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/leftover.pids"

    make_fixtures "$work/stubs/fixtures" staleleaf
    plant_leaf 1
    : >"$work/stubs/fixtures/kill.always"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a populated leaf at start that stays populated: exit non-zero" "$status" 1
    check "a populated leaf at start: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a populated leaf at start: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    check "a populated leaf at start: the old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kill.always"
    status="$(run_script)"
    check "a populated leaf at start that the kill empties: the run succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" outside
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.outside"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a process of the uid outside the leaf: exit non-zero" "$status" 1
    check "a process of the uid outside the leaf: named" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a process of the uid outside the leaf: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a process of the uid outside the leaf: it is never killed by the script" "$(count_lines "$work/stubs/killed.log")" 0
    status="$(run_script)"
    check "a process of the uid outside the leaf at start: refused" "$status" 1
    check "a process of the uid outside the leaf at start: named" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a process of the uid outside the leaf at start: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.outside" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a process outside the leaf is gone the run succeeds" "$status" 0

    make_fixtures "$work/stubs/fixtures" cgrouprefusals
    TEST_FS_TYPE=hybrid
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a host without cgroup v2: refused" "$status" 1
    check "a host without cgroup v2: named" "$(grep -c 'is not a cgroup v2 mount' "$work/err.log")" 1
    check "a host without cgroup v2: no feed was fetched" "$(grep -c 'fetching' "$work/out.log")" 0
    TEST_FS_TYPE=
    : >"$work/stubs/fixtures/mkdir.fail"
    status="$(run_script)"
    check "a leaf that cannot be made: refused" "$status" 1
    check "a leaf that cannot be made: named" "$(grep -c 'cannot create .*/run' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leaf that cannot be made: no feed was written" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/mkdir.fail"
    : >"$work/stubs/fixtures/kill.absent"
    status="$(run_script)"
    check "a leaf without cgroup.kill: refused" "$status" 1
    check "a leaf without cgroup.kill: named" "$(grep -c 'has no cgroup.kill' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a leaf without cgroup.kill: no feed was written" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/kill.absent"
    : >"$work/stubs/fixtures/tee.fail"
    status="$(run_script)"
    check "a cgroup.kill that cannot be written: exit non-zero" "$status" 1
    check "a cgroup.kill that cannot be written: named" "$(grep -c 'cannot write .*cgroup.kill' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a cgroup.kill that cannot be written: the old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/tee.fail"
    : >"$work/stubs/fixtures/rmdir.busy"
    status="$(run_script)"
    check "a leaf that cannot be removed: exit non-zero" "$status" 1
    check "a leaf that cannot be removed: named" "$(grep -c 'is still populated or uid' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    rm -f "$work/stubs/fixtures/rmdir.busy"
    status="$(run_script)"
    check "after a leaf that could not be removed the next run succeeds" "$status" 0
    : >"$work/stubs/fixtures/procs.unwritable"
    local curl_before
    curl_before="$(ls "$work/stubs/calls/"*.curl 2>/dev/null | wc -l | tr -d ' ')"
    status="$(run_script)"
    check "a cgroup.procs that cannot be written: exit non-zero" "$status" 1
    check "a cgroup.procs that cannot be written: no uid child ran" "$(ls "$work/stubs/calls/"*.curl 2>/dev/null | wc -l | tr -d ' ')" "$curl_before"
    rm -f "$work/stubs/fixtures/procs.unwritable"
    status="$(run_script)"
    check "after a cgroup.procs that could not be written the next run succeeds" "$status" 0
    chmod 0777 "$work/cgroup/ostyr-fetch-feeds"
    status="$(run_script)"
    check "a group or other writable cgroup parent: refused" "$status" 1
    check "a group or other writable cgroup parent: named" "$(grep -c 'is not a root-owned directory' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    chmod 0700 "$work/cgroup/ostyr-fetch-feeds"

    make_fixtures "$work/stubs/fixtures" held
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.holdpipes"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a survivor holding the pipes: the run ends and fails" "$status" 1
    check "a survivor holding the pipes: the reader deadline is named" "$(grep -cE 'child or reader failed \(status [0-9]+, (124|137)' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a survivor holding the pipes: the old feed is byte-identical" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a survivor holding the pipes: no temporary file left" "$(find "$feeds" -name '.fetch-feeds.*' | wc -l | tr -d ' ')" 0
    check "a survivor holding the pipes: the next feed is still tried" "$(grep -c 'epss.csv: fetching' "$work/out.log")" 1
    check "a survivor holding the pipes: the next feed fails by name" "$(grep -c 'fetch_epss failed' "$work/err.log")" 1
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.holdpipes" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a held pipe the lock is free again" "$status" 0

    make_fixtures "$work/stubs/fixtures" heldkilled
    : >"$work/stubs/fixtures/kev.holdpipes"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a survivor holding the pipes is killed by the leaf write: the feed succeeds" "$status" 0
    check "a survivor holding the pipes is killed by the leaf write: kev written" "$(cat "$feeds/kev.json")" "$(cat "$work/stubs/fixtures/kev.body")"
    rm -f "$work/stubs/fixtures/kev.holdpipes" "$work/stubs/leftover.pids"


    make_fixtures "$work/stubs/fixtures" pgreph
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.pgrephang"
    status="$(run_script)"
    check "a stopped pgrep counts as unsettled: exit non-zero" "$status" 1
    check "a stopped pgrep: failed by name" "$(grep -c 'still has processes after' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a stopped pgrep: old feed stays" "$(cat "$feeds/kev.json")" "$old_kev"
    rm -f "$work/stubs/fixtures/pgrep.hang" "$work/stubs/fixtures/kev.pgrephang"
    status="$(run_script)"
    check "after a stopped pgrep the lock is free again" "$status" 0

    make_fixtures "$work/stubs/fixtures" dockerh
    : >"$work/stubs/fixtures/docker.hang"
    status="$(run_script)"
    check "a stopped docker reload: exit non-zero" "$status" 1
    check "a stopped docker reload: named" "$(grep -c 'docker compose kill -s HUP vuln failed' "$work/err.log")" 1
    rm -f "$work/stubs/fixtures/docker.hang"

    make_fixtures "$work/stubs/fixtures" twelvec
    old_debian="$(cat "$feeds/osv-debian.zip")"
    local long_header
    long_header="$(head -c 5000 /dev/zero | tr '\0' a)"
    printf 'HTTP/2 200 \r\nx-padding: %s\r\nx-goog-hash: md5=%s\r\n\r\n' "$long_header" "$(md5_of "$work/stubs/fixtures/debian.body")" >"$work/stubs/fixtures/debian.headers"
    status="$(run_script)"
    check "headers over their cap lose the md5: exit non-zero" "$status" 1
    check "headers over their cap: old file stays" "$(cat "$feeds/osv-debian.zip")" "$old_debian"

    make_fixtures "$work/stubs/fixtures" thirteen
    : >"$work/stubs/fixtures/passwd.entry"
    status="$(run_script)"
    check "a uid with a passwd entry is refused" "$status" 1
    check "a uid with a passwd entry: named" "$(grep -c 'is dedicated to this script' "$work/err.log")" 1
    rm -f "$work/stubs/fixtures/passwd.entry"
    printf 'someone:0:65536\n' >"$work/subuid"
    status="$(run_script)"
    check "a uid inside a subuid range is refused" "$status" 1
    rm -f "$work/subuid"

    chmod 0777 "$feeds"
    status="$(run_script)"
    check "a world-writable feeds directory is refused" "$status" 1
    chmod 0755 "$feeds"

    sandbox_refusals
}

if [[ "${1:-}" == mutants ]]; then
    survivors=0
    for mutant in "${FETCH_FEEDS_MUTANTS[@]}"; do
        [[ -z "${ONLY_MUTANT:-}" || " $ONLY_MUTANT " == *" $mutant "* ]] || continue
        failures=0
        run_all "$mutant" >"$work/mutant.log" 2>&1 || true
        if [[ "$failures" -eq 0 && "$(grep -c '^FAIL' "$work/mutant.log" || true)" -eq 0 ]]; then
            printf 'SURVIVED: %s\n' "$mutant" >&2
            survivors=$((survivors + 1))
        else
            printf 'killed: %s by %s\n' "$mutant" "$(grep -m1 '^FAIL' "$work/mutant.log" | cut -c1-90)"
        fi
    done
    [[ "$survivors" -eq 0 ]]
else
    run_all
    [[ "$failures" -eq 0 ]]
fi
