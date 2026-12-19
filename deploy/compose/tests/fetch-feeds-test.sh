#!/usr/bin/env bash
# Usage: sudo fetch-feeds-test.sh [mutants]
# Runs a copy of fetch-feeds.sh in a scratch directory under target/ against a stub curl (fixtures with and without a good x-goog-hash), a stub setpriv and a stub docker.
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
    sweep_after_child_dropped
    uid_check_dropped
    timeout_dropped
    cleanup_before_lock
    sweep_timeout_dropped
    sweep_stdin_open
    hard_limits_dropped
    no_new_privs_dropped
    cleanup_rm_unconditional
    header_cap_raised
    reader_timeout_dropped
    reader_grace_dropped
    watchdog_single_call
    pgrep_timeout_dropped
    docker_timeout_dropped
    pgrep_timeout_masked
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
    setsid_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$seconds" "\$SETSID" /"$TIMEOUT" -s KILL "$seconds" /' ;;
    lock_fd_inherited) printf '%s' 's/^        exec {lock_descriptor}>&-$/        true/; s/(exec {lock_descriptor}>&-; /(/' ;;
    watchdog_dropped) printf '%s' 's/local budget=\$(( \$1 + WATCHDOG_GRACE_SECONDS ))/local budget=100000/' ;;
    sweep_after_child_dropped) printf '%s' '/^    stop_watchdog$/{n;d}' ;;
    uid_check_dropped) printf '%s' 's/^refuse_shared_uid || exit 1$/true/' ;;
    timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$seconds" //' ;;
    cleanup_before_lock) printf '%s' 's/^prepare_lock || exit 1$/prepare_lock || exit 1; trap cleanup EXIT; prepare_directories || exit 1/' ;;
    sweep_timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$SWEEP_ROUND_SECONDS" //' ;;
    sweep_stdin_open) printf '%s' 's/ 2>&1 <"\$DEV_NULL" || status=/ 2>\&1 || status=/' ;;
    hard_limits_dropped) printf '%s' 's/ulimit -u "\$FETCH_PROCESS_LIMIT" -f "\$HEADER_FSIZE_BLOCKS"/ulimit -S -u "$FETCH_PROCESS_LIMIT" -f "$HEADER_FSIZE_BLOCKS"/' ;;
    no_new_privs_dropped) printf '%s' 's/ --no-new-privs//g' ;;
    cleanup_rm_unconditional) printf '%s' 's/^    if sweep_fetch_uid; then$/    if true; then/' ;;
    reader_timeout_dropped) printf '%s' 's/| "\$TIMEOUT" -s KILL "\$reader_seconds" "\$HEAD"/| "$HEAD"/g' ;;
    reader_grace_dropped) printf '%s' 's/^    reader_seconds=.*$/    reader_seconds=$seconds/' ;;
    watchdog_single_call) printf '%s' 's/^        sweep_fetch_uid || true$/        sweep_once/' ;;
    pgrep_timeout_dropped) printf '%s' 's/"\$TIMEOUT" -s KILL "\$PGREP_SECONDS" "\$PGREP"/"$PGREP"/' ;;
    docker_timeout_dropped) printf '%s' 's/clean "\$TIMEOUT" -s KILL "\$DOCKER_RELOAD_SECONDS" "\$DOCKER"/clean "$DOCKER"/' ;;
    pgrep_timeout_masked) printf '%s' 's/^    \[\[ "\$status" -ne 1 \]\]$/    [[ "$status" -eq 0 ]]/' ;;
    header_cap_raised) printf '%s' 's/^readonly HEADER_CAP_BYTES=4096$/readonly HEADER_CAP_BYTES=60000/' ;;
    *) return 1 ;;
    esac
}

mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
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
    cat >"$stubs/kill" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$STUB_DIR/calls"
printf '%s\n' "$*" >>"$STUB_DIR/kill.log"
readlink /proc/self/fd/0 >"$STUB_DIR/calls/$$.killstdin" || true
printf '%s %s\n' "$(awk '{print $6}' /proc/self/stat)" "$$" >"$STUB_DIR/calls/$$.killsession"
if [ -e "$STUB_DIR/fixtures/kill.hangonce" ] && [ -s "$STUB_DIR/leftover.pids" ] && [ ! -e "$STUB_DIR/hangonce.done" ]; then : >"$STUB_DIR/hangonce.done"; exec sleep 30; fi
if [ -e "$STUB_DIR/fixtures/kill.hang" ] && [ -s "$STUB_DIR/leftover.pids" ]; then exec sleep 30; fi
if [ ! -e "$STUB_DIR/fixtures/kill.ineffective" ]; then
    for pid in $(cat "$STUB_DIR/leftover.pids" 2>/dev/null); do
        if kill -KILL "$pid" 2>/dev/null; then printf 'killed %s\n' "$pid" >>"$STUB_DIR/killed.log"; fi
    done
fi
exit 0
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
    chmod 0755 "$stubs/timeout" "$stubs/curl" "$stubs/setpriv" "$stubs/docker" "$stubs/kill" "$stubs/pgrep" "$stubs/getent"
}

render_script() {
    local target="$1" mutant="${2:-}" stubs="$3"
    sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$work/compose\"|" \
        -e "s|^readonly LOCK_DIR=.*|readonly LOCK_DIR=$work/lock|" -e "s|^readonly LOCK_FILE=.*|readonly LOCK_FILE=$work/lock/lock|" \
        -e "s|^readonly STAGE_PARENT=.*|readonly STAGE_PARENT=$work/stage|" -e "s|^readonly STAGE_DIR=.*|readonly STAGE_DIR=$work/stage/stage|" \
        -e "s|^readonly FETCH_UID=.*|readonly FETCH_UID=0|" \
        -e "s|^readonly CURL=.*|readonly CURL=$stubs/curl|" -e "s|^readonly SETPRIV=.*|readonly SETPRIV=$stubs/setpriv|" \
        -e "s|^readonly DOCKER=.*|readonly DOCKER=$stubs/docker|" -e "s|^readonly KILL=.*|readonly KILL=$stubs/kill|" \
        -e "s|^readonly PGREP=.*|readonly PGREP=$stubs/pgrep|" -e "s|^readonly GETENT=.*|readonly GETENT=$stubs/getent|" \
        -e "s|^readonly SUBUID_FILE=.*|readonly SUBUID_FILE=$work/subuid|" -e "s|^readonly SUBGID_FILE=.*|readonly SUBGID_FILE=$work/subgid|" \
        -e "s|^readonly HEADERS_FILE=.*|readonly HEADERS_FILE=$work/lock/headers|" -e "s|^readonly ERROR_FILE=.*|readonly ERROR_FILE=$work/lock/errors|" \
        -e "s|^readonly HEADER_TIMEOUT_SECONDS=.*|readonly HEADER_TIMEOUT_SECONDS=1|" -e "s|^readonly WATCHDOG_GRACE_SECONDS=.*|readonly WATCHDOG_GRACE_SECONDS=1|" \
        -e "s|^readonly OSV_MAX_TIME_SECONDS=.*|readonly OSV_MAX_TIME_SECONDS=2|" -e "s|^readonly SMALL_MAX_TIME_SECONDS=.*|readonly SMALL_MAX_TIME_SECONDS=2|" \
        -e "s|^readonly SWEEP_ROUND_SECONDS=.*|readonly SWEEP_ROUND_SECONDS=1|" -e "s|^readonly SWEEP_ATTEMPTS=.*|readonly SWEEP_ATTEMPTS=3|" -e "s|^readonly SWEEP_PAUSE_SECONDS=.*|readonly SWEEP_PAUSE_SECONDS=0.05|" \
        -e "s|^readonly PGREP_SECONDS=.*|readonly PGREP_SECONDS=1|" -e "s|^readonly READER_GRACE_SECONDS=.*|readonly READER_GRACE_SECONDS=$READER_GRACE|" \
        -e "s|^readonly DOCKER_RELOAD_SECONDS=.*|readonly DOCKER_RELOAD_SECONDS=1|" -e "s|^readonly TIMEOUT=.*|readonly TIMEOUT=$stubs/timeout|" \
        -e "s|^readonly OSV_CAP_BYTES=.*|readonly OSV_CAP_BYTES=\${TEST_OSV_CAP:-2147483648}|" \
        "$SCRIPT" >"$target"
    if [[ -n "$mutant" ]]; then
        sed -i -e "$(mutant_expression "$mutant")" "$target"
        if cmp -s "$SCRIPT" "$target"; then
            printf 'FAIL: mutant %s changed nothing\n' "$mutant" >&2
            exit 1
        fi
    fi
    chmod 0755 "$target"
}

run_script() {
    local exit_status=0
    (cd "$work" && env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 STUB_DIR="$work/stubs" TEST_OSV_CAP="${TEST_OSV_CAP:-2147483648}" timeout -s KILL "$HANG_GUARD_SECONDS" /bin/bash -p "$work/compose/fetch-feeds.sh") \
        >"$work/out.log" 2>"$work/err.log" <"$work/caller-stdin" || exit_status=$?
    printf '%s' "$exit_status"
}

collect() {
    cat "$work/stubs/calls/"*".$1" >"$work/stubs/$2.log" 2>/dev/null || : >"$work/stubs/$2.log"
}

count_lines() {
    if [[ -f "$1" ]]; then wc -l <"$1" | tr -d ' '; else printf 0; fi
}

run_all() {
    local mutant="${1:-}" status
    rm -rf "$work/compose" "$work/lock" "$work/stage" "$work/stubs" "$work/subuid" "$work/subgid"
    mkdir -p "$work/compose/feeds"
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
    collect killstdin killstdin
    collect killsession killsession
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
    check "every sweep kill reads /dev/null" "$(sort -u "$work/stubs/killstdin.log")" /dev/null
    check "every sweep kill is a session leader" "$(awk '$1 == $2' "$work/stubs/killsession.log" | wc -l | tr -d ' ')" "$(count_lines "$work/stubs/killsession.log")"

    collect timeout timeouts
    local child_min child_max reader_min reader_max
    child_min="$(grep -F 'setsid' "$work/stubs/timeouts.log" | grep -vF -e '-- -1' | awk '{print $3}' | sort -n | head -n 1)"
    child_max="$(grep -F 'setsid' "$work/stubs/timeouts.log" | grep -vF -e '-- -1' | awk '{print $3}' | sort -n | tail -n 1)"
    reader_min="$(awk '$4 ~ /\/head$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | head -n 1)"
    reader_max="$(awk '$4 ~ /\/head$/ {print $3}' "$work/stubs/timeouts.log" | sort -n | tail -n 1)"
    check "every reader deadline is its child's max-time plus the grace (min)" "$reader_min" "$((child_min + READER_GRACE))"
    check "every reader deadline is its child's max-time plus the grace (max)" "$reader_max" "$((child_max + READER_GRACE))"
    check "every reader runs under a timeout" "$(awk '$4 ~ /\/head$/' "$work/stubs/timeouts.log" | wc -l | tr -d ' ')" "$(( $(grep -F 'setsid' "$work/stubs/timeouts.log" | grep -vF -e '-- -1' | wc -l) * 2 ))"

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
    check "a child left holding the pipe: it was killed by the sweep" "$(count_lines "$work/stubs/killed.log" | awk '{print ($1 >= 1)}')" 1
    check "a child left holding the pipe: none is left" "$("$work/stubs/pgrep" >/dev/null && echo alive || echo gone)" gone
    rm -f "$work/stubs/fixtures/kev.leftover"

    make_fixtures "$work/stubs/fixtures" twelve
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    status="$(run_script)"
    check "a child that survives the kill: exit non-zero" "$status" 1
    check "a child that survives the kill: named" "$(grep -c 'still has processes' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a child that survives the kill: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/leftover.pids"

    make_fixtures "$work/stubs/fixtures" twelveb
    : >"$work/stubs/fixtures/kev.stuck"
    : >"$work/stubs/fixtures/kill.ineffective"
    : >"$work/stubs/fixtures/kill.hang"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log"
    old_kev="$(cat "$feeds/kev.json")"
    status="$(run_script)"
    check "a sweep that is stopped: the run ends by the timeout and fails" "$status" 1
    check "a sweep that is stopped: the timed-out round is named" "$(grep -c 'kill round of uid .* timed out' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a sweep that is stopped: failed by name" "$(grep -c 'still has processes or its kill rounds timed out' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
    check "a sweep that is stopped: nothing published" "$(cat "$feeds/kev.json")" "$old_kev"
    check "a sweep that is stopped: the stage is kept, not removed" "$(test -e "$work/stage/stage/headers" && echo kept || echo removed)" kept
    for pid in $(cat "$work/stubs/leftover.pids" 2>/dev/null); do kill -KILL "$pid" 2>/dev/null || true; done
    rm -f "$work/stubs/fixtures/kev.stuck" "$work/stubs/fixtures/kill.ineffective" "$work/stubs/fixtures/kill.hang" "$work/stubs/leftover.pids"
    status="$(run_script)"
    check "after a stopped sweep the lock is free again" "$status" 0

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

    make_fixtures "$work/stubs/fixtures" heldretry
    : >"$work/stubs/fixtures/kev.holdpipes"
    : >"$work/stubs/fixtures/kill.hangonce"
    rm -f "$work/stubs/leftover.pids" "$work/stubs/killed.log" "$work/stubs/hangonce.done"
    status="$(run_script)"
    check "a watchdog whose first kill round is stopped repeats it: the feed succeeds" "$status" 0
    check "a watchdog whose first kill round is stopped repeats it: kev written" "$(cat "$feeds/kev.json")" "$(cat "$work/stubs/fixtures/kev.body")"
    rm -f "$work/stubs/fixtures/kev.holdpipes" "$work/stubs/fixtures/kill.hangonce" "$work/stubs/leftover.pids"

    make_fixtures "$work/stubs/fixtures" pgreph
    old_kev="$(cat "$feeds/kev.json")"
    : >"$work/stubs/fixtures/kev.pgrephang"
    status="$(run_script)"
    check "a stopped pgrep counts as unsettled: exit non-zero" "$status" 1
    check "a stopped pgrep: failed by name" "$(grep -c 'still has processes or its kill rounds timed out' "$work/err.log" | awk '{print ($1 >= 1)}')" 1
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
}

if [[ "${1:-}" == mutants ]]; then
    survivors=0
    for mutant in "${FETCH_FEEDS_MUTANTS[@]}"; do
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
