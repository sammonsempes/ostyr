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
)
readonly SMALL_CAP=2048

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
    *) return 1 ;;
    esac
}

mkdir -p "${CARGO_TARGET_DIR:-$PWD/target}"
work="$(mktemp -d "${CARGO_TARGET_DIR:-$PWD/target}/fetch-feeds-test.XXXXXX")"
readonly work
trap 'if [[ -z "${KEEP:-}" ]]; then rm -rf "$work"; fi' EXIT
chmod 0755 "$work"
failures=0

check() {
    if [[ "$2" == "$3" ]]; then
        printf 'ok: %s\n' "$1"
    else
        printf 'FAIL: %s (got %s, want %s)\n' "$1" "$2" "$3" >&2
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
(ulimit -S -f unlimited; printf '%s\n' "${arguments[*]}" >>"$STUB_DIR/curl.log")
header_file="" output_file="" url=""
for ((i = 0; i < ${#arguments[@]}; i++)); do
    case "${arguments[i]}" in
    --dump-header) header_file="${arguments[i + 1]}" ;;
    --output) output_file="${arguments[i + 1]}" ;;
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
cp "$STUB_DIR/fixtures/$name.body" "$output_file"
cp "$STUB_DIR/fixtures/$name.headers" "$header_file"
STUB
    cat >"$stubs/setpriv" <<'STUB'
#!/bin/bash
set -eu
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
while [[ "${1:-}" == --* ]]; do shift; done
exec "$@"
STUB
    cat >"$stubs/docker" <<'STUB'
#!/bin/bash
STUB_DIR="$(cd "$(dirname "$0")" && pwd)"
printf '%s\n' "$*" >>"$STUB_DIR/docker.log"
STUB
    chmod 0755 "$stubs/curl" "$stubs/setpriv" "$stubs/docker"
}

render_script() {
    local target="$1" mutant="${2:-}" stubs="$3"
    sed -e "s|^COMPOSE_DIR=.*|COMPOSE_DIR=\"$work/compose\"|" \
        -e "s|^readonly LOCK_DIR=.*|readonly LOCK_DIR=$work/lock|" -e "s|^readonly LOCK_FILE=.*|readonly LOCK_FILE=$work/lock/lock|" \
        -e "s|^readonly STAGE_PARENT=.*|readonly STAGE_PARENT=$work/stage|" -e "s|^readonly STAGE_DIR=.*|readonly STAGE_DIR=$work/stage/stage|" \
        -e "s|^readonly FETCH_UID=.*|readonly FETCH_UID=0|" \
        -e "s|^readonly CURL=.*|readonly CURL=$stubs/curl|" -e "s|^readonly SETPRIV=.*|readonly SETPRIV=$stubs/setpriv|" \
        -e "s|^readonly DOCKER=.*|readonly DOCKER=$stubs/docker|" -e "s|^readonly OSV_CAP_BYTES=.*|readonly OSV_CAP_BYTES=\${TEST_OSV_CAP:-2147483648}|" \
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
    (cd "$work" && env -i PATH=/usr/bin:/bin OSTYR_FETCH_CLEAN=1 STUB_DIR="$work/stubs" TEST_OSV_CAP="${TEST_OSV_CAP:-2147483648}" /bin/bash -p "$work/compose/fetch-feeds.sh") \
        >"$work/out.log" 2>"$work/err.log" || exit_status=$?
    printf '%s' "$exit_status"
}

count_lines() {
    if [[ -f "$1" ]]; then wc -l <"$1" | tr -d ' '; else printf 0; fi
}

run_all() {
    local mutant="${1:-}" status
    rm -rf "$work/compose" "$work/lock" "$work/stage" "$work/stubs"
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
    check "curl starts with --disable" "$(awk '{print $1}' "$work/stubs/curl.log" | sort -u | tr '\n' ' ')" "--disable "
    check "every curl call refuses redirects and plain http" "$(grep -c -e '--proto =https --tlsv1.2 --max-redirs 0' "$work/stubs/curl.log")" "$(count_lines "$work/stubs/curl.log")"
    check "kev call sends the browser agent" "$(grep -c -e '--user-agent Mozilla' "$work/stubs/curl.log")" 1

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
    mkdir -p "$work/lock"
    (
        exec 8>"$work/lock/lock"
        flock -n 8
        status="$(run_script)"
        printf '%s' "$status" >"$work/locked.status"
    )
    check "a concurrent run is refused" "$(cat "$work/locked.status")" 1
    check "a concurrent run is named" "$(grep -c 'holds' "$work/err.log")" 1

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
