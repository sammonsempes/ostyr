#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/static-test.sh      (by hand, no VM: text checks of build.sh, then each check run against a copy with its line removed)
# STATIC PRESENCE CHECK ONLY: every required line of build.sh is deleted in turn in a scratch copy and the text check must then fail. This proves the
# text check is not vacuous, not that build.sh behaves; behaviour is proved by tests/live.sh on the rd-build VM (its mutants). libyuv.pc is checked by text; pkg-config reads it for real on the VM.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENDPOINT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$ENDPOINT_DIR")")"
BUILD_ONLY="${BUILD_SCRIPT:-$ENDPOINT_DIR/build.sh}"
readonly BUILD_ONLY
readonly REQUIRED=(
    'cargo build --release --locked --offline --features "$FEATURES"'
    'readonly FEATURES="linux-pkg-config"'
    'SOURCE_DATE_EPOCH="$epoch"'
    '--remap-path-prefix=$prefix'
    '-ffile-prefix-map=$prefix'
    '"$cargo_home/registry=/build/registry"'
    '"$cargo_home/git=/build/git"'
    'readonly BUILD_DIR_NAME="b"'
    'readonly BUILD_RUNS=(1 2)'
    'check_series'
    'git -C "$dir/$patch_dir" apply --check "$patch_copy"'
    'git -C "$dir/$patch_dir" apply "$patch_copy"'
    'readonly SERIES_LINE_PATTERN='
    '== "${BASH_REMATCH[3]}" ]]'
    'series_args+=('
    '"${series_args[@]}"'
    'is not listed in the series'
    'check_source_listing'
    'cp "$stage/patches/"* "$dir/rd-endpoint/patches/"'
    '[[ "$actual" == "$pinned" ]]'
    'CARGO_TARGET_DIR="$dir/target"'
    'dir="$HOME/$BUILD_DIR_NAME"'
    'find "$HOME" -mindepth 1 -delete'
    'meta skuid $uid counter drop'
    '[[ "$packets" == 0 ]]'
    '[[ "${digests[0]}" == "${digests[1]}" ]]'
    '[[ "${digests[0]}" == "$pinned" ]]'
    "-name 'libsciter*'"
    'grep -qi sciter'
    'cargo metadata --offline --locked'
    'cargo vendor --locked --offline'
    '[[ "$(id -u)" -ne 0 ]]'
    '[[ "$head" == "$RD_COMMIT" ]]'
    '[[ -z "$dirty" ]]'
    'offline = true'
    'PKG_CONFIG_PATH="$PKGCONFIG_DIR"'
    'trap on_exit EXIT'
    'deliver_binary'
    'delivered="$(sha256sum "$out_dir/rustdesk"'
    '"$SCRIPT_DIR/build.sh" "$SCRIPT_DIR/build-lib.sh" "$UNIT_SCRIPT" "$PKGCONFIG_DIR/libyuv.pc"'
    'systemd-run --wait --pipe --collect'
    'KillMode=control-group'
    'RuntimeMaxSec='
    'NoNewPrivileges=yes'
    'TemporaryFileSystem='
    'BindReadOnlyPaths='
    'check_no_survivors "after run $run"'
    'check_no_survivors "before run $run"'
    'is not allowed to run sudo'
    'linger enabled for'
    'sudo -n -u "$BUILD_USER" test -w'
    'supplementary group'
    'final_check'
    'readonly BUILD_USER="rdbuild"'
    'sudo -n -u "$BUILD_USER" cat'
    'sudo -n -u "$BUILD_USER" find'
    'fs.protected_hardlinks'
)
failures=0

check_text() {
    local file="$1" needle
    for needle in "${REQUIRED[@]}"; do
        grep -qF -- "$needle" "$file" || { echo "missing: $needle"; return 1; }
    done
}

check_all() {
    check_text "$1" >/dev/null && ! grep -nE 'flutter|--features[^"]*sciter|(^|[^a-z])curl( |$)' "$1" >/dev/null
}

report() {
    if "$@"; then echo "ok   $1"; else echo "FAIL $*"; failures=$((failures + 1)); fi
}

mkdir -p "$REPO_DIR/target"
scratch="$(mktemp -d "$REPO_DIR/target/rd-endpoint-static.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

SCRIPT="$scratch/all-scripts.sh"
cat "$BUILD_ONLY" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh" >"$SCRIPT"
report check_all "$SCRIPT"
report shellcheck -x -S warning "$BUILD_ONLY" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh" "$TESTS_DIR/live.sh" "$TESTS_DIR/static-test.sh" \
    "$TESTS_DIR/mutant-build.sh" "$TESTS_DIR/net-surface.sh" "$TESTS_DIR/net-attacks.sh"
digest_ok() { grep -qE '^[0-9a-f]{64}  rustdesk$' "$ENDPOINT_DIR/SHA256SUMS"; }
report digest_ok
every_file_pinned() {
    local file
    for file in patches/series $(cut -d' ' -f1 "$ENDPOINT_DIR/patches/series" | sed 's|^|patches/|'); do
        [[ "$(awk -v name="$file" '$2 == name {print $1}' "$ENDPOINT_DIR/SHA256SUMS")" == "$(sha256sum "$ENDPOINT_DIR/$file" | cut -d' ' -f1)" ]] || return 1
    done
}
report every_file_pinned
every_patch_listed() {
    local file
    for file in "$ENDPOINT_DIR"/patches/*.patch; do
        cut -d' ' -f1 "$ENDPOINT_DIR/patches/series" | grep -qxF "$(basename "$file")" || return 1
    done
}
report every_patch_listed
SWITCH_WORDS='SKIP|NO_?PIN|UNPINNED|MUTANT'
no_pin_switch() { ! grep -nE "$SWITCH_WORDS" "$ENDPOINT_DIR/build.sh" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh"; }
report no_pin_switch
no_pin_switch_mutant() {
    { cat "$ENDPOINT_DIR/build-lib.sh"; echo 'if [[ -n "${RD_SKIP_SERIES_PIN:-}" ]]; then return; fi'; } >"$scratch/lib-switch.sh"
    grep -qE "$SWITCH_WORDS" "$scratch/lib-switch.sh"
}
report no_pin_switch_mutant

SERIES_HARNESS="$scratch/series-harness.sh"
series_case() {
    local expect="$2" case_dir="$scratch/series-$1" message
    shift 2
    rm -rf "$case_dir"
    mkdir -p "$case_dir/script/patches" "$case_dir/stage"
    cp "$ENDPOINT_DIR"/patches/* "$case_dir/script/patches/"
    cp "$ENDPOINT_DIR/SHA256SUMS" "$case_dir/sums"
    "$@" "$case_dir"
    {
        echo "SCRIPT_DIR=$case_dir/script; sums=$case_dir/sums; stage=$case_dir/stage; source_tree=/; out_dir=/; epoch=0"
        echo "source $ENDPOINT_DIR/build-lib.sh"
        echo 'check_series; printf "%s\n" "${series_args[@]}"'
    } >"$SERIES_HARNESS"
    if message="$(bash "$SERIES_HARNESS" 2>&1)"; then
        [[ "$expect" == pass ]]
    else
        [[ "$expect" != pass ]] && grep -qF -- "$expect" <<<"$message"
    fi
}
mut_none() { :; }
mut_patch_byte() { printf ' ' >>"$1/script/patches/0001-build-date-from-source-date-epoch.patch"; }
mut_series_line_removed() { sed -i '$d' "$1/script/patches/series"; }
mut_series_reordered() { tac "$1/script/patches/series" >"$1/tmp" && cp "$1/tmp" "$1/script/patches/series"; }
mut_unlisted() { cp "$1/script/patches/0001-build-date-from-source-date-epoch.patch" "$1/script/patches/0009-extra.patch"; }
mut_series_unpinned() { grep -v 'patches/series' "$1/sums" >"$1/tmp" && cp "$1/tmp" "$1/sums"; }
mut_patch_unpinned() { grep -v 'patches/0001' "$1/sums" >"$1/tmp" && cp "$1/tmp" "$1/sums"; }
mut_patch_symlink() {
    rm "$1/script/patches/0001-build-date-from-source-date-epoch.patch"
    ln -s /etc/hostname "$1/script/patches/0001-build-date-from-source-date-epoch.patch"
}
mut_subdirectory() { mkdir "$1/script/patches/sub"; }
repin_series() {
    local sum
    sum="$(sha256sum "$1/script/patches/series" | cut -d' ' -f1)"
    sed -i "s|^[0-9a-f]\{64\}  patches/series\$|$sum  patches/series|" "$1/sums"
}
mut_series_cr() { sed -i '1s/$/\r/' "$1/script/patches/series"; repin_series "$1"; }
mut_series_blank() { printf '\n' >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_comment() { printf '# note\n' >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_duplicate() { head -n 1 "$1/script/patches/series" >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_no_lf() { printf '%s' "$(cat "$1/script/patches/series")" >"$1/tmp" && cp "$1/tmp" "$1/script/patches/series"; repin_series "$1"; }
mut_series_other_dir() { sed -i '1s/ .*/ src/' "$1/script/patches/series"; repin_series "$1"; }
mut_series_missing_file() { printf '0007-missing.patch .\n' >>"$1/script/patches/series"; repin_series "$1"; }
report series_case good pass mut_none
report series_case patch-tampered 'patches/0001-build-date-from-source-date-epoch.patch is ' mut_patch_byte
report series_case series-tampered 'patches/series is' mut_series_line_removed
report series_case series-reordered 'patches/series is' mut_series_reordered
report series_case unlisted-patch 'is not listed in the series' mut_unlisted
report series_case series-unpinned 'holds no valid SHA-256 for patches/series' mut_series_unpinned
report series_case patch-unpinned 'holds no valid SHA-256 for patches/0001' mut_patch_unpinned
report series_case patch-symlink 'not a regular file directly in patches/' mut_patch_symlink
report series_case patches-subdirectory 'is not listed in the series' mut_subdirectory
report series_case series-cr 'line refused' mut_series_cr
report series_case series-blank 'line refused' mut_series_blank
report series_case series-comment 'line refused' mut_series_comment
report series_case series-duplicate 'names a patch twice' mut_series_duplicate
report series_case series-no-lf 'does not end with a line feed' mut_series_no_lf
report series_case series-other-dir 'line refused' mut_series_other_dir
report series_case series-missing-file 'not a regular file directly in patches/' mut_series_missing_file

source_listing_case() {
    local expect="$2" case_dir="$scratch/source-$1" entry message
    shift 2
    rm -rf "$case_dir"
    mkdir -p "$case_dir/tree/rd-endpoint/patches"
    for entry in build.sh build-lib.sh unit-build.sh libyuv.pc patches/series patches/0001-a.patch patches/0002-b.patch; do
        : >"$case_dir/tree/rd-endpoint/$entry"
    done
    "$@" "$case_dir/tree"
    tar -C "$case_dir/tree" -cf "$case_dir/source.tar" rd-endpoint
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo "out_dir=$case_dir; series_args=(0001-a.patch:.:x 0002-b.patch:.:y)"
        sed -n '/^check_source_listing() {/,/^}/p' "$SCRIPT"
        echo 'check_source_listing'
    } >"$case_dir/harness.sh"
    if message="$(bash "$case_dir/harness.sh" 2>&1)"; then
        [[ "$expect" == pass ]]
    else
        [[ "$expect" != pass ]] && grep -qF -- "$expect" <<<"$message"
    fi
}
src_none() { :; }
src_no_series() { rm "$1/rd-endpoint/patches/series"; }
src_no_patch() { rm "$1/rd-endpoint/patches/0002-b.patch"; }
src_no_lib() { rm "$1/rd-endpoint/build-lib.sh"; }
report source_listing_case good pass src_none
report source_listing_case no-series 'lacks rd-endpoint/patches/series' src_no_series
report source_listing_case no-patch 'lacks the patch 0002-b.patch' src_no_patch
report source_listing_case no-lib 'lacks rd-endpoint/build-lib.sh' src_no_lib
patch_uses_epoch() {
    grep -q 'SOURCE_DATE_EPOCH' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch" &&
        ! grep -q '^+.*Local::now' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch"
}
report patch_uses_epoch
connect_patch_ok() {
    grep -qE '^\+.*get_ref\(\)\.connect\((\*peer|addr)\)\.await\?;' "$1" && grep -q '^+.*FramedSocket::Direct(framed)' "$1" && ! grep -q '^-.*connect(' "$1"
}
connect_patches_connect() {
    connect_patch_ok "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" && connect_patch_ok "$ENDPOINT_DIR/patches/0007-connect-rebound-socket.patch" &&
        grep -q 'new_udp_for' "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" && grep -q 'rebind_udp_for' "$ENDPOINT_DIR/patches/0007-connect-rebound-socket.patch"
}
report connect_patches_connect
connect_patch_without_connect_mutant() {
    grep -v 'connect(' "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" >"$scratch/no-connect.patch"
    ! connect_patch_ok "$scratch/no-connect.patch"
}
report connect_patch_without_connect_mutant
fake_hbbs_compiles() { python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$TESTS_DIR/fake-hbbs.py"; }
report fake_hbbs_compiles
fake_hbbs_mutant_refused() {
    printf 'def broken(:\n' >"$scratch/broken.py"
    ! python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$scratch/broken.py" 2>/dev/null
}
report fake_hbbs_mutant_refused
no_binary() { [[ -z "$(git -C "$REPO_DIR" ls-files deploy/rd-endpoint | grep -E '(^|/)rustdesk$|\.so$|source\.tar')" ]]; }
report no_binary
yuv_pc_ok() {
    grep -qx 'Name: libyuv' "$1" && grep -qx 'Libs: -lyuv' "$1" && grep -qx 'Cflags: -I/usr/include' "$1" && grep -qx 'Version: 0.0.1' "$1"
}
yuv_pc_committed() { yuv_pc_ok "$ENDPOINT_DIR/pkgconfig/libyuv.pc"; }
report yuv_pc_committed
yuv_pc_mutant() {
    sed 's/^Libs: .*/Libs: -lother/' "$ENDPOINT_DIR/pkgconfig/libyuv.pc" >"$scratch/libyuv.pc"
    ! yuv_pc_ok "$scratch/libyuv.pc"
}
report yuv_pc_mutant
residuals_named() {
    grep -q 'libvpx9, libaom3, libyuv0' "$ENDPOINT_DIR/README.md" && grep -q 'unpinned' "$ENDPOINT_DIR/README.md" &&
        grep -q 'for that build path only' "$ENDPOINT_DIR/README.md" && grep -q '/home/rdbuild/b/' "$ENDPOINT_DIR/README.md"
}
report residuals_named
run_sciter_check() {
    local script="$1" harness="$scratch/sciter-harness.sh"
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo "out_dir=\"$scratch/sciter-out\""
        sed -n '/^check_no_sciter_binary() {/,/^}/p' "$script"
        echo 'check_no_sciter_binary'
    } >"$harness"
    bash "$harness" >/dev/null 2>&1
}
sciter_check_runs() {
    mkdir -p "$scratch/sciter-out"
    cp /bin/true "$scratch/sciter-out/rustdesk"
    run_sciter_check "$1" || return 1
    printf 'not an ELF file\n' >"$scratch/sciter-out/rustdesk"
    ! run_sciter_check "$1"
}
report sciter_check_runs "$SCRIPT"
sciter_old_form_survives() {
    printf '%s\n' 'check_no_sciter_binary() {' '    if readelf -d "$out_dir/rustdesk" | grep -qi sciter; then die x; fi' '    echo ok' '}' >"$scratch/old.sh"
    ! sciter_check_runs "$scratch/old.sh"
}
report sciter_old_form_survives
residuals_cycle2() {
    grep -q 'passwordless sudo' "$ENDPOINT_DIR/README.md" && grep -q 'hashed again before it is applied' "$ENDPOINT_DIR/README.md" &&
        grep -q 'case-sensitive' "$ENDPOINT_DIR/README.md" && grep -q 'SHA-1 gitlink' "$ENDPOINT_DIR/README.md"
}
report residuals_cycle2
residuals_cycle3() {
    grep -q 're-hashes' "$ENDPOINT_DIR/README.md" && grep -q 'kill -9' "$ENDPOINT_DIR/README.md" && grep -q 'truncated ELF' "$ENDPOINT_DIR/README.md" &&
        grep -q 'ignored file' "$ENDPOINT_DIR/README.md" && grep -q 'systemd-resolved' "$ENDPOINT_DIR/README.md"
}
report residuals_cycle3
run_survivor_check() {
    local script="$1" harness="$scratch/survivor-harness.sh" listing="$2"
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo 'BUILD_USER=rdbuild; SETTLE_ATTEMPTS=1'
        echo "pgrep() { printf '%s' '$listing'; [[ -z '$listing' ]] && return 1; return 0; }"
        sed -n '/^check_no_survivors() {/,/^}/p' "$script"
        echo 'check_no_survivors test'
    } >"$harness"
    bash "$harness" >/dev/null 2>"$scratch/survivor.err"
}
survivor_check_runs() {
    run_survivor_check "$1" '' || return 1
    ! run_survivor_check "$1" '123 sleep' && grep -q 'rdbuild process 123 sleep survives' "$scratch/survivor.err"
}
report survivor_check_runs "$SCRIPT"
survivor_never_fails_mutant() {
    printf '%s\n' 'check_no_survivors() {' '    pgrep -u "$BUILD_USER" -l || true' '}' >"$scratch/never.sh"
    ! survivor_check_runs "$scratch/never.sh"
}
report survivor_never_fails_mutant

mutant_refused() {
    local needle="$1" copy="$scratch/mutant.sh"
    grep -vF -- "$needle" "$SCRIPT" >"$copy"
    ! check_all "$copy"
}
for needle in "${REQUIRED[@]}"; do
    if mutant_refused "$needle"; then echo "ok   mutant refused: line with $needle removed"; else echo "FAIL mutant survives: $needle"; failures=$((failures + 1)); fi
done

planted_curl() {
    local copy="$scratch/curl.sh"
    { cat "$SCRIPT"; echo 'curl https://example.invalid/x'; } >"$copy"
    ! check_all "$copy"
}
report planted_curl

[[ "$failures" -eq 0 ]] || { echo "static-test: $failures failures" >&2; exit 1; }
echo "static-test: all checks passed"
