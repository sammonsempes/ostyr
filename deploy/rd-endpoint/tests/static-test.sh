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
    'check_patch'
    'git -C "$dir/$HBB_COMMON_PATH" apply --check "$PATCH_FILE"'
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
    '"$SCRIPT_DIR/build.sh" "$UNIT_SCRIPT" "$PKGCONFIG_DIR/libyuv.pc"'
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
cat "$BUILD_ONLY" "$ENDPOINT_DIR/unit-build.sh" >"$SCRIPT"
report check_all "$SCRIPT"
report shellcheck -x -S warning "$BUILD_ONLY" "$ENDPOINT_DIR/unit-build.sh" "$TESTS_DIR/live.sh" "$TESTS_DIR/static-test.sh"
digest_ok() { grep -qE '^[0-9a-f]{64}  rustdesk$' "$ENDPOINT_DIR/SHA256SUMS"; }
report digest_ok
patch_pinned() {
    local pinned
    pinned="$(awk '$2 == "patches/0001-build-date-from-source-date-epoch.patch" {print $1}' "$ENDPOINT_DIR/SHA256SUMS")"
    [[ "$pinned" == "$(sha256sum "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch" | cut -d' ' -f1)" ]]
}
report patch_pinned
patch_pin_mutant() {
    sed 's/^\(.\{10\}\)./\1x/' "$ENDPOINT_DIR/SHA256SUMS" | grep -v rustdesk >"$scratch/sums"
    ! awk '$2 == "patches/0001-build-date-from-source-date-epoch.patch" {print $1}' "$scratch/sums" |
        grep -qx "$(sha256sum "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch" | cut -d' ' -f1)"
}
report patch_pin_mutant
patch_uses_epoch() {
    grep -q 'SOURCE_DATE_EPOCH' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch" &&
        ! grep -q '^+.*Local::now' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch"
}
report patch_uses_epoch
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
    grep -q 'passwordless sudo' "$ENDPOINT_DIR/README.md" && grep -q 'applied by path in each run' "$ENDPOINT_DIR/README.md" &&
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
