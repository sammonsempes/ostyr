#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/static-test.sh      (by hand, no VM: text checks of build.sh, then each check run against a copy with its line removed)
# STATIC PRESENCE CHECK ONLY: every required line of build.sh is deleted in turn in a scratch copy and the text check must then fail. This proves the
# text check is not vacuous, not that build.sh behaves; behaviour is proved by tests/live.sh on the rd-build VM (its mutants). libyuv.pc is checked by text; pkg-config reads it for real on the VM.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENDPOINT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$ENDPOINT_DIR")")"
readonly SCRIPT="${BUILD_SCRIPT:-$ENDPOINT_DIR/build.sh}"
readonly REQUIRED=(
    'cargo build --release --locked --offline --features "$FEATURES"'
    'readonly FEATURES="linux-pkg-config"'
    'SOURCE_DATE_EPOCH="$epoch"'
    '--remap-path-prefix=$prefix'
    '-ffile-prefix-map=$prefix'
    '"$HOME/.cargo/registry=/build/registry"'
    '"$HOME/.cargo/git=/build/git"'
    'readonly BUILD_DIR_NAME="b"'
    'readonly BUILD_RUNS=(1 2)'
    'check_patch'
    'git -C "$dir/$HBB_COMMON_PATH" apply --check "$PATCH_FILE"'
    '[[ "$actual" == "$pinned" ]]'
    'CARGO_TARGET_DIR="$dir/target"'
    'dir="$HOME/$BUILD_DIR_NAME"'
    'rm -rf "$dir"'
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

report check_all "$SCRIPT"
report shellcheck -x -S warning "$SCRIPT" "$TESTS_DIR/live.sh" "$TESTS_DIR/static-test.sh"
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
        grep -q 'for that build path only' "$ENDPOINT_DIR/README.md" && grep -q '/home/ubuntu/b/' "$ENDPOINT_DIR/README.md"
}
report residuals_named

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
