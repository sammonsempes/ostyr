#!/usr/bin/env bash
# Usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>      (inside the rd-build VM, as the lab user, never root)
# Reproducible Linux build of the RustDesk 1.5.3 device endpoint: the tree must be the pinned commit, clean, with hbb_common at its gitlink; the patch series
# (patches/series and every patch it names, each pinned in SHA256SUMS; grammar, unlisted files and symlinks refused) is verified once and passed to the unit as (name, dir, sha256). Each build runs as the dedicated user rdbuild (no sudo, no group,
# home 0700) in a transient systemd unit whose control group is killed when the main process exits (unit-build.sh); every packet of rdbuild is dropped by
# nftables (the counter is read after each unit); the tree is built twice in turn, each time offline and locked with a cold target directory. After each unit
# no rdbuild process may remain; the binary is copied out as the lab user, hashed, and the copy in <out-dir> is the file every later check reads: the two
# digests must be equal and equal to the one pinned in SHA256SUMS. <out-dir> then holds rustdesk, licences.tsv (cargo metadata) and source.tar (tree,
# hbb_common and the cargo vendor output: the AGPL corresponding source).
set -euo pipefail

readonly USAGE="usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>"
readonly FEATURES="linux-pkg-config"
readonly TARGET_TRIPLE="x86_64-unknown-linux-gnu"
readonly TOOL_TIMEOUT_SECONDS=1800
readonly BUILD_RUNS=(1 2)
readonly SCITER_ARGS=(-name 'libsciter*' -not -name '*.rmeta' -not -name '*.rlib' -not -name '*.d' -print -quit)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PKGCONFIG_DIR="$SCRIPT_DIR/pkgconfig"
readonly UNIT_SCRIPT="$SCRIPT_DIR/unit-build.sh"

source_tree="$(realpath "${1:?$USAGE}")"
out_dir="$(realpath -m "${2:?$USAGE}")"
pins="${3:?$USAGE}"
sums="${4:?$USAGE}"
# shellcheck source=/dev/null
source "$pins"
source "$SCRIPT_DIR/build-lib.sh"

pinned_digest() {
    local digest
    digest="$(awk '$2 == "rustdesk" {print $1}' "$sums")"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "$sums holds no valid SHA-256 for rustdesk"
    printf '%s' "$digest"
}
check_no_sciter_files() {
    local found
    found="$(find "$HOME" "$out_dir" -not -path "$HOME/.cache/*" "${SCITER_ARGS[@]}")" || die "find failed while looking for libsciter under $HOME"
    [[ -z "$found" ]] || die "proprietary Sciter library found: $found"
    found="$(sudo -n -u "$BUILD_USER" find "$BUILD_HOME" "${SCITER_ARGS[@]}")" || die "find as $BUILD_USER failed while looking for libsciter"
    [[ -z "$found" ]] || die "proprietary Sciter library found: $found"
    echo "ok   no libsciter file under $HOME, $BUILD_HOME or $out_dir"
}

check_no_sciter_binary() {
    local dynamic
    dynamic="$(readelf -d "$out_dir/rustdesk" 2>&1)" || die "$out_dir/rustdesk is not an ELF file readelf can read"
    if grep -qi sciter <<<"$dynamic"; then
        die "rustdesk links Sciter"
    fi
    echo "ok   no Sciter in DT_NEEDED of $out_dir/rustdesk"
}

write_licences() {
    (cd "$source_tree" && timeout "$TOOL_TIMEOUT_SECONDS" env PATH="$RUST_PREFIX/bin:$PATH" cargo metadata --offline --locked --format-version 1 \
        --features "$FEATURES" --filter-platform "$TARGET_TRIPLE" >"$out_dir/metadata.json") || die "cargo metadata failed"
    python3 -I - "$out_dir/metadata.json" >"$out_dir/licences.tsv" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
used = {node["id"] for node in meta["resolve"]["nodes"]}
rows = sorted((p["name"], p["version"], p["license"] or "NONE:" + str(p["license_file"]), p["source"] or "path") for p in meta["packages"] if p["id"] in used)
print("name\tversion\tlicence\tsource")
for row in rows:
    print("\t".join(row))
PY
    rm -f "$out_dir/metadata.json"
    echo "ok   licences.tsv: $(($(wc -l <"$out_dir/licences.tsv") - 1)) packages"
}

check_source_listing() {
    local listing entry spec
    listing="$(tar -tf "$out_dir/source.tar")" || die "cannot list $out_dir/source.tar"
    for entry in build.sh build-lib.sh unit-build.sh libyuv.pc patches/series; do
        grep -qxF "rd-endpoint/$entry" <<<"$listing" || die "source.tar lacks rd-endpoint/$entry"
    done
    for spec in "${series_args[@]}"; do
        grep -qxF "rd-endpoint/patches/${spec%%:*}" <<<"$listing" || die "source.tar lacks the patch ${spec%%:*}"
    done
}

write_source() {
    local dir="$HOME/bsrc" epoch
    epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
    rm -rf "$dir"
    mkdir "$dir" "$dir/rd-endpoint"
    mkdir "$dir/rd-endpoint/patches"
    cp "$stage/patches/"* "$dir/rd-endpoint/patches/"
    cp "$SCRIPT_DIR/build.sh" "$SCRIPT_DIR/build-lib.sh" "$UNIT_SCRIPT" "$PKGCONFIG_DIR/libyuv.pc" "$dir/rd-endpoint/"
    git -C "$source_tree" ls-files -z --recurse-submodules | tar -C "$source_tree" --null -T - -cf "$dir/tree.tar"
    (cd "$source_tree" && timeout "$TOOL_TIMEOUT_SECONDS" env PATH="$RUST_PREFIX/bin:$PATH" cargo vendor --locked --offline "$dir/vendor" >"$dir/vendor-config.toml") ||
        die "cargo vendor failed"
    tar -C "$dir" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -cf "$out_dir/source.tar" tree.tar vendor vendor-config.toml rd-endpoint
    rm -rf "$dir"
    check_source_listing
    echo "ok   source.tar $(sha256sum "$out_dir/source.tar" | cut -d' ' -f1)"
}

on_exit() {
    local status=$?
    remove_egress_table
    rm -rf "$stage"
    [[ "$status" -eq 0 ]] || rm -f "$out_dir/rustdesk"
}

deliver_binary() {
    local delivered expected
    rm -f "$out_dir/rustdesk"
    cp "$stage/rustdesk-${BUILD_RUNS[0]}" "$out_dir/rustdesk" || die "cannot copy the binary into $out_dir"
    chmod 0755 "$out_dir/rustdesk"
    delivered="$(sha256sum "$out_dir/rustdesk" | cut -d' ' -f1)"
    echo "ok   delivered $out_dir/rustdesk sha256 $delivered"
    for expected in "${digests[@]}" "$pinned"; do
        [[ "$delivered" == "$expected" ]] || die "delivered file $delivered differs from $expected (build digests ${digests[*]}, pin $pinned): nothing delivered"
    done
}

final_check() {
    local final expected
    final="$(sha256sum "$out_dir/rustdesk" | cut -d' ' -f1)"
    for expected in "${digests[@]}" "$pinned"; do
        [[ "$final" == "$expected" ]] || die "final file $final differs from $expected (build digests ${digests[*]}, pin $pinned): nothing delivered"
    done
    echo "rd-endpoint-build: ok, delivered rustdesk sha256 $final, equal to both builds and the pin"
}

check_user
mkdir -p "$out_dir"
rm -f "$out_dir/rustdesk"
stage="$(mktemp -d "$HOME/.rd-stage.XXXXXX")"
trap on_exit EXIT
check_build_user
check_toolchain_packages "before the builds"
check_clean_tree
series_args=()
check_series
pinned="$(pinned_digest)"
epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
check_no_sciter_files
drop_egress
digests=()
for run in "${BUILD_RUNS[@]}"; do
    build_one "$run"
done
check_no_survivors "both builds done"
check_toolchain_packages "after the builds"
check_no_egress
remove_egress_table
[[ "${digests[0]}" == "${digests[1]}" ]] || die "the two builds differ: ${digests[0]} and ${digests[1]}"
[[ "${digests[0]}" == "$pinned" ]] || die "build digest ${digests[0]} differs from the pin $pinned"
deliver_binary
check_no_sciter_files
check_no_sciter_binary
write_licences
write_source
final_check
