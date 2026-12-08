#!/usr/bin/env bash
# Usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>      (inside the rd-build VM, as the lab user, never root)
# Reproducible Linux build of the RustDesk 1.5.3 device endpoint: the tree must be the pinned commit, clean, with hbb_common at its gitlink; the one patch
# (patches/0001, build date from SOURCE_DATE_EPOCH) must match its SHA-256 in SHA256SUMS and is applied to a copy only; egress of the build user is dropped by
# nftables (the counter is read after each build); the tree is built twice in turn, each time from a fresh copy in ~/b with a cold target directory, offline and
# locked; the two binaries must be byte identical and equal to the digest pinned in SHA256SUMS. <out-dir> then holds rustdesk, licences.tsv (cargo metadata)
# and source.tar (tree, hbb_common and the cargo vendor output: the AGPL corresponding source).
set -euo pipefail

readonly USAGE="usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>"
readonly RUST_PREFIX="/opt/rust"
readonly HBB_COMMON_PATH="libs/hbb_common"
readonly FEATURES="linux-pkg-config"
readonly TARGET_TRIPLE="x86_64-unknown-linux-gnu"
readonly BUILD_TIMEOUT_SECONDS=10800
readonly TOOL_TIMEOUT_SECONDS=1800
readonly NFT_TABLE="rd_build_egress"
readonly BUILD_DIR_NAME="b"
readonly BUILD_RUNS=(1 2)
readonly PATCH_NAME="patches/0001-build-date-from-source-date-epoch.patch"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PKGCONFIG_DIR="$SCRIPT_DIR/pkgconfig"
readonly PATCH_FILE="$SCRIPT_DIR/$PATCH_NAME"

source_tree="$(realpath "${1:?$USAGE}")"
out_dir="${2:?$USAGE}"
pins="${3:?$USAGE}"
sums="${4:?$USAGE}"
# shellcheck source=/dev/null
source "$pins"

die() {
    echo "rd-endpoint-build: $*" >&2
    exit 1
}

check_user() {
    [[ "$(id -u)" -ne 0 ]] || die "refusing to build as root: run as the lab user"
    [[ "$(stat -c %u "$source_tree")" == "$(id -u)" ]] || die "$source_tree is not owned by user $(id -un)"
    [[ "$("$RUST_PREFIX/bin/rustc" --version)" == "rustc $RD_RUST_VERSION "* ]] || die "rustc is not $RD_RUST_VERSION"
}

check_clean_tree() {
    local head gitlink actual dirty
    head="$(git -C "$source_tree" rev-parse HEAD)"
    [[ "$head" == "$RD_COMMIT" ]] || die "tree is at $head, the pin is $RD_COMMIT"
    gitlink="$(git -C "$source_tree" ls-tree HEAD "$HBB_COMMON_PATH" | awk '{print $3}')"
    actual="$(git -C "$source_tree/$HBB_COMMON_PATH" rev-parse HEAD)"
    [[ "$actual" == "$gitlink" ]] || die "$HBB_COMMON_PATH is at $actual, the gitlink is $gitlink"
    dirty="$(git -C "$source_tree" status --porcelain --untracked-files=all | head -n 1)"
    [[ -z "$dirty" ]] || die "tree is not clean, first entry: $dirty"
    echo "ok   tree at $head, $HBB_COMMON_PATH at $gitlink, no change"
}

pinned_digest() {
    local digest
    digest="$(awk '$2 == "rustdesk" {print $1}' "$sums")"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "$sums holds no valid SHA-256 for rustdesk"
    printf '%s' "$digest"
}

check_patch() {
    local pinned actual
    pinned="$(awk -v name="$PATCH_NAME" '$2 == name {print $1}' "$sums")"
    [[ "$pinned" =~ ^[0-9a-f]{64}$ ]] || die "$sums holds no valid SHA-256 for $PATCH_NAME"
    actual="$(sha256sum "$PATCH_FILE" | cut -d' ' -f1)"
    [[ "$actual" == "$pinned" ]] || die "$PATCH_NAME is $actual, the pin is $pinned"
    echo "ok   $PATCH_NAME sha256 $actual"
}

drop_egress() {
    local uid
    uid="$(id -u)"
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY
    mkdir -p "$HOME/.cargo"
    printf '[net]\noffline = true\n' >"$HOME/.cargo/config.toml"
    sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    sudo nft -f - <<RULES
table inet $NFT_TABLE {
    chain output {
        type filter hook output priority 0; policy accept;
        oifname "lo" accept
        ct state established,related accept
        meta skuid $uid counter drop
    }
}
RULES
    echo "ok   egress of uid $uid dropped, cargo proxy removed"
}

dropped_packets() {
    sudo nft list chain inet "$NFT_TABLE" output | sed -n 's/.*counter packets \([0-9]*\) bytes.*drop.*/\1/p'
}

build_one() {
    local run="$1" dir="$HOME/$BUILD_DIR_NAME" epoch prefix rustflags="" cflags=""
    local prefixes=("$dir=/build/src" "$HOME/.cargo/registry=/build/registry" "$HOME/.cargo/git=/build/git")
    epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
    rm -rf "$dir"
    cp -a "$source_tree" "$dir"
    git -C "$dir/$HBB_COMMON_PATH" apply --check "$PATCH_FILE" || die "$PATCH_NAME does not apply"
    git -C "$dir/$HBB_COMMON_PATH" apply "$PATCH_FILE"
    for prefix in "${prefixes[@]}"; do
        rustflags+=" --remap-path-prefix=$prefix"
        cflags+=" -ffile-prefix-map=$prefix"
    done
    (
        cd "$dir"
        timeout "$BUILD_TIMEOUT_SECONDS" env -i PATH="$RUST_PREFIX/bin:/usr/local/bin:/usr/bin:/bin" HOME="$HOME" CARGO_HOME="$HOME/.cargo" \
            LC_ALL=C TZ=UTC PKG_CONFIG_PATH="$PKGCONFIG_DIR" SOURCE_DATE_EPOCH="$epoch" CARGO_TARGET_DIR="$dir/target" RUSTFLAGS="${rustflags# }" \
            CFLAGS="${cflags# }" CXXFLAGS="${cflags# }" \
            cargo build --release --locked --offline --features "$FEATURES" --bin rustdesk >&2
    ) || die "cargo build in $dir failed"
    cp "$dir/target/release/rustdesk" "$HOME/rustdesk-run$run"
    sha256sum "$HOME/rustdesk-run$run" | cut -d' ' -f1
}

check_no_sciter_files() {
    local found
    found="$(find "$HOME" "$out_dir" -name 'libsciter*' -not -name '*.rmeta' -not -name '*.rlib' -not -name '*.d' -not -path "$HOME/.cache/*" 2>/dev/null | head -n 1)"
    [[ -z "$found" ]] || die "proprietary Sciter library found: $found"
    echo "ok   no libsciter file under $HOME or $out_dir"
}

check_no_sciter_binary() {
    local dynamic
    dynamic="$(readelf -d "$out_dir/rustdesk" 2>&1)" || die "$out_dir/rustdesk is not an ELF file readelf can read"
    if grep -qi sciter <<<"$dynamic"; then
        die "rustdesk links Sciter"
    fi
    echo "ok   no Sciter in DT_NEEDED of $out_dir/rustdesk"
}

check_no_egress() {
    local packets
    packets="$(dropped_packets)"
    [[ "$packets" == 0 ]] || die "the build user tried $packets outbound packets (nft drop counter)"
    echo "ok   nft drop counter $packets"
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

write_source() {
    local dir="$HOME/bsrc" epoch
    epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
    rm -rf "$dir"
    mkdir "$dir" "$dir/rd-endpoint"
    cp "$PATCH_FILE" "$SCRIPT_DIR/build.sh" "$PKGCONFIG_DIR/libyuv.pc" "$dir/rd-endpoint/"
    git -C "$source_tree" ls-files -z --recurse-submodules | tar -C "$source_tree" --null -T - -cf "$dir/tree.tar"
    (cd "$source_tree" && timeout "$TOOL_TIMEOUT_SECONDS" env PATH="$RUST_PREFIX/bin:$PATH" cargo vendor --locked --offline "$dir/vendor" >"$dir/vendor-config.toml") ||
        die "cargo vendor failed"
    tar -C "$dir" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -cf "$out_dir/source.tar" tree.tar vendor vendor-config.toml rd-endpoint
    rm -rf "$dir"
    echo "ok   source.tar $(sha256sum "$out_dir/source.tar" | cut -d' ' -f1)"
}

remove_egress_table() {
    sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true
}

on_exit() {
    local status=$?
    remove_egress_table
    [[ "$status" -eq 0 ]] || rm -f "$out_dir/rustdesk"
}

deliver_binary() {
    local delivered expected
    rm -f "$out_dir/rustdesk"
    cp "$HOME/rustdesk-run${BUILD_RUNS[0]}" "$out_dir/rustdesk"
    delivered="$(sha256sum "$out_dir/rustdesk" | cut -d' ' -f1)"
    echo "ok   delivered $out_dir/rustdesk sha256 $delivered"
    for expected in "${digests[@]}" "$pinned"; do
        [[ "$delivered" == "$expected" ]] || die "delivered file $delivered differs from $expected (build digests ${digests[*]}, pin $pinned): nothing delivered"
    done
}

check_user
mkdir -p "$out_dir"
rm -f "$out_dir/rustdesk"
trap on_exit EXIT
check_clean_tree
check_patch
pinned="$(pinned_digest)"
check_no_sciter_files
drop_egress
digests=()
for run in "${BUILD_RUNS[@]}"; do
    digests+=("$(build_one "$run")")
    echo "ok   build $run rustdesk sha256 ${digests[-1]}"
    check_no_egress
done
remove_egress_table
[[ "${digests[0]}" == "${digests[1]}" ]] || die "the two builds differ: ${digests[0]} and ${digests[1]}"
[[ "${digests[0]}" == "$pinned" ]] || die "build digest ${digests[0]} differs from the pin $pinned"
deliver_binary
check_no_sciter_files
check_no_sciter_binary
write_licences
write_source
echo "rd-endpoint-build: ok, delivered rustdesk sha256 $(sha256sum "$out_dir/rustdesk" | cut -d' ' -f1), equal to both builds and the pin"
