#!/usr/bin/env bash
# Usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>      (inside the rd-build VM, as the lab user, never root)
# Reproducible Linux build of the RustDesk 1.5.3 device endpoint: the tree must be the pinned commit, clean, with hbb_common at its gitlink; the one patch
# (patches/0001, build date from SOURCE_DATE_EPOCH) must match its SHA-256 in SHA256SUMS. Each build runs as the dedicated user rdbuild (no sudo, no group,
# home 0700) in a transient systemd unit whose control group is killed when the main process exits (unit-build.sh); every packet of rdbuild is dropped by
# nftables (the counter is read after each unit); the tree is built twice in turn, each time offline and locked with a cold target directory. After each unit
# no rdbuild process may remain; the binary is copied out as the lab user, hashed, and the copy in <out-dir> is the file every later check reads: the two
# digests must be equal and equal to the one pinned in SHA256SUMS. <out-dir> then holds rustdesk, licences.tsv (cargo metadata) and source.tar (tree,
# hbb_common and the cargo vendor output: the AGPL corresponding source).
set -euo pipefail

readonly USAGE="usage: build.sh <source-tree> <out-dir> <rd-build-pins.env> <SHA256SUMS>"
readonly RUST_PREFIX="/opt/rust"
readonly HBB_COMMON_PATH="libs/hbb_common"
readonly FEATURES="linux-pkg-config"
readonly TARGET_TRIPLE="x86_64-unknown-linux-gnu"
readonly BUILD_TIMEOUT_SECONDS=10800
readonly TOOL_TIMEOUT_SECONDS=1800
readonly NFT_TABLE="rd_build_egress"
readonly BUILD_USER="rdbuild"
readonly BUILD_HOME="/home/rdbuild"
readonly UNIT_TIMEOUT_STOP_SECONDS=30
readonly SETTLE_ATTEMPTS=10
readonly BUILD_RUNS=(1 2)
readonly SCITER_ARGS=(-name 'libsciter*' -not -name '*.rmeta' -not -name '*.rlib' -not -name '*.d' -print -quit)
readonly PATCH_NAME="patches/0001-build-date-from-source-date-epoch.patch"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PKGCONFIG_DIR="$SCRIPT_DIR/pkgconfig"
readonly UNIT_SCRIPT="$SCRIPT_DIR/unit-build.sh"
readonly PATCH_FILE="$SCRIPT_DIR/$PATCH_NAME"

source_tree="$(realpath "${1:?$USAGE}")"
out_dir="$(realpath -m "${2:?$USAGE}")"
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
    [[ "$source_tree$SCRIPT_DIR$HOME" != *[[:space:]]* ]] || die "a path holds a blank, systemd bind paths are blank separated"
}

check_build_user() {
    local path groups
    id -u "$BUILD_USER" >/dev/null 2>&1 || die "no build user $BUILD_USER"
    groups="$(id -Gn "$BUILD_USER")"
    [[ "$groups" == "$(id -gn "$BUILD_USER")" ]] || die "$BUILD_USER has supplementary group $groups"
    sudo -n -l -U "$BUILD_USER" | grep -q 'is not allowed to run sudo' || die "$BUILD_USER may run sudo"
    [[ ! -e "/var/lib/systemd/linger/$BUILD_USER" ]] || die "linger enabled for $BUILD_USER"
    [[ "$(stat -c %a "$BUILD_HOME")" == 700 ]] || die "$BUILD_HOME is not mode 0700"
    [[ "$(sysctl -n fs.protected_hardlinks)" == 1 ]] || die "fs.protected_hardlinks is not 1"
    for path in "$out_dir" "$(dirname "$out_dir")" "$SCRIPT_DIR" "$stage"; do
        if sudo -n -u "$BUILD_USER" test -w "$path"; then
            die "$BUILD_USER can write $path"
        fi
    done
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
    uid="$(id -u "$BUILD_USER")"
    sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    sudo nft -f - <<RULES
table inet $NFT_TABLE {
    chain output {
        type filter hook output priority 0; policy accept;
        meta skuid $uid counter drop
    }
}
RULES
    echo "ok   every packet of uid $uid ($BUILD_USER), loopback included, dropped"
}

dropped_packets() {
    sudo nft list chain inet "$NFT_TABLE" output | sed -n 's/.*counter packets \([0-9]*\) bytes.*drop.*/\1/p'
}

check_cargo_readable() {
    local unreadable
    chmod -R go+rX "$HOME/.cargo/registry" "$HOME/.cargo/git" || die "cannot make $HOME/.cargo readable"
    unreadable="$(find "$HOME/.cargo/registry" "$HOME/.cargo/git" ! -perm -o=r -print -quit)" || die "find failed in $HOME/.cargo"
    [[ -z "$unreadable" ]] || die "$BUILD_USER cannot read $unreadable: run chmod -R go+rX on the registry and git checkouts"
}

check_no_survivors() {
    local found="" attempt
    for ((attempt = 0; attempt < SETTLE_ATTEMPTS; attempt++)); do
        found="$(pgrep -u "$BUILD_USER" -l || true)"
        [[ -z "$found" ]] || sleep 1
        [[ -n "$found" ]] || break
    done
    [[ -z "$found" ]] || die "$BUILD_USER process ${found%%$'\n'*} survives ($1)"
}

run_unit() {
    local run="$1" unit="rd-build-$$-$1"
    sudo -n systemd-run --wait --pipe --collect --quiet --unit="$unit" --uid="$BUILD_USER" \
        -p KillMode=control-group -p "TimeoutStopSec=$UNIT_TIMEOUT_STOP_SECONDS" -p "RuntimeMaxSec=$BUILD_TIMEOUT_SECONDS" \
        -p NoNewPrivileges=yes -p PrivateTmp=yes -p RemoveIPC=yes \
        -p "TemporaryFileSystem=$HOME:ro" \
        -p "BindReadOnlyPaths=$source_tree $HOME/.cargo/registry $HOME/.cargo/git $SCRIPT_DIR" \
        --setenv="RD_LAB_CARGO_HOME=$HOME/.cargo" \
        /bin/bash "$UNIT_SCRIPT" "$source_tree" "$epoch" "rustdesk-run$run" >&2 || die "build unit $unit failed (status $?)"
}

fetch_run() {
    local run="$1"
    sudo -n -u "$BUILD_USER" cat "$BUILD_HOME/rustdesk-run$run" | tee "$stage/rustdesk-$run" >/dev/null || die "cannot copy the binary of run $run out of $BUILD_HOME"
    digests+=("$(sha256sum "$stage/rustdesk-$run" | cut -d' ' -f1)")
}

build_one() {
    local run="$1"
    check_build_user
    check_cargo_readable
    check_no_survivors "before run $run"
    run_unit "$run"
    check_no_survivors "after run $run"
    check_no_egress
    fetch_run "$run"
    echo "ok   build $run rustdesk sha256 ${digests[-1]}"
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
    cp "$PATCH_FILE" "$SCRIPT_DIR/build.sh" "$UNIT_SCRIPT" "$PKGCONFIG_DIR/libyuv.pc" "$dir/rd-endpoint/"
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
check_clean_tree
check_patch
pinned="$(pinned_digest)"
epoch="$(git -C "$source_tree" log -1 --format=%ct HEAD)"
check_no_sciter_files
drop_egress
digests=()
for run in "${BUILD_RUNS[@]}"; do
    build_one "$run"
done
check_no_survivors "both builds done"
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
