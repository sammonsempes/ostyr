#!/usr/bin/env bash
# Usage: unit-build.sh <source-tree> <epoch> <output-name>      (as rdbuild, inside the transient unit that build.sh starts; never run by hand)
# Cleans the build user's home, copies the pinned tree into ~/b, applies the one patch to that copy, and builds offline and locked with a cold target
# directory. The registry and git checkouts of the lab user are read-only bind mounts, reached through a fresh CARGO_HOME of the build user.
set -euo pipefail

readonly USAGE="usage: unit-build.sh <source-tree> <epoch> <output-name>"
readonly RUST_PREFIX="/opt/rust"
readonly HBB_COMMON_PATH="libs/hbb_common"
readonly FEATURES="linux-pkg-config"
readonly BUILD_DIR_NAME="b"
readonly CARGO_HOME_NAME="cargo-home"
readonly PATCH_NAME="patches/0001-build-date-from-source-date-epoch.patch"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PKGCONFIG_DIR="$SCRIPT_DIR/pkgconfig"
readonly PATCH_FILE="$SCRIPT_DIR/$PATCH_NAME"

source_tree="${1:?$USAGE}"
epoch="${2:?$USAGE}"
output_name="${3:?$USAGE}"
lab_cargo_home="${RD_LAB_CARGO_HOME:?RD_LAB_CARGO_HOME names the lab cargo home}"
dir="$HOME/$BUILD_DIR_NAME"
cargo_home="$HOME/$CARGO_HOME_NAME"

die() {
    echo "rd-endpoint-unit: $*" >&2
    exit 1
}

[[ "$(id -un)" == rdbuild ]] || die "must run as rdbuild"
[[ "$epoch" =~ ^[0-9]+$ ]] || die "epoch '$epoch' is not an integer"
find "$HOME" -mindepth 1 -delete || die "cannot clean $HOME"
mkdir "$cargo_home"
ln -s "$lab_cargo_home/registry" "$cargo_home/registry"
ln -s "$lab_cargo_home/git" "$cargo_home/git"
printf '[net]\noffline = true\n' >"$cargo_home/config.toml"
cp -a "$source_tree" "$dir"
git -C "$dir/$HBB_COMMON_PATH" apply --check "$PATCH_FILE" || die "$PATCH_NAME does not apply"
git -C "$dir/$HBB_COMMON_PATH" apply "$PATCH_FILE" || die "$PATCH_NAME cannot be applied"
rustflags=""
cflags=""
for prefix in "$dir=/build/src" "$cargo_home/registry=/build/registry" "$cargo_home/git=/build/git"; do
    rustflags+=" --remap-path-prefix=$prefix"
    cflags+=" -ffile-prefix-map=$prefix"
done
cd "$dir"
env -i PATH="$RUST_PREFIX/bin:/usr/local/bin:/usr/bin:/bin" HOME="$HOME" CARGO_HOME="$cargo_home" \
    LC_ALL=C TZ=UTC PKG_CONFIG_PATH="$PKGCONFIG_DIR" SOURCE_DATE_EPOCH="$epoch" CARGO_TARGET_DIR="$dir/target" RUSTFLAGS="${rustflags# }" \
    CFLAGS="${cflags# }" CXXFLAGS="${cflags# }" \
    cargo build --release --locked --offline --features "$FEATURES" --bin rustdesk || die "cargo build in $dir failed"
cp "$dir/target/release/rustdesk" "$HOME/$output_name" || die "cannot copy the binary"
echo "ok   unit built $HOME/$output_name"
