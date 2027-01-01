#!/usr/bin/env bash
# Usage: unit-build.sh <source-tree> <epoch> <output-name> <name:dir:sha256>...      (as rdbuild, inside the transient unit that build.sh starts; never run by hand)
# Cleans the build user's home, copies the pinned tree into ~/b, copies each patch named in the arguments (the series build.sh verified) into its own home, re-hashes the copy against the argument and applies the copy, in order, to that copy, and builds offline and locked with a cold target
# directory. The registry and git checkouts of the lab user are read-only bind mounts, reached through a fresh CARGO_HOME of the build user.
set -euo pipefail

readonly USAGE="usage: unit-build.sh <source-tree> <epoch> <output-name> <name:dir:sha256>..."
readonly RUST_PREFIX="/opt/rust"
readonly FEATURES="linux-pkg-config"
readonly BUILD_DIR_NAME="b"
readonly CARGO_HOME_NAME="cargo-home"
readonly PATCH_HOME_NAME="patches"
readonly SPEC_PATTERN="^([0-9]{4}-[a-z0-9-]+\\.patch):(\\.|libs/hbb_common):([0-9a-f]{64})$"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly PKGCONFIG_DIR="$SCRIPT_DIR/pkgconfig"
readonly PATCH_SOURCE_DIR="$SCRIPT_DIR/patches"

source_tree="${1:?$USAGE}"
epoch="${2:?$USAGE}"
output_name="${3:?$USAGE}"
shift 3
lab_cargo_home="${RD_LAB_CARGO_HOME:?RD_LAB_CARGO_HOME names the lab cargo home}"
dir="$HOME/$BUILD_DIR_NAME"
cargo_home="$HOME/$CARGO_HOME_NAME"

die() {
    echo "rd-endpoint-unit: $*" >&2
    exit 1
}

[[ "$#" -ge 1 ]] || die "$USAGE"
[[ "$(id -un)" == rdbuild ]] || die "must run as rdbuild"
[[ "$epoch" =~ ^[0-9]+$ ]] || die "epoch '$epoch' is not an integer"
find "$HOME" -mindepth 1 -delete || die "cannot clean $HOME"
mkdir "$cargo_home"
ln -s "$lab_cargo_home/registry" "$cargo_home/registry"
ln -s "$lab_cargo_home/git" "$cargo_home/git"
printf '[net]\noffline = true\n' >"$cargo_home/config.toml"
cp -a "$source_tree" "$dir"
patch_home="$HOME/$PATCH_HOME_NAME"
mkdir "$patch_home"
for spec in "$@"; do
    [[ "$spec" =~ $SPEC_PATTERN ]] || die "series argument refused: ${spec:0:80}"
    patch_name="${BASH_REMATCH[1]}"
    patch_dir="${BASH_REMATCH[2]}"
    patch_copy="$patch_home/$patch_name"
    cp -- "$PATCH_SOURCE_DIR/$patch_name" "$patch_copy" || die "cannot copy $patch_name"
    [[ "$(sha256sum "$patch_copy" | cut -d' ' -f1)" == "${BASH_REMATCH[3]}" ]] || die "$patch_name differs from the digest build.sh verified"
    git -C "$dir/$patch_dir" apply --check "$patch_copy" || die "$patch_name does not apply"
    git -C "$dir/$patch_dir" apply "$patch_copy" || die "$patch_name cannot be applied"
done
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
