#!/usr/bin/env bash
# Usage: rd-build-vm.sh <archive> <rust-tarball> <work-dir> <debs-dir>      (inside the rd-build VM, as the lab user with sudo, copied by the setup script)
# Order: pinned Ubuntu packages (the GCC 13 toolchain from the pinned snapshot .debs, F148), the build user rdbuild (no sudo, no group, mode 0700 home), Rust, the superproject at the pinned commit through the proxy, the tree compared with the archive, hbb_common at its
# gitlink only, `cargo fetch --locked`. Every check names its path or package and exits non-zero. RD_BUILD_PINS and RD_BUILD_SOURCE_TREE exist for the tests of the checks.
set -euo pipefail

readonly PINS="${RD_BUILD_PINS:-$(dirname "${BASH_SOURCE[0]}")/rd-build-pins.env}"
readonly COMMAND_TIMEOUT_SECONDS=1800
readonly HBB_COMMON_PATH="libs/hbb_common"
readonly RUST_PREFIX="/opt/rust"
readonly BUILD_USER="rdbuild"
readonly BUILD_HOME="/home/rdbuild"
readonly USAGE="usage: rd-build-vm.sh <archive> <rust-tarball> <work-dir> <debs-dir>"

archive="${1:?$USAGE}"
rust_tarball="${2:?$USAGE}"
work="${3:?$USAGE}"
debs_directory="${4:?$USAGE}"
# shellcheck source=rd-build-pins.env
source "$PINS"

die() {
    echo "rd-build: $*" >&2
    exit 1
}

check_digest() {
    local actual
    actual="$(sha256sum "$1" | cut -d' ' -f1)"
    [[ "$actual" == "$2" ]] || die "$1 does not match the pinned SHA-256 $2: $actual"
    echo "ok   sha256 $actual $(basename "$1")"
}

proxy_from_environment() {
    sed -n 's/^http_proxy=//p' /etc/environment
}

stop_unattended_upgrades() {
    local unit
    sudo systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || die "cannot mask the apt timers and unattended-upgrades"
    for unit in apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service; do
        [[ "$(systemctl is-enabled "$unit" 2>/dev/null || true)" == masked ]] || die "$unit is not masked"
        [[ "$(systemctl is-active "$unit" 2>/dev/null || true)" != active ]] || die "$unit is active"
    done
    echo "ok   apt-daily.timer, apt-daily-upgrade.timer and unattended-upgrades.service masked"
}

install_packages() {
    local entry name version candidate pool_path digest deb_files=()
    stop_unattended_upgrades
    for entry in "${RD_DEBS[@]}"; do
        read -r name version pool_path digest <<<"$entry"
        check_digest "$debs_directory/$(basename "$pool_path")" "$digest"
        deb_files+=("$debs_directory/$(basename "$pool_path")")
    done
    sudo apt-get update -o DPkg::Lock::Timeout=600 >/dev/null
    for entry in "${RD_PACKAGES[@]}"; do
        name="${entry%%=*}"
        version="${entry#*=}"
        candidate="$(apt-cache policy "$name" | sed -n 's/^  Candidate: //p')"
        [[ "$candidate" == "$version" ]] || die "package $name: candidate '$candidate' differs from the pin '$version'"
    done
    sudo DEBIAN_FRONTEND=noninteractive timeout "$COMMAND_TIMEOUT_SECONDS" apt-get install -y -o DPkg::Lock::Timeout=600 \
        --allow-downgrades "${deb_files[@]}" git build-essential pkg-config cmake curl xz-utils ca-certificates "${RD_PACKAGES[@]}" >/dev/null
    for entry in "${RD_DEBS[@]}"; do
        read -r name version pool_path digest <<<"$entry"
        [[ "$(dpkg-query -W -f='${Version}' "$name")" == "$version" ]] || die "package $name is not installed at the snapshot version $version"
        echo "ok   snapshot package $name $version"
    done
    for entry in "${RD_PACKAGES[@]}"; do
        name="${entry%%=*}"
        version="${entry#*=}"
        [[ "$(dpkg-query -W -f='${Version}' "$name")" == "$version" ]] || die "package $name is not installed at $version"
        echo "ok   package $name $version"
    done
}

create_build_user() {
    id -u "$BUILD_USER" >/dev/null 2>&1 || sudo useradd --create-home --home-dir "$BUILD_HOME" --shell /usr/sbin/nologin --user-group "$BUILD_USER"
    sudo chmod 0700 "$BUILD_HOME"
    [[ "$(id -Gn "$BUILD_USER")" == "$(id -gn "$BUILD_USER")" ]] || die "$BUILD_USER has supplementary groups: $(id -Gn "$BUILD_USER")"
    [[ "$(stat -c %a "$BUILD_HOME")" == 700 ]] || die "$BUILD_HOME is not mode 0700"
    sudo -l -U "$BUILD_USER" | grep -q 'is not allowed to run sudo' || die "$BUILD_USER may run sudo"
    [[ ! -e "/var/lib/systemd/linger/$BUILD_USER" ]] || die "linger enabled for $BUILD_USER"
    echo "ok   build user $BUILD_USER uid $(id -u "$BUILD_USER"), home $BUILD_HOME mode 0700, no supplementary group, no sudo, no linger"
}

install_rust() {
    local unpacked="$work/rust"
    mkdir -p "$unpacked"
    tar -xJf "$rust_tarball" -C "$unpacked" --strip-components=1
    sudo "$unpacked/install.sh" --prefix="$RUST_PREFIX" --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null
    [[ "$("$RUST_PREFIX/bin/rustc" --version)" == "rustc $RD_RUST_VERSION "* ]] || die "rustc is not $RD_RUST_VERSION"
    "$RUST_PREFIX/bin/rustc" --version
    "$RUST_PREFIX/bin/cargo" --version
}

clone_superproject() {
    local source_dir="$1" tagged head
    tagged="$(timeout "$COMMAND_TIMEOUT_SECONDS" git ls-remote "$RD_REPOSITORY_URL" "refs/tags/$RD_VERSION" "refs/tags/$RD_VERSION^{}" | tail -n 1 | cut -f1)"
    [[ "$tagged" == "$RD_COMMIT" ]] || die "tag $RD_VERSION points at '$tagged', the pin is $RD_COMMIT"
    git init -q "$source_dir"
    git -C "$source_dir" remote add origin "$RD_REPOSITORY_URL"
    timeout "$COMMAND_TIMEOUT_SECONDS" git -C "$source_dir" fetch -q --depth 1 origin "$RD_COMMIT" || die "commit $RD_COMMIT cannot be fetched"
    git -C "$source_dir" checkout -q --detach FETCH_HEAD
    head="$(git -C "$source_dir" rev-parse HEAD)"
    [[ "$head" == "$RD_COMMIT" ]] || die "checked out $head, the pin is $RD_COMMIT"
    echo "ok   superproject HEAD $head"
}

tree_listing() {
    (cd "$1" && find . -path ./.git -prune -o -printf '%y %m %l %P\n' | LC_ALL=C sort)
}

first_difference() {
    local output status
    output="$("$@")" && status=0 || status=$?
    [[ "$status" -le 1 ]] || die "$1 failed with status $status"
    grep -m1 -E '^([<>]|Files |Only in )' <<<"$output" || true
}

compare_with_archive() {
    local source_dir="$1" extracted="$work/archive" first
    mkdir -p "$extracted"
    tar -xzf "$archive" -C "$extracted" --strip-components=1
    first="$(first_difference diff <(tree_listing "$source_dir") <(tree_listing "$extracted"))"
    [[ -z "$first" ]] || die "clone and archive differ in the file list or modes, first entry: $first"
    first="$(first_difference diff -rq --no-dereference -x .git "$source_dir" "$extracted")"
    [[ -z "$first" ]] || die "clone and archive differ, first path: $first"
    echo "ok   clone and archive trees identical ($(tree_listing "$extracted" | wc -l) entries, .git excluded, $HBB_COMMON_PATH empty in both)"
}

init_hbb_common() {
    local source_dir="$1" gitlink actual initialised
    gitlink="$(git -C "$source_dir" ls-tree HEAD "$HBB_COMMON_PATH" | awk '{print $3}')"
    [[ "$gitlink" =~ ^[0-9a-f]{40}$ ]] || die "$HBB_COMMON_PATH is not a gitlink in $RD_COMMIT"
    timeout "$COMMAND_TIMEOUT_SECONDS" git -C "$source_dir" submodule update --init --depth 1 "$HBB_COMMON_PATH" || die "$HBB_COMMON_PATH cannot be fetched at $gitlink"
    actual="$(git -C "$source_dir/$HBB_COMMON_PATH" rev-parse HEAD)"
    [[ "$actual" == "$gitlink" ]] || die "$HBB_COMMON_PATH is at $actual, the gitlink is $gitlink"
    initialised="$(git -C "$source_dir" submodule status | grep -vc '^-' || true)"
    [[ "$initialised" == 1 ]] || die "$initialised submodules are initialised, expected only $HBB_COMMON_PATH"
    echo "ok   $HBB_COMMON_PATH at gitlink $gitlink"
}

fetch_crates() {
    local source_dir="$1" proxy
    proxy="$(proxy_from_environment)"
    [[ "$proxy" =~ ^http://[0-9.]+:3128$ ]] || die "the VM names no lab proxy"
    mkdir -p "$HOME/.cargo"
    printf '[http]\nproxy = "%s"\n' "$proxy" >"$HOME/.cargo/config.toml"
    (cd "$source_dir" && PATH="$RUST_PREFIX/bin:$PATH" timeout "$COMMAND_TIMEOUT_SECONDS" cargo fetch --locked) || die "cargo fetch --locked failed"
    chmod -R go+rX "$HOME/.cargo/registry" "$HOME/.cargo/git"
    echo "ok   cargo fetch --locked: $(grep -c '^\[\[package\]\]' "$source_dir/Cargo.lock") packages in Cargo.lock, $(grep -c '^source = "git+' "$source_dir/Cargo.lock") from git, $(du -sh "$HOME/.cargo" | cut -f1) in ~/.cargo"
}

mkdir -p "$work"
check_digest "$archive" "$RD_ARCHIVE_SHA256"
check_digest "$rust_tarball" "$RD_RUST_SHA256"
install_packages
create_build_user
install_rust
http_proxy="$(proxy_from_environment)"
https_proxy="$http_proxy"
export http_proxy https_proxy
source_tree="${RD_BUILD_SOURCE_TREE:-$HOME/rustdesk}"
[[ ! -e "$source_tree" ]] || die "$source_tree exists already"
clone_superproject "$source_tree"
compare_with_archive "$source_tree"
init_hbb_common "$source_tree"
fetch_crates "$source_tree"
df -h / | tail -n 1
echo "rd-build: ready, source tree $source_tree, Rust at $RUST_PREFIX/bin"
