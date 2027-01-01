#!/usr/bin/env bash
# Usage: rd-build-fetch.sh <directory>      (on the host: second channel for the RustDesk source and the Rust toolchain tarball)
# Downloads the SourceForge `rustdesk.mirror` source archive the standalone Rust tarball and the pinned snapshot .debs (RD_DEBS, into <directory>/debs) into <directory>, checks each against the pins of
# rd-build-pins.env (override the file with RD_BUILD_PINS, test of the checks only) and prints the three paths. The VM never downloads either.
set -euo pipefail

readonly DOWNLOAD_TIMEOUT_SECONDS=900
readonly PINS="${RD_BUILD_PINS:-$(dirname "${BASH_SOURCE[0]}")/rd-build-pins.env}"
readonly RUST_BASE_URL="https://static.rust-lang.org/dist"

directory="${1:?usage: rd-build-fetch.sh <directory>}"
# shellcheck source=rd-build-pins.env
source "$PINS"
readonly RUST_FILE="rust-$RD_RUST_VERSION-x86_64-unknown-linux-gnu.tar.xz"

download() {
    curl --fail --location --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" --output "$2" "$1"
}

check_digest() {
    local actual
    actual="$(sha256sum "$1" | cut -d' ' -f1)"
    echo "sha256 $actual $(basename "$1")" >&2
    if [[ "$actual" != "$2" ]]; then
        rm -f "$1"
        echo "$1 does not match the pinned SHA-256 $2: $actual" >&2
        exit 1
    fi
}

mkdir -p "$directory"
archive="$directory/rustdesk-$RD_VERSION-source.tar.gz"
download "$RD_ARCHIVE_URL" "$archive"
check_digest "$archive" "$RD_ARCHIVE_SHA256"

rust="$directory/$RUST_FILE"
download "$RUST_BASE_URL/$RUST_FILE" "$rust"
check_digest "$rust" "$RD_RUST_SHA256"
published="$(download "$RUST_BASE_URL/$RUST_FILE.sha256" /dev/stdout | cut -d' ' -f1)"
if [[ "$published" != "$RD_RUST_SHA256" ]]; then
    echo "the published $RUST_FILE.sha256 ($published) differs from the pin $RD_RUST_SHA256" >&2
    exit 1
fi
debs="$directory/debs"
mkdir -p "$debs"
for entry in "${RD_DEBS[@]}"; do
    read -r _ _ pool_path digest <<<"$entry"
    deb="$debs/$(basename "$pool_path")"
    download "$RD_DEB_SNAPSHOT_URL/$pool_path" "$deb"
    check_digest "$deb" "$digest"
done
echo "$archive"
echo "$rust"
echo "$debs"
