#!/usr/bin/env bash
# Usage: install-sccache.sh
# Installs the pinned sccache (Apache-2.0, development tool only, never shipped) into ~/.cargo/bin and prints the binary's SHA-256.
# CARGO_INSTALL_ROOT=<dir> installs into <dir>/bin instead. A running server keeps its own binary and is not touched.
# cargo checks the crate checksums against the registry index; --locked uses the crate's own Cargo.lock.
# At least 0.21.0: an older server loses a compile slot for ever when a client is killed. No default features: local cache only.
# The build never goes through a cache server, which may be the stuck one this replaces.
set -euo pipefail

readonly SCCACHE_VERSION="0.22.0"

unset RUSTC_WRAPPER CARGO_TARGET_DIR
PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
cargo install --locked --no-default-features --version "$SCCACHE_VERSION" sccache
installed="${CARGO_INSTALL_ROOT:-$HOME/.cargo}/bin/sccache"
found=$("$installed" --version)
echo "$found"
if [[ "$found" != "sccache $SCCACHE_VERSION" ]]; then
    echo "install-sccache: $installed is \"$found\", expected $SCCACHE_VERSION" >&2
    exit 1
fi
sha256sum "$installed"
