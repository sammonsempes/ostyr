#!/usr/bin/env bash
# Usage: install-cargo-mutants.sh
# Installs the pinned cargo-mutants (MIT, development tool only, never shipped) into ~/.cargo/bin and prints the binary's SHA-256.
# cargo checks the crate checksums against the registry index; --locked uses the crate's own Cargo.lock.
set -euo pipefail

readonly CARGO_MUTANTS_VERSION="27.1.0"

PATH="$HOME/.cargo/bin:$PATH"
cargo install --locked --version "$CARGO_MUTANTS_VERSION" cargo-mutants
cargo mutants --version
sha256sum "$HOME/.cargo/bin/cargo-mutants"
