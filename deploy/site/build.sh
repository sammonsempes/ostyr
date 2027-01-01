#!/bin/bash -p
# Usage: deploy/site/build.sh <stage dir>
# Builds the musl ostyr-site-collector, ostyr-site-kea, ostyr-site-canary and ostyr-healthcheck (cargo under env -i with a fixed environment, into a fresh target directory) and stages them as
# <stage>/usr/local/bin/<name> with SHA256SUMS, the input of install.sh. The stage must not exist. RESIDUAL: the builder's passwd home (cargo, rustup) is trusted.
set -euo pipefail
PATH=/usr/bin:/bin
umask 022
LC_ALL=C

readonly MUSL_TARGET=x86_64-unknown-linux-musl
readonly BINARIES=(ostyr-site-collector ostyr-site-kea ostyr-site-canary ostyr-healthcheck)

fail() {
    echo "site-build: $1" >&2
    exit 1
}

STAGE_ARG="${1:?usage: deploy/site/build.sh <stage dir>}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly REPO_DIR
[ ! -e "$STAGE_ARG" ] && [ ! -L "$STAGE_ARG" ] || fail "the stage $STAGE_ARG exists: give a new path"
BUILDER_HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
readonly BUILDER_HOME
[ -x "$BUILDER_HOME/.cargo/bin/cargo" ] || fail "no cargo in $BUILDER_HOME/.cargo/bin"
mkdir -p "$REPO_DIR/target"
WORK="$(mktemp -d "$REPO_DIR/target/site-build.XXXXXX")"
readonly WORK
trap 'rm -rf "$WORK"' EXIT
(cd "$REPO_DIR" && env -i PATH="$BUILDER_HOME/.cargo/bin:/usr/bin:/bin" HOME="$BUILDER_HOME" CARGO_HOME="$BUILDER_HOME/.cargo" RUSTUP_HOME="$BUILDER_HOME/.rustup" \
    "$BUILDER_HOME/.cargo/bin/cargo" build --release --locked --target "$MUSL_TARGET" --target-dir "$WORK/target" -p site-collector -p healthcheck) ||
    fail "cargo build failed"
mkdir -m 0755 "$STAGE_ARG" "$STAGE_ARG/usr" "$STAGE_ARG/usr/local" "$STAGE_ARG/usr/local/bin"
for name in "${BINARIES[@]}"; do
    install -m 0755 "$WORK/target/$MUSL_TARGET/release/$name" "$STAGE_ARG/usr/local/bin/$name"
done
(cd "$STAGE_ARG" && sha256sum usr/local/bin/* >SHA256SUMS)
chmod 0644 "$STAGE_ARG/SHA256SUMS"
echo "site-build: staged $STAGE_ARG"
