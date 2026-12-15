#!/usr/bin/env bash
# Usage: lab/tests/v0-stage-key.sh <repo dir>
# Prints the key of the agent stage v0-flow.sh may reuse: the SHA-256 of the content of every tracked file the stage is built from, so a stage built from another
# tree is never reused (a cached stage of 2026-12-06 settled orders but wrote no outcome line, F186) and an uncommitted edit changes the key.
set -euo pipefail
PATH=/usr/bin:/bin

readonly KEY_LENGTH=16
readonly STAGE_SOURCES=(crates Cargo.toml Cargo.lock rust-toolchain.toml deploy/agent-linux/build.sh lab/ebpf-build.sh)

repo="${1:?usage: v0-stage-key.sh <repo dir>}"
cd "$repo"
git ls-files -z -- "${STAGE_SOURCES[@]}" | xargs -0 sha256sum | sha256sum | cut -c1-"$KEY_LENGTH"
