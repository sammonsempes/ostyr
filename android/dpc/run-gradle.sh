#!/usr/bin/env bash
# Usage: android/dpc/run-gradle.sh <gradle arguments...>
# Runs the pinned Gradle from target/android-toolchain with every output under target/android and no daemon, from the android/dpc project directory.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

[[ -x "$GRADLE_HOME/bin/gradle" ]] || { echo "run-gradle.sh: toolchain missing, run android/dpc/toolchain.sh first" >&2; exit 1; }
mkdir -p "$BUILD_ROOT"
cd "$DPC_DIR"
exec "$GRADLE_HOME/bin/gradle" --no-daemon --console=plain \
    --project-cache-dir "$BUILD_ROOT/project-cache" \
    -Pkotlin.project.persistent.dir="$BUILD_ROOT/kotlin" \
    "$@"
