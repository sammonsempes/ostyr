#!/usr/bin/env bash
# Usage: android/dpc/run-gradle.sh <gradle arguments...>
# Runs the pinned Gradle from target/android-toolchain with every output under target/android and no daemon, from the android/dpc project directory.
# Dependencies come from the read-only cache the coordinator fills with fill-cache.sh, every artefact checked by verification-metadata.xml (strict).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
source "$DPC_DIR/gradle-common.sh"

require_toolchain
metadata_digest="$(sha256sum "$DPC_DIR/gradle/verification-metadata.xml" | cut -d' ' -f1)"
ro_cache="$(realpath "$RO_CACHE_ROOT/current" 2>/dev/null || true)"
[[ -n "$ro_cache" && -d "$ro_cache/modules-2" && -f "$ro_cache/filled-$metadata_digest" ]] ||
    die "android cache not filled for this verification-metadata.xml: run android/dpc/fill-cache.sh $REPO_DIR"
invoke_gradle "$ro_cache" "$@"
