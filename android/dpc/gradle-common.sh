#!/usr/bin/env bash
# Sourced by run-gradle.sh and fill-cache.sh after env.sh: the checks and the one Gradle command line shared by both.
readonly REPOSITORY_MAX_RETRIES=8
readonly REPOSITORY_INITIAL_BACKOFF_MS=2000

die() {
    echo "$(basename "$0"): $*" >&2
    exit 1
}

require_toolchain() {
    [[ -x "$GRADLE_HOME/bin/gradle" ]] || die "toolchain missing, run android/dpc/toolchain.sh first"
    [[ -f "$TOOLCHAIN_DIR/installed" && "$(cat "$TOOLCHAIN_DIR/installed")" == "$PIN_STAMP" ]] || die "toolchain stale: rerun android/dpc/toolchain.sh"
}

# Gradle keeps the checksums of the files it verified in <project-cache-dir>/<version>/checksums, keyed by path, size and mtime: a run that
# trusted it would accept a byte changed in the read-only cache with the size and mtime kept (measured, T1138C2B), so every run starts without it.
# Gradle writes its dependency verification report to <android/dpc>/build whatever the build directory is: that path is a link into target/.
invoke_gradle() {
    local ro_cache="$1" name
    shift
    unset GRADLE_OPTS JAVA_OPTS JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS GRADLE_RO_DEP_CACHE
    for name in $(compgen -e | grep '^ORG_GRADLE_PROJECT_' || true); do unset "$name"; done
    if [[ -n "$ro_cache" ]]; then export GRADLE_RO_DEP_CACHE="$ro_cache"; fi
    mkdir -p "$BUILD_ROOT" "$BUILD_ROOT/empty-m2" "$BUILD_ROOT/root-build"
    rm -rf "$BUILD_ROOT"/project-cache/*/checksums "$DPC_DIR/build"
    ln -s "$BUILD_ROOT/root-build" "$DPC_DIR/build"
    cd "$DPC_DIR" || die "cannot enter $DPC_DIR"
    "$GRADLE_HOME/bin/gradle" --no-daemon --console=plain --dependency-verification=strict \
        -Dmaven.repo.local="$BUILD_ROOT/empty-m2" \
        -Dorg.gradle.internal.repository.max.retries="$REPOSITORY_MAX_RETRIES" \
        -Dorg.gradle.internal.repository.initial.backoff="$REPOSITORY_INITIAL_BACKOFF_MS" \
        --project-cache-dir "$BUILD_ROOT/project-cache" \
        -Pkotlin.project.persistent.dir="$BUILD_ROOT/kotlin" \
        "$@"
}
