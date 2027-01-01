#!/usr/bin/env bash
# Usage: android/dpc/fill-cache.sh <checkout>   (the coordinator only; never run by a hook or an agent gate)
# Resolves every dependency online in a Gradle home under <checkout>/target with strict verification against the committed
# verification-metadata.xml, then publishes the verified modules-2 as a new generation of the read-only cache and swaps the `current` symlink.
# Maven Central throttles Gradle (429): Gradle retries with backoff, and the whole run is retried over the same home, so it resumes.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
source "$DPC_DIR/gradle-common.sh"

readonly MAX_ATTEMPTS=8
readonly BACKOFF_SECONDS=60
readonly KEEP_MINUTES=1440
readonly FILL_HOME="$BUILD_ROOT/fill-home"

[[ $# -eq 1 && "$(realpath "$1")" == "$REPO_DIR" ]] || die "usage: $REPO_DIR/android/dpc/fill-cache.sh $REPO_DIR"
require_toolchain
export GRADLE_USER_HOME="$FILL_HOME"
current="$(realpath "$RO_CACHE_ROOT/current" 2>/dev/null || true)"
if [[ -n "$current" && -d "$current/modules-2" && ! -d "$FILL_HOME/caches/modules-2" ]]; then
    mkdir -p "$FILL_HOME/caches"
    cp -a "$current/modules-2" "$FILL_HOME/caches/modules-2"
    chmod -R u+w "$FILL_HOME/caches/modules-2"
fi
filled=0
for attempt in $(seq "$MAX_ATTEMPTS"); do
    if [[ "$filled" -eq 0 ]]; then
        if (invoke_gradle "" ktlintCheck detekt createDebugUnitTestCoverageReport assembleRelease); then
            filled=1
        else
            echo "fill-cache.sh: attempt $attempt failed, retrying in $BACKOFF_SECONDS s" >&2
            sleep "$BACKOFF_SECONDS"
        fi
    fi
done
[[ "$filled" -eq 1 ]] || die "the online resolution failed $MAX_ATTEMPTS times"

metadata_digest="$(sha256sum "$DPC_DIR/gradle/verification-metadata.xml" | cut -d' ' -f1)"
mkdir -p "$RO_CACHE_ROOT"
generation="$RO_CACHE_ROOT/gen-$(date +%s)"
[[ ! -e "$generation" ]] || die "$generation already exists: a generation name is never reused"
mkdir -p "$generation/modules-2"
rsync -a --exclude='*.lock' --exclude='gc.properties' "$FILL_HOME/caches/modules-2/" "$generation/modules-2/"
: >"$generation/filled-$metadata_digest"
if [[ -n "$current" ]]; then
    missing="$(comm -23 <(cd "$current/modules-2/files-2.1" && find . -type f | sort) <(cd "$generation/modules-2/files-2.1" && find . -type f | sort))"
    if [[ -z "$missing" ]]; then find "$current" -maxdepth 1 -name 'filled-*' -exec cp -p {} "$generation/" \;; fi
fi
chmod -R a-w "$generation"
ln -sfn "$generation" "$RO_CACHE_ROOT/current.new"
mv -T "$RO_CACHE_ROOT/current.new" "$RO_CACHE_ROOT/current"
current_now="$(realpath "$RO_CACHE_ROOT/current")"
find "$RO_CACHE_ROOT" -maxdepth 1 -name 'gen-*' -mmin +"$KEEP_MINUTES" ! -path "$current_now" -exec chmod -R u+w {} \; -exec rm -rf {} \;
echo "fill-cache.sh: published $generation"
