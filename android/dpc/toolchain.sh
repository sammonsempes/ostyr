#!/usr/bin/env bash
# Usage: android/dpc/toolchain.sh
# Installs the Android build toolchain under target/android-toolchain of the checkout: Temurin JDK, the Gradle distribution, the SDK command-line tools,
# platform 36 and build-tools 36. Every artefact is downloaded by a fixed URL (never sdkmanager) and checked against the SHA-256 pinned below before it is
# unpacked; for the Google packages the SHA-1 published in Google's repository XML is checked too. Idempotent: a finished install is a no-op.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

readonly DOWNLOAD_DIR="$TOOLCHAIN_DIR/downloads"
readonly DONE_MARKER="$TOOLCHAIN_DIR/installed"

die() {
    echo "toolchain.sh: $*" >&2
    exit 1
}

verify_copy() {
    local file="$1" sha256="$2" sha1="${3:-}"
    [[ "$(sha256sum "$file" | cut -d' ' -f1)" == "$sha256" ]] || { rm -f "$file"; return 1; }
    [[ -z "$sha1" || "$(sha1sum "$file" | cut -d' ' -f1)" == "$sha1" ]] || { rm -f "$file"; return 1; }
}

fetch() {
    local file="$1" url="$2" sha256="$3" sha1="${4:-}" shared="$SHARED_DOWNLOAD_DIR/$1" path="$DOWNLOAD_DIR/$1"
    mkdir -p "$DOWNLOAD_DIR" "$SHARED_DOWNLOAD_DIR"
    if [[ ! -f "$shared" ]]; then
        curl --fail --location --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" --output "$shared.partial.$$" "$url"
        mv "$shared.partial.$$" "$shared"
    fi
    cp -f "$shared" "$path"
    if ! verify_copy "$path" "$sha256" "$sha1"; then
        rm -f "$shared"
        die "$file does not match its pin, the shared download was deleted too"
    fi
}

install_zip() {
    local file="$1" destination="$2" top="$3" scratch
    scratch="$(mktemp -d "$TOOLCHAIN_DIR/unpack.XXXXXX")"
    unzip -q "$DOWNLOAD_DIR/$file" -d "$scratch"
    rm -rf "$destination"
    mkdir -p "$(dirname "$destination")"
    mv "$scratch/$top" "$destination"
    rm -rf "$scratch"
}

mkdir -p "$TOOLCHAIN_DIR"
if [[ -f "$DONE_MARKER" && "$(cat "$DONE_MARKER")" == "$PIN_STAMP" ]]; then
    echo "toolchain.sh: already installed in $TOOLCHAIN_DIR"
    exit 0
fi

fetch "$JDK_FILE" "$JDK_URL" "$JDK_SHA256"
fetch "$GRADLE_FILE" "$GRADLE_URL" "$GRADLE_SHA256"
fetch "$CMDLINE_FILE" "$GOOGLE_BASE/$CMDLINE_FILE" "$CMDLINE_SHA256" "$CMDLINE_SHA1"
fetch "$PLATFORM_FILE" "$GOOGLE_BASE/$PLATFORM_FILE" "$PLATFORM_SHA256" "$PLATFORM_SHA1"
fetch "$BUILD_TOOLS_FILE" "$GOOGLE_BASE/$BUILD_TOOLS_FILE" "$BUILD_TOOLS_SHA256" "$BUILD_TOOLS_SHA1"

rm -rf "$JAVA_HOME"
mkdir -p "$JAVA_HOME"
tar -xzf "$DOWNLOAD_DIR/$JDK_FILE" -C "$JAVA_HOME" --strip-components=1
install_zip "$GRADLE_FILE" "$GRADLE_HOME" "gradle-9.9.3"
install_zip "$CMDLINE_FILE" "$ANDROID_HOME/cmdline-tools/latest" "cmdline-tools"
install_zip "$PLATFORM_FILE" "$ANDROID_HOME/platforms/android-36" "android-36"
install_zip "$BUILD_TOOLS_FILE" "$ANDROID_HOME/build-tools/36.0.0" "android-16"
mkdir -p "$ANDROID_HOME/licenses"
printf '%s\n' "$SDK_LICENSE_SHA1" >"$ANDROID_HOME/licenses/android-sdk-license"
printf '%s' "$PIN_STAMP" >"$DONE_MARKER"
echo "toolchain.sh: installed in $TOOLCHAIN_DIR"
