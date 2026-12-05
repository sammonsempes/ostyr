#!/usr/bin/env bash
# Usage: android/dpc/toolchain.sh
# Installs the Android build toolchain under target/android-toolchain of the checkout: Temurin JDK, the Gradle distribution, the SDK command-line tools,
# platform 36 and build-tools 36. Every artefact is downloaded by a fixed URL (never sdkmanager) and checked against the SHA-256 pinned below before it is
# unpacked; for the Google packages the SHA-1 published in Google's repository XML is checked too. Idempotent: a finished install is a no-op.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

readonly JDK_FILE="OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz"
readonly JDK_URL="https://api.adoptium.net/v3/binary/version/jdk-21.0.13.1%2B2/linux/x64/jdk/hotspot/normal/eclipse"
readonly JDK_SHA256="bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e"
readonly GRADLE_FILE="gradle-9.9.3-bin.zip"
readonly GRADLE_URL="https://services.gradle.org/distributions/gradle-9.9.3-bin.zip"
readonly GRADLE_SHA256="4f2135b741f272acc88c168a52202a0a63fceee0cd61ee753da79694cd2b1e4b"
readonly GOOGLE_BASE="https://dl.google.com/android/repository"
readonly CMDLINE_FILE="commandlinetools-linux-17093898_latest.zip"
readonly CMDLINE_SHA256="c71a5ad028f8cd0ed744b0876beb0007f93d082a7ba3e215685bb2b6420da9d3"
readonly CMDLINE_SHA1="004febf4fc1c08a429c3a8bb9811ce5b48c69652"
readonly PLATFORM_FILE="platform-36_r02.zip"
readonly PLATFORM_SHA256="37607369a28c5b640b3a7998868d45898ebcb777565a0e85f9acf36f29631d2e"
readonly PLATFORM_SHA1="2c1a80dd4d9f7d0e6dd336ec603d9b5c55a6f576"
readonly BUILD_TOOLS_FILE="build-tools_r36_linux.zip"
readonly BUILD_TOOLS_SHA256="5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b"
readonly BUILD_TOOLS_SHA1="b0b6376977657e8ad9b969bacf4093601da2c6fb"
readonly SDK_LICENSE_SHA1="9002c006f4b8d9a16e715a9fa4df30ddb8abf9d9"
readonly DOWNLOAD_TIMEOUT_SECONDS=1800
readonly DOWNLOAD_DIR="$TOOLCHAIN_DIR/downloads"
readonly DONE_MARKER="$TOOLCHAIN_DIR/installed"
readonly PIN_STAMP="$JDK_SHA256 $GRADLE_SHA256 $CMDLINE_SHA256 $PLATFORM_SHA256 $BUILD_TOOLS_SHA256 $SDK_LICENSE_SHA1"

die() {
    echo "toolchain.sh: $*" >&2
    exit 1
}

verify() {
    local file="$1" sha256="$2" sha1="${3:-}"
    [[ "$(sha256sum "$file" | cut -d' ' -f1)" == "$sha256" ]] || { rm -f "$file"; die "$(basename "$file") does not match the pinned SHA-256, deleted"; }
    [[ -z "$sha1" || "$(sha1sum "$file" | cut -d' ' -f1)" == "$sha1" ]] || { rm -f "$file"; die "$(basename "$file") does not match the published SHA-1, deleted"; }
}

fetch() {
    local file="$1" url="$2" sha256="$3" sha1="${4:-}" path="$DOWNLOAD_DIR/$1"
    mkdir -p "$DOWNLOAD_DIR"
    if [[ ! -f "$path" ]]; then
        curl --fail --location --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" --output "$path.partial" "$url"
        mv "$path.partial" "$path"
    fi
    verify "$path" "$sha256" "$sha1"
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
