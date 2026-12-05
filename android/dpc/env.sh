#!/usr/bin/env bash
# Sourced by toolchain.sh, gate.sh and build-apk.sh: fixes every path under the checkout's target/ so nothing is written outside it.
DPC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$DPC_DIR/../.." && pwd)"
TOOLCHAIN_DIR="$REPO_DIR/target/android-toolchain"
BUILD_ROOT="$REPO_DIR/target/android"
export JAVA_HOME="$TOOLCHAIN_DIR/jdk"
export GRADLE_HOME="$TOOLCHAIN_DIR/gradle"
export ANDROID_HOME="$TOOLCHAIN_DIR/sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$BUILD_ROOT/gradle-home}"
export DPC_BUILD_ROOT="$BUILD_ROOT"
export PATH="$JAVA_HOME/bin:$GRADLE_HOME/bin:$PATH"
