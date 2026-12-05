#!/usr/bin/env bash
# Usage: android/dpc/build-apk.sh [gradle options such as --offline]
# Builds the release APK signed with a lab key generated once under target/android (the project signing key is a later slice) and prints the APK's
# SHA-256 on the last line. Needs android/dpc/toolchain.sh to have run.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

readonly KEY_ALIAS="ostyr-dpc-lab"
readonly KEY_VALIDITY_DAYS=3650
readonly KEYSTORE="$BUILD_ROOT/lab-signing/lab.p12"
readonly PASSWORD_FILE="$BUILD_ROOT/lab-signing/password"
readonly APK="$BUILD_ROOT/dpc/app/outputs/apk/release/app-release.apk"

mkdir -p "$BUILD_ROOT/lab-signing"
if [[ ! -f "$KEYSTORE" || ! -f "$PASSWORD_FILE" ]]; then
    rm -f "$KEYSTORE"
    (umask 077 && head -c 24 /dev/urandom | base64 | tr -d '/+=\n' >"$PASSWORD_FILE")
    "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KEYSTORE" -storetype PKCS12 -storepass:file "$PASSWORD_FILE" -alias "$KEY_ALIAS" \
        -keyalg EC -groupname secp256r1 -validity "$KEY_VALIDITY_DAYS" -dname "CN=Ostyr DPC lab key"
fi

signing_password="$(cat "$PASSWORD_FILE")"
env "ORG_GRADLE_PROJECT_dpcSigningStore=$KEYSTORE" "ORG_GRADLE_PROJECT_dpcSigningPassword=$signing_password" \
    "ORG_GRADLE_PROJECT_dpcSigningAlias=$KEY_ALIAS" "$DPC_DIR/run-gradle.sh" "$@" assembleRelease
[[ -f "$APK" ]] || { echo "build-apk.sh: $APK was not produced" >&2; exit 1; }
"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --min-sdk-version 29 "$APK"
sha256sum "$APK"
