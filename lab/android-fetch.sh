#!/usr/bin/env bash
# Usage: lab/android-fetch.sh
# Downloads, on the host, the three Cuttlefish artefacts the android-single lab needs (the lab egress allowlist has no Google host), checks each against
# its pinned SHA-256 and prints three lines: the cuttlefish-base deb, cvd-host_package.tar.gz and the image zip. The cache is target/lab-android under the
# checkout (override LAB_ANDROID_CACHE). A cached file is re-checked every time; a mismatch deletes it and fails with a named error.
# Pins: the deb is the cuttlefish-base 1.57.15 entry of the Artifact Registry apt Packages index (index itself checked against the Release SHA-256);
# ci.android.com publishes no hash for build 17087704, so those two pins were measured on the first download (the GCS md5 header matched).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

readonly APT_BASE="https://us-apt.pkg.dev/projects/android-cuttlefish-artifacts"
readonly DEB_PATH="pool/android-cuttlefish/cuttlefish-base_1.57.15_amd64_f9e409bcd5a67b6b62f533f7a9e61563.deb"
readonly DEB_SHA256="c5b2f6040dac326c920f0396acd396fd0e6fa756228e7c0bb277710fb6eba85a"
readonly PACKAGES_PATH="main/binary-amd64/Packages"
readonly BUILD="17087704"
readonly CI_BASE="https://ci.android.com/builds/submitted/$BUILD/aosp_cf_x86_64_only_phone-userdebug/latest/raw"
readonly HOST_NAME="cvd-host_package.tar.gz"
readonly HOST_SHA256="946e54545901eaae660725fe8c410da52e1358495e6a8f1d3e92d3e56a29a64d"
readonly IMAGE_NAME="aosp_cf_x86_64_only_phone-img-$BUILD.zip"
readonly IMAGE_SHA256="f28b0cb5ce3b0c6deac1aa8665134038126fb1d3ac012f2ea253a483b36c2bb0"
readonly DOWNLOAD_TIMEOUT_SECONDS=1800

cache_dir="${LAB_ANDROID_CACHE:-$REPO_DIR/target/lab-android}"
mkdir -p "$cache_dir"

digest_of() {
    sha256sum "$1" | cut -d' ' -f1
}

download() {
    curl --fail --location --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" --output "$2" "$1"
}

ci_url() {
    curl --fail --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" "$CI_BASE/$1" | sed -n 's/.*href="\([^"]*\)".*/\1/p' | sed 's/&amp;/\&/g'
}

fetch_pinned() {
    local name="$1" pin="$2" url="$3" target partial
    target="$cache_dir/$name"
    if [[ -f "$target" && "$(digest_of "$target")" != "$pin" ]]; then
        log "cached $name does not match the pin, deleting it"
        rm -f "$target"
    fi
    if [[ ! -f "$target" ]]; then
        partial="$(mktemp "$cache_dir/download.XXXXXX")"
        download "$url" "$partial"
        if [[ "$(digest_of "$partial")" != "$pin" ]]; then
            log "downloaded $name has SHA-256 $(digest_of "$partial")"
            rm -f "$partial"
            die "$name does not match the pinned SHA-256"
        fi
        mv "$partial" "$target"
    fi
    printf '%s\n' "$target"
}

check_deb_pin_against_index() {
    local index release index_digest
    index="$(mktemp "$cache_dir/index.XXXXXX")"
    release="$(mktemp "$cache_dir/release.XXXXXX")"
    download "$APT_BASE/dists/android-cuttlefish/$PACKAGES_PATH" "$index"
    download "$APT_BASE/dists/android-cuttlefish/Release" "$release"
    index_digest="$(awk -v p="$PACKAGES_PATH" '$3 == p {print $1}' "$release" | tail -n 1)"
    if [[ "$index_digest" != "$(digest_of "$index")" ]]; then
        rm -f "$index" "$release"
        die "the apt Packages index does not match the SHA-256 of the Release file"
    fi
    if ! awk -v RS= -v f="$DEB_PATH" -v h="$DEB_SHA256" 'index($0, "Filename: " f) && index($0, "SHA256: " h) {found = 1} END {exit !found}' "$index"; then
        rm -f "$index" "$release"
        die "the apt Packages index does not list the pinned cuttlefish-base deb with the pinned SHA-256"
    fi
    rm -f "$index" "$release"
}

check_deb_pin_against_index
fetch_pinned "$(basename "$DEB_PATH")" "$DEB_SHA256" "$APT_BASE/$DEB_PATH"
fetch_pinned "$HOST_NAME" "$HOST_SHA256" "$(ci_url "$HOST_NAME")"
fetch_pinned "$IMAGE_NAME" "$IMAGE_SHA256" "$(ci_url "$IMAGE_NAME")"
