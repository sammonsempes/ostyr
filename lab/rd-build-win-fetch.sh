#!/usr/bin/env bash
# Usage: rd-build-win-fetch.sh <directory>      (on the host: the download channel of the rd-build-win profile, except the vcpkg clone and bootstrap)
# Downloads the Visual Studio bootstrapper and its channel manifest, MinGit, the LLVM installer, the Rust MSI, the RustDesk source archive and the vcpkg
# asset cache into <directory>, checks each against rd-build-win-pins.env (override with RD_WIN_PINS, test of the checks only; the source archive pin
# is read from rd-build-pins.env, override RD_BUILD_PINS), and prints <directory>. The bootstrapper's Authenticode signature is checked on the VM.
# The Rust MSI is also checked against the detached signature of the pinned Rust release key. Each vcpkg asset is stored under its own SHA-512.
set -euo pipefail

readonly DOWNLOAD_TIMEOUT_SECONDS=1800
readonly DOWNLOAD_ATTEMPTS=3
readonly BACKOFF_SECONDS="${RD_WIN_BACKOFF_SECONDS:-5}"
HERE="$(dirname "${BASH_SOURCE[0]}")"
readonly HERE
readonly PINS="${RD_WIN_PINS:-$HERE/rd-build-win-pins.env}"
readonly SOURCE_PINS="${RD_BUILD_PINS:-$HERE/rd-build-pins.env}"

directory="${1:?usage: rd-build-win-fetch.sh <directory>}"
# shellcheck source=rd-build-win-pins.env
source "$PINS"
# shellcheck source=rd-build-pins.env
source "$SOURCE_PINS"

download() {
    timeout "$DOWNLOAD_TIMEOUT_SECONDS" curl --fail --location --silent --show-error --output "$2" "$1"
}

digest_of() {
    "${1}sum" "$2" | cut -d' ' -f1
}

fetch_one() {
    local algorithm="$1" url="$2" digest="$3" target="$4" attempt actual
    for ((attempt = 1; attempt <= DOWNLOAD_ATTEMPTS; attempt++)); do
        if [[ ! -f "$target" ]] && ! download "$url" "$target"; then
            echo "attempt $attempt: transport error fetching $url" >&2
            rm -f "$target"
            sleep $((BACKOFF_SECONDS * attempt))
            continue
        fi
        actual="$(digest_of "$algorithm" "$target")"
        if [[ "$actual" == "$digest" ]]; then
            echo "$algorithm $digest $(basename "$target")" >&2
            return 0
        fi
        echo "attempt $attempt: $(basename "$target") has $algorithm $actual, the pin is $digest ($url)" >&2
        rm -f "$target"
    done
    echo "$url could not be fetched with the pinned $algorithm $digest in $DOWNLOAD_ATTEMPTS attempts" >&2
    exit 1
}

verify_rust_signature() {
    local msi="$1" scratch statuses
    scratch="$(mktemp -d "$directory/gnupg.XXXXXX")"
    download "$RDW_RUST_KEY_URL" "$scratch/key.asc"
    download "$RDW_RUST_URL.asc" "$scratch/msi.asc"
    gpg --dearmor <"$scratch/key.asc" >"$scratch/key.gpg"
    statuses="$(gpgv --status-fd 1 --keyring "$scratch/key.gpg" "$scratch/msi.asc" "$msi" 2>/dev/null || true)"
    rm -rf "$scratch"
    if ! grep -q "^\[GNUPG:\] VALIDSIG .* $RDW_RUST_KEY_FINGERPRINT\$" <<<"$statuses"; then
        rm -f "$msi"
        echo "the Rust MSI has no valid signature of the pinned key $RDW_RUST_KEY_FINGERPRINT" >&2
        exit 1
    fi
    echo "rust MSI signature valid for $RDW_RUST_KEY_FINGERPRINT" >&2
}

mkdir -p "$directory/assetcache"
fetch_one sha256 "$RDW_VS_BOOTSTRAPPER_URL" "$RDW_VS_BOOTSTRAPPER_SHA256" "$directory/vs_BuildTools.exe"
fetch_one sha256 "$RDW_VS_CHANNEL_URL" "$RDW_VS_CHANNEL_SHA256" "$directory/VisualStudio.17.Release.chman"
fetch_one sha256 "$RDW_MINGIT_URL" "$RDW_MINGIT_SHA256" "$directory/MinGit.zip"
fetch_one sha256 "$RDW_LLVM_URL" "$RDW_LLVM_SHA256" "$directory/LLVM.exe"
fetch_one sha256 "$RDW_RUST_URL" "$RDW_RUST_SHA256" "$directory/rust.msi"
verify_rust_signature "$directory/rust.msi"
fetch_one sha256 "$RD_ARCHIVE_URL" "$RD_ARCHIVE_SHA256" "$directory/src.tgz"
for entry in "${RDW_VCPKG_ASSETS[@]}"; do
    read -r digest url <<<"$entry"
    fetch_one sha512 "$url" "$digest" "$directory/assetcache/$digest"
done
echo "$directory"
