#!/usr/bin/env bash
# Usage: rustdesk-client-fetch.sh vm                 (inside a lab VM, as root: download through the lab proxy, check the pin, install)
#        rustdesk-client-fetch.sh host <directory>   (on the host: second channel, the same file from the SourceForge mirror)
# The pin is the SHA-256 of rustdesk-1.5.3-x86_64.deb. Channel 1: the project release host, from the VM. Channel 2: the SourceForge mirror
# `rustdesk.mirror`, from the host. The digest is the same upstream build on both, so the two channels check the transport, not the build.
set -euo pipefail

readonly RUSTDESK_VERSION="1.5.3"
readonly RUSTDESK_SHA256="${LAB_RUSTDESK_SHA256:-81096d2f65fd43352540c351bca15bb0712a2a6f9efa4c95e9fff25cb97b3b81}"
readonly RUSTDESK_FILE="rustdesk-$RUSTDESK_VERSION-x86_64.deb"
readonly RELEASE_URL="https://github.com/rustdesk/rustdesk/releases/download/$RUSTDESK_VERSION/$RUSTDESK_FILE"
readonly MIRROR_URL="https://downloads.sourceforge.net/project/rustdesk.mirror/$RUSTDESK_VERSION/$RUSTDESK_FILE"
readonly DOWNLOAD_TIMEOUT_SECONDS=900

mode="${1:?usage: rustdesk-client-fetch.sh vm | host <directory>}"

download() {
    curl --fail --location --silent --show-error --max-time "$DOWNLOAD_TIMEOUT_SECONDS" --output "$2" "$1"
}

check_digest() {
    local actual
    actual="$(sha256sum "$1" | cut -d' ' -f1)"
    echo "rustdesk deb sha256 $actual"
    if [[ "$actual" != "$RUSTDESK_SHA256" ]]; then
        rm -f "$1"
        echo "rustdesk deb does not match the pinned SHA-256: $actual" >&2
        exit 1
    fi
}

case "$mode" in
    vm)
        work="$(mktemp -d)"
        trap 'rm -rf "$work"' EXIT
        download "$RELEASE_URL" "$work/$RUSTDESK_FILE"
        check_digest "$work/$RUSTDESK_FILE"
        export DEBIAN_FRONTEND=noninteractive
        dependencies="$(dpkg-deb -f "$work/$RUSTDESK_FILE" Depends | tr ',' '\n' | sed -E 's/^ *//; s/[ |(].*$//' | grep -v '^$')"
        apt-get update
        # shellcheck disable=SC2086
        apt-get install -y --no-install-recommends $dependencies xvfb xauth dbus-x11 libgl1-mesa-dri libglx-mesa0 libayatana-appindicator3-1 libegl1 libgles2
        dpkg -i "$work/$RUSTDESK_FILE"
        dpkg-query -W -f='${Package} ${Version}\n' rustdesk
        ;;
    host)
        directory="${2:?usage: rustdesk-client-fetch.sh host <directory>}"
        mkdir -p "$directory"
        download "$MIRROR_URL" "$directory/$RUSTDESK_FILE"
        check_digest "$directory/$RUSTDESK_FILE"
        ;;
    *)
        echo "rustdesk-client-fetch.sh: unknown mode '$mode'" >&2
        exit 2
        ;;
esac
