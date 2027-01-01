#!/usr/bin/env bash
# Usage: rd-build-win-pins-check.sh <vcpkg-checkout>      (a clone of RDW_VCPKG_URL checked out at RDW_VCPKG_COMMIT, with its history)
# Checks that every pinned vcpkg asset SHA-512 of rd-build-win-pins.env (override with RD_WIN_PINS) is a digest written by vcpkg itself: it appears in the
# checkout's scripts or ports, or in the history of its ports (the RustDesk manifest overrides four ports to older versions). Prints the first missing digest.
set -euo pipefail

HERE="$(dirname "${BASH_SOURCE[0]}")"
readonly HERE
readonly PINS="${RD_WIN_PINS:-$HERE/rd-build-win-pins.env}"

tree="${1:?usage: rd-build-win-pins-check.sh <vcpkg-checkout>}"
# shellcheck source=rd-build-win-pins.env
source "$PINS"

head="$(git -C "$tree" rev-parse HEAD)"
[[ "$head" == "$RDW_VCPKG_COMMIT" ]] || {
    echo "the checkout is at $head, the pin is $RDW_VCPKG_COMMIT" >&2
    exit 1
}
for entry in "${RDW_VCPKG_ASSETS[@]}"; do
    read -r digest url <<<"$entry"
    if grep -rIqi -F "$digest" "$tree/scripts" "$tree/ports"; then
        echo "tree    $digest"
    elif [[ -n "$(git -C "$tree" log --oneline -n 1 -S"$digest" -- ports)" ]]; then
        echo "history $digest"
    else
        echo "the SHA-512 $digest of $url is written nowhere in the vcpkg checkout" >&2
        exit 1
    fi
done
