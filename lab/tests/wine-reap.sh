#!/usr/bin/env bash
# Usage: lab/tests/wine-reap.sh <prefix>
# Ends the wineserver of a Wine prefix (wineserver -k), then fails when a wineserver or winedevice.exe process whose environment holds that WINEPREFIX survives.
set -uo pipefail

readonly KILL_TIMEOUT_SECONDS=60
readonly SETTLE_ATTEMPTS=50
readonly SETTLE_STEP_SECONDS=0.2
readonly WINESERVER_PATH="${WINESERVER:-/usr/lib/x86_64-linux-gnu/wine/wineserver}"

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "usage: wine-reap.sh <prefix>" >&2
    exit 2
fi
prefix="$(realpath -m "$1")"
readonly prefix

survivors() {
    local proc comm
    for proc in /proc/[0-9]*; do
        comm="$(cat "$proc/comm" 2>/dev/null)" || continue
        case "$comm" in
            wineserver | winedevice.exe)
                if tr '\0' '\n' <"$proc/environ" 2>/dev/null | grep -qxF "WINEPREFIX=$prefix"; then
                    echo "${proc#/proc/} $comm"
                fi
                ;;
        esac
    done
}

if [ -d "$prefix" ]; then
    WINEPREFIX="$prefix" timeout "$KILL_TIMEOUT_SECONDS" "$WINESERVER_PATH" -k >/dev/null 2>&1
fi
for ((attempt = 0; attempt < SETTLE_ATTEMPTS; attempt++)); do
    [ -z "$(survivors)" ] && break
    sleep "$SETTLE_STEP_SECONDS"
done
left="$(survivors)"
if [ -n "$left" ]; then
    echo "wine-reap.sh: processes of $prefix survive:" >&2
    echo "$left" >&2
    exit 1
fi
echo "wine-reap.sh: no Wine process left for $prefix"
