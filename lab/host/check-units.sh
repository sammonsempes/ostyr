#!/usr/bin/env bash
# Usage: lab/host/check-units.sh <unit file>...
# Refuses a unit ordered before an early boot target while it keeps systemd's default dependencies: it would wait for sysinit.target, which waits for the network. Reads only.
set -euo pipefail

if [[ "$#" -eq 0 ]]; then
    echo "usage: check-units.sh <unit file>..." >&2
    exit 1
fi

refused=0
for unit in "$@"; do
    targets="$(awk '
        function finish_line(line, key, value, count, names, i) {
            if (line ~ /^[ \t]*\[/) { section = line; gsub(/[ \t]/, "", section) }
            if (section == "[Unit]" && line !~ /^[ \t]*[#;]/ && (i = index(line, "=")) > 0) {
                key = substr(line, 1, i - 1); value = substr(line, i + 1)
                gsub(/[ \t]/, "", key)
                if (key == "DefaultDependencies") { gsub(/[ \t]/, "", value); opted_out = (tolower(value) ~ /^(no|n|false|f|off|0)$/) }
                if (key == "Before") {
                    count = split(value, names, /[ \t"\047]+/)
                    for (i = 1; i <= count; i++) if (names[i] ~ /^(network-pre|sysinit|basic|local-fs)\.target$/) early = early " " names[i]
                }
            }
        }
        { sub(/\r$/, "") }
        /\\$/ { sub(/\\$/, " "); pending = pending $0; next }
        { finish_line(pending $0); pending = "" }
        END { finish_line(pending); if (!opted_out) print early }
    ' "$unit")"
    if [[ -n "$targets" ]]; then
        echo "refused: $unit is ordered before$targets without DefaultDependencies=no: the next boot would hang" >&2
        refused=1
    fi
done
exit "$refused"
