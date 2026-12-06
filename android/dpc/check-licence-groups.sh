#!/usr/bin/env bash
# Usage: android/dpc/check-licence-groups.sh
# Fails and names every group of verification-metadata.xml that no line of licence-groups.txt covers (prefix match), so the licence list stays complete.
set -euo pipefail

DPC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
prefixes="$(cut -f1 "$DPC_DIR/licence-groups.txt" | sed 's/\./\\./g' | paste -sd'|')"
uncovered="$(grep -o '<component group="[^"]*"' "$DPC_DIR/gradle/verification-metadata.xml" | sed 's/<component group="//; s/"//' | sort -u | grep -v -E "^($prefixes)" || true)"
if [[ -n "$uncovered" ]]; then
    echo "check-licence-groups.sh: groups with no licence line:" >&2
    echo "$uncovered" >&2
    exit 1
fi
echo "check-licence-groups.sh: every group is covered"
