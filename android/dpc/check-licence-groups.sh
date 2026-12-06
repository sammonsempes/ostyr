#!/usr/bin/env bash
# Usage: android/dpc/check-licence-groups.sh
# Fails and names every group of verification-metadata.xml that no line of licence-groups.txt covers (the group itself or a prefix of it at a dot boundary).
set -euo pipefail

DPC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LICENCE_FILE="${LICENCE_GROUPS_FILE:-$DPC_DIR/licence-groups.txt}"
METADATA_FILE="${VERIFICATION_METADATA_FILE:-$DPC_DIR/gradle/verification-metadata.xml}"
groups="$(grep -o '<component group="[^"]*"' "$METADATA_FILE" | sed 's/<component group="//; s/"//' | sort -u)"
uncovered="$(awk -F'\t' 'NR == FNR { entry[$1] = 1; next }
    { n = split($0, part, "."); prefix = ""; found = 0
      for (i = 1; i <= n; i++) { prefix = (i == 1) ? part[i] : prefix "." part[i]; if (prefix in entry) found = 1 }
      if (!found) print $0 }' "$LICENCE_FILE" - <<<"$groups")"
if [[ -n "$uncovered" ]]; then
    echo "check-licence-groups.sh: groups with no licence line:" >&2
    echo "$uncovered" >&2
    exit 1
fi
echo "check-licence-groups.sh: every group is covered"
