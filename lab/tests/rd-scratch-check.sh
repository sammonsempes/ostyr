#!/usr/bin/env bash
# Usage: lab/tests/rd-scratch-check.sh <directory> <secret>...
# Fails (exit 1, one fixed line, the secret never printed) when a file under the directory holds a secret text, a pcap, or a uuid-shaped text.
# Used by rd-client-probe.sh on its host scratch directory: the raw captures are decoded in the relay VM and never copied here (T1182B R1).
set -euo pipefail

readonly UUID_PATTERN='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
readonly PCAP_MAGIC_HEX='d4c3b2a1'

directory="${1:?usage: rd-scratch-check.sh <directory> <secret>...}"
shift
hits=0

for secret in "$@"; do
    if [[ -n "$secret" ]] && grep -r -a -q -F -- "$secret" "$directory"; then
        hits=$((hits + 1))
    fi
done
if grep -r -a -q -E --exclude-dir=deb -e "$UUID_PATTERN" "$directory"; then
    hits=$((hits + 1))
fi
while IFS= read -r -d '' file; do
    if [[ "$(head -c 4 "$file" | od -An -tx1 | tr -d ' \n')" == "$PCAP_MAGIC_HEX" ]]; then
        hits=$((hits + 1))
    fi
done < <(find "$directory" -type f -print0)

if ((hits > 0)); then
    echo "rd-scratch-check: $hits identifier or capture hit(s) in the scratch directory" >&2
    exit 1
fi
