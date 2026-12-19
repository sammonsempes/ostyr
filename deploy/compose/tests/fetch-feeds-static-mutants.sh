#!/bin/bash
# Usage: fetch-feeds-static-mutants.sh   (loads the two fetch-feeds checks of static-test.sh and runs them on mutated copies; each mutant must be refused)
root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d "$root/target/fetch-feeds-static.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/config"
failures=0
for name in fetch_feeds_is_pinned vuln_pins_lie_under_the_read_only_feeds_mount; do
    sed -n "/^${name}() {/,/^}/p" "$root/deploy/compose/tests/static-test.sh" >>"$work/functions.sh"
done
run() {
    local label="$1"
    (
        export COMPOSE_DIR="$work" CONFIG_DIR="$work/config"
        # shellcheck source=/dev/null
        source "$work/functions.sh"
        fetch_feeds_is_pinned && vuln_pins_lie_under_the_read_only_feeds_mount
    ) && result=pass || result=refused
    if [[ "$label" == unmutated && "$result" == pass ]] || [[ "$label" != unmutated && "$result" == refused ]]; then
        echo "ok: $label ($result)"
    else
        echo "FAIL: $label ($result)" >&2
        failures=$((failures + 1))
    fi
}
fresh() { cp "$root/deploy/compose/fetch-feeds.sh" "$work/fetch-feeds.sh"; cp "$root/deploy/compose/config/vuln.yaml" "$work/config/vuln.yaml"; cp "$root/deploy/compose/compose.yaml" "$work/compose.yaml"; }
fresh; run "unmutated"
fresh; sed -i 's|^    \[\[ "\$actual_md5" == "\$expected_md5" \]\] .*$|    true|' "$work/fetch-feeds.sh"; run "md5 compare dropped"
fresh; sed -i 's|--max-redirs 0|--max-redirs 3|' "$work/fetch-feeds.sh"; run "redirects allowed"
fresh; sed -i 's|--tlsv1.2 --max-redirs 0|--tlsv1.2 -k --max-redirs 0|' "$work/fetch-feeds.sh"; run "-k added"
fresh; sed -i 's|^"\$FLOCK" -n .*$|true|' "$work/fetch-feeds.sh"; run "lock dropped"
fresh; sed -i 's|--reuid="\$FETCH_UID"|--reuid=0|' "$work/fetch-feeds.sh"; run "curl runs as root"
fresh; printf 'readonly EXTRA_URL=https://example.org/x\n' >>"$work/fetch-feeds.sh"; run "sixth URL const"
fresh; sed -i 's|^readonly KEV_URL=|KEV_URL=|' "$work/fetch-feeds.sh"; run "URL not a const"
fresh; sed -i 's|sha256_file: /var/lib/ostyr-vuln-feeds/osv-debian.sha256|sha256_file: /var/lib/ostyr-vuln/osv-debian.sha256|' "$work/config/vuln.yaml"; run "pin in the writable state volume"
fresh; sed -i 's|sha256_file: /var/lib/ostyr-vuln-feeds/osv-ubuntu.sha256|sha256: "0000"|' "$work/config/vuln.yaml"; run "inline sha256 back"
fresh; sed -i 's|\./feeds:/var/lib/ostyr-vuln-feeds:ro|./feeds:/var/lib/ostyr-vuln-feeds|' "$work/compose.yaml"; run "feeds mount writable"
[[ "$failures" -eq 0 ]]
