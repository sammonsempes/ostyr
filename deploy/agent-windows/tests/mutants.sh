#!/bin/bash -p
# Usage: deploy/agent-windows/tests/mutants.sh      (by hand, as root on the build host; it is not part of the gate)
# Mutants of install.ps1 (W14A3): each is a mutated copy that tests/static-test.sh must refuse, with the named check failing. A mutant the static
# test accepts, or that fails another check than the one named, fails this script.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-windows-mutants.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
chmod 755 "$HARNESS"
failures=0

mutate() {
    local name="$1" expression="$2" check="$3"
    local copy="$HARNESS/$name.ps1"
    perl -0pe "$expression" "$AGENT_DIR/install.ps1" >"$copy"
    if cmp -s "$copy" "$AGENT_DIR/install.ps1"; then
        printf 'FAIL %s: the mutation changed nothing\n' "$name"
        failures=$((failures + 1))
    elif FILE_INSTALL="$copy" "$TESTS_DIR/static-test.sh" >"$HARNESS/$name.out" 2>&1; then
        printf 'FAIL %s: the static test accepted the mutant\n' "$name"
        failures=$((failures + 1))
    elif grep -Fq "FAIL $check" "$HARNESS/$name.out"; then
        printf 'ok   %s -> FAIL %s\n' "$name" "$check"
    else
        printf 'FAIL %s: it did not fail "%s"\n' "$name" "$check"
        failures=$((failures + 1))
    fi
}

mutate stage_hash_dropped 's/if \(\(Get-HexDigest \$sums\) -cne \$StageDigest\) \{/if (\$false) {/' 'install.ps1 checks the stage digest'
mutate elevation_dropped 's/    Assert-Elevated\n/    \$null = 0\n/g' 'install.ps1 checks the elevation first'
mutate acl_readback_dropped 's/if \(\(Get-Readback \$path \$false\) -cne \$FILE_READBACK\) \{/if (\$false) {/' \
    'install.ps1 reads the descriptor back by path after the write'
mutate key_before_empty_check 's/(        \$handleSddl = )/        \$stream.Write(\$script:Content[\$ContentKey], 0, \$script:Content[\$ContentKey].Length)\n$1/' \
    'install.ps1 reads the descriptor back from the empty handle before the write'
mutate tree_walk_dropped "s/    Assert-NoReparseInTree \\\$DATA_DIRECTORY 'data directory'\n//" \
    'install.ps1 -Uninstall checks both trees for reparse points before it stops the service'
mutate program_walk_dropped "s/    Assert-NoReparseInTree \\\$PROGRAM_DIRECTORY 'program directory'\n//" \
    'install.ps1 -Uninstall checks the program tree for reparse points before any removal'
mutate tree_walk_unbounded 's/if \(\$seen -gt \$MAX_TREE_ENTRIES\) \{/if (\$false) {/' 'install.ps1 the tree walk is bounded'
mutate stop_cap_lowered 's/\$STOP_ATTEMPTS = 240/\$STOP_ATTEMPTS = 100/' 'install.ps1 the stop poll covers MAX_STOP_PENDING_MILLIS of the agent'
mutate stop_poll_uncapped 's/ -and \$attempt -lt \$STOP_ATTEMPTS\) \{/) {/' 'install.ps1 the stop poll is capped'
mutate rerun_check_dropped 's/    Assert-NotInstalled\n    Read-Stage/    Read-Stage/' 'install.ps1 refuses a rerun before it reads anything'
mutate rerun_ignores_directories 's/ -or \(Test-PathTaken \$PROGRAM_DIRECTORY\) -or \(Test-PathTaken \$DATA_DIRECTORY\)\) \{\n        Stop-Install "the service/) {\n        Stop-Install "the service/' \
    'install.ps1 the rerun check covers the program directory'
mutate remove_item_used 's/\[System.IO.Directory\]::Delete\(\$Root, \$true\)/Microsoft.PowerShell.Management\\Remove-Item -LiteralPath \$Root -Recurse -Force/' \
    'install.ps1 removes a tree with the .NET call, never Remove-Item'
mutate ancestor_reparse_dropped "s/        Assert-NotReparsePoint \\\$ancestor 'an ancestor of the script directory'\n//" 'install.ps1 refuses a reparse point at every ancestor'
mutate script_reparse_dropped "s/    Assert-NotReparsePoint \\\$PSCommandPath 'the script file'\n//" 'install.ps1 refuses a reparse point in its own location, file included'
mutate directory_reparse_dropped "s/    Assert-NotReparsePoint \\\$directory 'the script directory'\n//" 'install.ps1 refuses a reparse point in the script directory'
mutate service_state_from_sc_text 's/\$state = \[string\]\$found\[0\]\.Status/\$state = (sc.exe query OstyrAgent) -join "x"/' 'install.ps1 service state comes from the enum, not sc text'
mutate delete_before_stop 's/        Stop-AgentService\n        Remove-AgentService/        Remove-AgentService\n        Stop-AgentService/' 'install.ps1 -Uninstall stops the service before it deletes it'

if [ "$failures" -ne 0 ]; then
    echo "mutants: $failures mutant(s) not refused as named" >&2
    exit 1
fi
echo "mutants: every mutant refused by its named check"
