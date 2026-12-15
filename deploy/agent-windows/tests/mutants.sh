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
mutate tree_walk_dropped "s/    \\\$dataPresent = Assert-TrustedTree \\\$DATA_DIRECTORY 'data directory' \\\$dataRecovery\n/    \\\$dataPresent = \\\$true\n/" \
    'install.ps1 -Uninstall checks both trees before it stops the service'
mutate program_walk_dropped "s/    \\\$programPresent = Assert-TrustedTree \\\$PROGRAM_DIRECTORY 'program directory' \\\$programRecovery\n/    \\\$programPresent = \\\$true\n/" \
    'install.ps1 -Uninstall checks the program tree before any removal'
mutate tree_walk_unbounded 's/if \(\$seen -gt \$MAX_TREE_ENTRIES\) \{/if (\$false) {/' 'install.ps1 the tree walk is bounded'
mutate stop_cap_lowered 's/\$STOP_ATTEMPTS = 240/\$STOP_ATTEMPTS = 100/' 'install.ps1 the stop poll covers MAX_STOP_PENDING_MILLIS of the agent'
mutate stop_poll_uncapped 's/ -and \$attempt -lt \$STOP_ATTEMPTS\) \{/) {/' 'install.ps1 the stop poll is capped'
mutate rerun_check_dropped 's/    Assert-NotInstalled\n    Read-Stage/    Read-Stage/' 'install.ps1 refuses a rerun before it reads anything'
mutate rerun_ignores_directories 's/ -or \(Test-PathTaken \$PROGRAM_DIRECTORY\) -or \(Test-PathTaken \$DATA_DIRECTORY\)\) \{\n        \$programRecovery/) {\n        \$programRecovery/' \
    'install.ps1 the rerun check covers the program directory'
mutate remove_item_used 's/\[System.IO.Directory\]::Delete\(\$Root, \$true\)/Microsoft.PowerShell.Management\\Remove-Item -LiteralPath \$Root -Recurse -Force/' \
    'install.ps1 removes a tree with the .NET call, never Remove-Item'
mutate ancestor_reparse_dropped "s/        Assert-NotReparsePoint \\\$ancestor 'an ancestor of the script directory'\n//" 'install.ps1 refuses a reparse point at every ancestor'
mutate script_reparse_dropped "s/    Assert-NotReparsePoint \\\$PSCommandPath 'the script file'\n//" 'install.ps1 refuses a reparse point in its own location, file included'
mutate directory_reparse_dropped "s/    Assert-NotReparsePoint \\\$directory 'the script directory'\n//" 'install.ps1 refuses a reparse point in the script directory'
mutate service_state_from_sc_text 's/\$state = \[string\]\$found\[0\]\.Status/\$state = (sc.exe query OstyrAgent) -join "x"/' 'install.ps1 service state comes from the enum, not sc text'
mutate delete_before_stop 's/        Stop-AgentService\n        Remove-AgentService/        Remove-AgentService\n        Stop-AgentService/' 'install.ps1 -Uninstall stops the service before it deletes it'

mutate trust_check_dropped 's/if \(-not \(Test-TrustedDirectory \$directory\)\) \{/if (\$false) {/' 'install.ps1 each directory is judged before its entries are listed'
mutate directory_reparse_walk_dropped 's/if \(\(\[System.IO.File\]::GetAttributes\(\$directory\) -band \[System.IO.FileAttributes\]::ReparsePoint\) -ne 0\) \{/if (\$false) {/' \
    'install.ps1 each directory is refused when it is a reparse point before it is judged'
mutate trust_loosened 's/\$text -ceq \$INHERITED_READBACK_ADMINISTRATORS\n/\$true\n/' \
    "install.ps1 a directory is trusted only with the installer's descriptor or the inherited one"
mutate trust_extra_form 's/\$text -ceq \$DIRECTORY_READBACK -or/\$text -cmatch "\\A"  -or \$text -ceq \$DIRECTORY_READBACK -or/' \
    "install.ps1 a directory is trusted only with the installer's descriptor or the inherited one"
mutate ancestors_dropped 's/    Assert-RootAncestors \$Root \$Name\n    \$present/    \$present/' 'install.ps1 the ancestors of a root are judged before the root is recorded'
mutate ancestor_write_dropped 's/        Assert-WritableByTrustedOnly \$ancestor \$true \$ANCESTOR_WRITE_MASK "an ancestor of the \$Name"\n//' \
    'install.ps1 every ancestor of a root is no reparse point and trusted-writable only'
mutate absent_root_removed 's/if \(\$WasPresent\) \{/if (\$true) {/' 'install.ps1 removes a tree only when the walk found it present'
mutate appeared_root_ignored 's/\} elseif \(Test-PathTaken \$Root\) \{/} elseif (\$false) {/' 'install.ps1 refuses a root that appeared after the walk'
mutate present_flag_not_passed 's/\$dataPresent \$dataRecovery\n/\$true \$dataRecovery\n/' 'install.ps1 -Uninstall passes what the walk found to the removal'
mutate takeown_recovery 's/Microsoft.PowerShell.Management\\Rename-Item -LiteralPath .C:\\Program Files\\Ostyr. -NewName .Ostyr.leftover./takeown.exe \/f C:\\Program Files\\Ostyr \/r \/a/' \
    'install.ps1 the recovery line is the fixed rename of the program directory'
mutate recovery_recursive 's/-NewName .Ostyr.leftover."\n\$PROGRAM_RECOVERY_SECOND/-NewName 'Ostyr.leftover' -Recurse"\n\$PROGRAM_RECOVERY_SECOND/' 'install.ps1 the recovery line is the fixed rename of the data directory'
mutate walked_path_in_refusal 's/a directory of the \$Name is a reparse point, /a directory of the \$Name (\$directory) is a reparse point, /' 'install.ps1 a walked name never reaches a refusal line'
mutate recovery_dropped_from_walk 's/nothing was removed; \$Recovery; then run install.ps1 -Uninstall again/nothing was removed/' 'install.ps1 the walk refusal names the recovery'
mutate recovery_dropped_from_rerun 's/ \(a leftover that -Uninstall refuses is moved aside by hand, program directory: \$programRecovery; data directory: \$dataRecovery; then -Uninstall again\)//' \
    'install.ps1 the rerun refusal names the recovery'

mutate owner_ignored "s/        \\\$text = Get-Readback \\\$Path \\\$true/        \\\$text = (Get-Readback \\\$Path \\\$true) -creplace '\\\\AO:[^D]+', 'O:BA'/" \
    'install.ps1 a directory is judged on the owner and the access list read back whole'
mutate entry_reparse_dropped 's/if \(\(\$attributes -band \[System.IO.FileAttributes\]::ReparsePoint\) -ne 0\) \{/if (\$false) {/' 'install.ps1 an entry that is a reparse point is refused'
mutate not_a_directory_dropped 's/if \(\(\[System.IO.File\]::GetAttributes\(\$Root\) -band \[System.IO.FileAttributes\]::Directory\) -eq 0\) \{/if (\$false) {/' \
    'install.ps1 a root that is not a directory is refused'
mutate read_failure_swallowed 's/Stop-Install "the \$Name could not be read to the end, \$recoveryText"/\$null = 0/' 'install.ps1 a walk that cannot be read to the end is refused'
mutate second_name_dropped 's/\} elseif \(-not \(Test-PathTaken \$SecondPath\)\) \{/} elseif (\$false) {/' \
    'install.ps1 the recovery choice tests the first name, then the second, and else offers no rename'

if [ "$failures" -ne 0 ]; then
    echo "mutants: $failures mutant(s) not refused as named" >&2
    exit 1
fi
echo "mutants: every mutant refused by its named check"
