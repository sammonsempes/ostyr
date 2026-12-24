#!/bin/bash -p
# Usage: deploy/agent-windows/tests/mutants.sh      (by hand, as root on the build host; it is not part of the gate)
# Mutants of install.ps1 (W14A3, W13C1, R02M4C, W13C2): each is a mutated copy that tests/static-test.sh must refuse, with the named check failing. A mutant the static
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
mutate stop_cap_lowered 's/\$STOP_ATTEMPTS = 300/\$STOP_ATTEMPTS = 100/' 'install.ps1 the stop poll covers MAX_STOP_PENDING_MILLIS of the agent'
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

mutate unknown_argument_ignored 's/if \(\$args.Count -ne 0\) \{/if (\$false) {/' 'install.ps1 refuses an unknown argument before it installs or removes'
mutate bundle_back_to_four "s/, 'enrol.yaml', 'command-keys.yaml'\\)/, 'enrol.yaml')/" 'install.ps1 bundle order is the manifest order of issue-agent.sh'
mutate bundle_order_changed "s/'enrol.yaml', 'command-keys.yaml'\\)/'command-keys.yaml', 'enrol.yaml')/" 'install.ps1 bundle order is the manifest order of issue-agent.sh'
mutate keys_not_checked 's/        Assert-BundleKeys \$script:Content\[\$KEYS_NAME\]\n/        \$null = 0\n/' 'install.ps1 checks the keys that were hashed, after the digest'
mutate keys_fourth_key "s/'policy-1'\\)/'policy-1', 'shell-1')/" 'install.ps1 command key table equals the one of issue-agent.sh'
mutate keys_routine_scope_widened "s/\\[ping, collect_status\\]/[ping, collect_status, update]/" 'install.ps1 command key table equals the one of agent-linux install.sh'
mutate keys_class_changed "s/'routine', 'sensitive', 'sensitive'/'routine', 'routine', 'sensitive'/" 'install.ps1 command key table equals the one of issue-agent.sh'
mutate keys_cap_raised 's/\$MAX_KEYS_BYTES = 1024/\$MAX_KEYS_BYTES = 2048/' 'install.ps1 command key table equals the one of agent-linux install.sh'
mutate keys_cap_unused 's/\$cap = \$MAX_KEYS_BYTES/\$cap = \$MAX_PEM_BYTES/' 'install.ps1 keys file is read under its cap'
mutate keys_carriage_return_accepted 's/ :,`n\[\]-"/ :,`n`r[]-"/' 'install.ps1 keys byte allowlist equals the one of issue-agent.sh'
mutate keys_uppercase_accepted 's/z0123456789_ :,/zABCDEF0123456789_ :,/' 'install.ps1 keys byte allowlist equals the one of agent-linux install.sh'
mutate keys_scope_unchecked 's/\(\$lines\[\$base \+ 5\] -ceq [^\n]*?\) \(\$base/(\$true) (\$base/' 'install.ps1 checks the scope of each key'
mutate keys_duplicate_accepted 's/if \(\$publicKeys -ccontains \$lines\[\$base \+ 2\]\) \{/if (\$false) {/' 'install.ps1 refuses a public key named twice'
mutate keys_time_order_ignored 's/if \(-not \(Test-NumberBelow \$notBefore \$notAfter\)\) \{/if (\$false) {/' 'install.ps1 checks the order of the two times'
mutate keys_always_empty 's/if \(-not \$script:Content.ContainsKey\(\$KEYS_NAME\)\) \{/if (\$true) {/' 'install.ps1 writes keys: [] only without a keys file'
mutate keys_always_required 's/if \(-not \(Test-PathTaken \(\[System.IO.Path\]::Combine\(\$Enrol, \$KEYS_NAME\)\)\)\) \{/if (\$false) {/' \
    'install.ps1 only the keys file is optional, by its presence'
mutate keys_left_out_of_manifest 's/foreach \(\$name in \$names\)/foreach (\$name in \$BUNDLE_NAMES)/' 'install.ps1 the manifest covers the names present'
mutate bundle_entries_not_by_presence 's/Assert-ExactEntries \$Enrol \$names/Assert-ExactEntries \$Enrol \$BUNDLE_NAMES/' 'install.ps1 refuses a bundle with an unlisted file'
mutate keys_name_changed "s/KEYS_NAME = 'command-keys.yaml'/KEYS_NAME = 'keys.yaml'/" 'install.ps1 keys file name is the one of issue-agent.sh'
mutate keys_bytes_unchecked 's/if \(\$KEYS_ALLOWED_CHARACTERS.IndexOf\(\[char\]\$byte\) -lt 0\) \{/if (\$false) {/' \
    'install.ps1 checks the keys bytes against the allowlist before it decodes them'
mutate keys_public_key_short 's/public_key: \[0-9a-f\]\{64\}/public_key: [0-9a-f]{63,64}/' 'install.ps1 public_key line is 64 lowercase hex digits'
mutate keys_not_before_long 's/not_before: \(\[1-9\]\[0-9\]\{0,18\}/not_before: ([1-9][0-9]{0,19}/' 'install.ps1 not_before line has at most 19 digits'
mutate keys_not_after_unanchored 's/(not_after: \(\[1-9\]\[0-9\]\{0,18\}\))\\z/$1/' 'install.ps1 not_after line has at most 19 digits'
mutate keys_header_unchecked 's/\(\$lines\[0\] -ceq [^\n]*?\) 0/(\$true) 0/' 'install.ps1 checks the first line of the keys file'
mutate keys_id_unchecked 's/\(\$lines\[\$base\] -ceq [^\n]*?\) \$base/(\$true) \$base/' 'install.ps1 checks the id of each key'
mutate keys_class_unchecked 's/\(\$lines\[\$base \+ 1\] -ceq [^\n]*?\]\)"\) \(/(\$true) (/' 'install.ps1 checks the class of each key'
mutate keys_time_length_ignored 's/\$First.Length -lt \$Second.Length -or //' 'install.ps1 compares times as digit strings'
mutate keys_line_count_unchecked 's/if \(\$lineFeeds -ne \$KEYS_LINE_COUNT -or /if (/' 'install.ps1 requires exactly the lines of the table'
mutate keys_routine_only_unnamed 's/holds the routine key only: rerun init.sh/is old: rerun init.sh/' 'install.ps1 names a routine-only keys file'
mutate keys_other_content_placed 's/New-ProtectedFile \$STATE_DIRECTORY \$KEYS_NAME \$KEYS_NAME/New-ProtectedFile \$STATE_DIRECTORY \$KEYS_NAME "settings.yaml"/' \
    'install.ps1 places the keys content it checked'
mutate unknown_argument_printed "s/'an argument this script does not know was given/\\\"\\\$args is not known/" 'install.ps1 names no value of an unknown argument'
mutate sc_failure_added "s/(    \\\$status = ''\n    \\\$attempt = 0\n)/    \\\$null = Invoke-Native 'sc.exe failure' \\\$SC_PATH @('failure', \\\$SERVICE_NAME)\n\$1/" 'install.ps1 calls sc.exe with start, stop and delete only'
mutate sc_config_added "s/(    \\\$status = ''\n    \\\$attempt = 0\n)/    \\\$null = Invoke-Native 'sc.exe stop' \\\$SC_PATH @('config', \\\$SERVICE_NAME)\n\$1/" 'install.ps1 never writes the recovery actions or the configuration of the service'

mutate log_disabled 's/(            \$null = Invoke-Native .wevtutil.exe sl.[^\n]*)"\)/$1", "\/e:false")/' 'install.ps1 calls wevtutil.exe with gl and sl /ms: only'
mutate log_cleared "s/(            \\\$readBack = Read-DefenderLogSize\n)/            \\\$null = Invoke-Native 'clear' \\\$WEVTUTIL_PATH @('cl', \\\$DEFENDER_LOG)\n\$1/" \
    'install.ps1 calls wevtutil.exe with gl and sl /ms: only'
mutate wevtutil_bare "s/'wevtutil.exe sl' \\\$WEVTUTIL_PATH/'wevtutil.exe sl' 'wevtutil.exe'/" 'install.ps1 calls wevtutil.exe with gl and sl /ms: only'
mutate wevtutil_path_relative "s/\\\$WEVTUTIL_PATH = 'C:\\\\Windows\\\\System32\\\\/\\\$WEVTUTIL_PATH = '/" 'install.ps1 wevtutil.exe is an absolute constant'
mutate log_step_before_success 's/if \(\$exitCode -eq 0 -and -not \$Uninstall\) \{\n    Set-DefenderLogSize\n\}\n//; s/(    \$script:Success = \$true\n)/    Set-DefenderLogSize\n$1/' \
    'install.ps1 the log step comes last, after a finished install only'
mutate log_step_before_cleanup 's/if \(\$exitCode -eq 0 -and -not \$Uninstall\) \{\n    Set-DefenderLogSize\n\}\n//; s/(    \$exitCode = 0\n)/$1    Set-DefenderLogSize\n/' \
    'install.ps1 the log step comes last, after a finished install only'
mutate log_step_in_install 's/if \(\$exitCode -eq 0 -and -not \$Uninstall\) \{\n    Set-DefenderLogSize\n\}\n//; s/(    Install-Files\n    Start-AgentService\n)/$1    Set-DefenderLogSize\n/' \
    'install.ps1 neither the install nor -Uninstall touches the log size'
mutate log_step_on_uninstall 's/if \(\$exitCode -eq 0 -and -not \$Uninstall\) \{/if (\$exitCode -eq 0) {/' 'install.ps1 the log step comes last, after a finished install only'
mutate log_step_after_a_refusal 's/if \(\$exitCode -eq 0 -and -not \$Uninstall\) \{/if (-not \$Uninstall) {/' 'install.ps1 the log step comes last, after a finished install only'
mutate log_step_dropped 's/    Set-DefenderLogSize\n\}\nexit/    \$null = 0\n}\nexit/' 'install.ps1 the log step has one call'
mutate log_target_one_mib 's/\$DEFENDER_LOG_BYTES = 67108864/\$DEFENDER_LOG_BYTES = 1052672/' 'install.ps1 the log target is 64 MiB'
mutate log_target_times_1000 's/\$DEFENDER_LOG_BYTES = 67108864/\$DEFENDER_LOG_BYTES = 67108864000/' 'install.ps1 the log target is 64 MiB'
mutate log_other_channel "s/\\\$DEFENDER_LOG = '[^']*'/\\\$DEFENDER_LOG = 'Security'/" 'install.ps1 the log is the channel the agent reads'
mutate log_catch_dropped 's/    \} catch \{\n        Write-Line .defender event log size was NOT raised: wevtutil.exe could not be run.\n    \}\n/    }\n/' \
    'install.ps1 a log size that cannot be raised never fails the install'
mutate log_named_catch_dropped 's/    \} catch \[System.InvalidOperationException\] \{\n        Write-Line "defender[^\n]*\n//' 'install.ps1 a log size that cannot be raised never fails the install'
mutate log_always_written 's/        if \(\$size -lt \$DEFENDER_LOG_BYTES\) \{/        if (\$true) {/' 'install.ps1 never lowers the log size'
mutate log_never_written 's/        if \(\$size -lt \$DEFENDER_LOG_BYTES\) \{/        if (\$false) {/' 'install.ps1 never lowers the log size'
mutate log_write_dropped 's/            \$null = Invoke-Native .wevtutil.exe sl.[^\n]*\n//' 'install.ps1 calls wevtutil.exe with gl and sl /ms: only'
mutate log_read_back_dropped 's/\$readBack = Read-DefenderLogSize/\$readBack = \$DEFENDER_LOG_BYTES/' 'install.ps1 reads the log size back after the write'
mutate log_read_back_first 's/(            \$null = Invoke-Native .wevtutil.exe sl.[^\n]*\n)(            \$readBack = Read-DefenderLogSize\n)/$2$1/' \
    'install.ps1 reads the log size back after the write'
mutate log_read_back_unjudged 's/if \(\$readBack -lt \$DEFENDER_LOG_BYTES\) \{/if (\$false) {/' 'install.ps1 judges the log size it read back'
mutate log_former_size_printed 's/            \$size = \$readBack\n//' 'install.ps1 prints the log size it read back'
mutate log_line_dropped 's/        Write-Line "defender event log size is[^\n]*\n//' 'install.ps1 prints the log size it read back'
mutate log_any_answer_taken 's/if \(\$sizes.Count -ne 1\) \{/if (\$false) {/' 'install.ps1 refuses an answer without exactly one size'
mutate log_long_number_taken 's/\[0-9\]\{1,19\}\)<\/maxSize>/[0-9]+)<\/maxSize>/' 'install.ps1 takes exactly one size of at most 19 digits'

readonly OPTIONS_CHECK='install.ps1 judges the release keys options as pinned'
readonly READ_CHECK='install.ps1 judges, reads and compares the release keys file as pinned'
readonly RUN_CHECK='install.ps1 hands the exe the staging copy only, and reads the installed file back'
readonly ORDER_CHECK='install.ps1 runs the steps of the install in the pinned order'
mutate keys_public_key_unchecked 's/\(\$lines\[\$base \+ 2\] -cmatch \$KEYS_PUBLIC_KEY_RE\)/(\$true)/' 'install.ps1 checks the public_key line of each key'
mutate keys_not_before_unchecked 's/\(\$lines\[\$base \+ 3\] -cmatch \$KEYS_NOT_BEFORE_RE\)/(\$true)/' 'install.ps1 checks the not_before line of each key'
mutate keys_not_after_unchecked 's/\(\$lines\[\$base \+ 4\] -cmatch \$KEYS_NOT_AFTER_RE\)/(\$true)/' 'install.ps1 checks the not_after line of each key'
mutate keys_public_key_forgotten 's/        \$publicKeys \+= \$lines\[\$base \+ 2\]\n//' 'install.ps1 remembers each public key it read'
mutate location_writes_a_line 's/\$null = (\$ExecutionContext)/$1/' 'install.ps1 the location call writes nothing'
mutate install_elevation_second 's/    Assert-Elevated\n(    Assert-Argument \$StageDigest [^\n]*\n)/$1    Assert-Elevated\n/' 'install.ps1 the elevation check is the first statement of the install'
mutate uninstall_elevation_second 's/(function Invoke-Uninstall \{\n)    Assert-Elevated\n(.*?\n    \}\n)/$1$2    Assert-Elevated\n/s' 'install.ps1 the elevation check is the first statement of -Uninstall'
mutate log_catch_exits 's/(NOT raised: wevtutil.exe could not be run.\n)/$1        exit 1\n/' 'install.ps1 the log step neither ends the script nor throws'
mutate log_named_catch_exits 's/(NOT raised: \$\(\$_.Exception.Message\)"\n)/$1        exit 1\n/' 'install.ps1 the log step neither ends the script nor throws'
mutate success_after_the_line 's/(    \$script:Success = \$true\n)(    Write-Line "service [^\n]*\n)/$2$1/' 'install.ps1 the install counts as finished before the line that says so'
mutate success_before_running 's/    \$script:Success = \$true\n//; s/(    if \(\$status -cne .Running.\) \{\n)/    \$script:Success = \$true\n$1/' 'install.ps1 the install counts as finished once the service runs'
mutate success_dropped 's/    \$script:Success = \$true\n//' 'install.ps1 the install counts as finished in one place'
mutate success_set_twice 's/(    \$exitCode = 0\n)/    \$script:Success = \$true\n$1/' 'install.ps1 the install counts as finished in one place'

mutate release_options_moved_first 's/param\(\n(.*?)(,\n    \[string\]\$ReleaseKeys = [^\n]*\n    \[string\]\$ReleaseKeysDigest = [^\n]*)\n\)/param(\n    [string]\$ReleaseKeys = "",\n    [string]\$ReleaseKeysDigest = "",\n$1\n)/s' \
    'install.ps1 the release keys options come after the older ones'
mutate release_empty_is_absent "s/\\\$PSBoundParameters.ContainsKey\\('ReleaseKeys'\\)/\\\$ReleaseKeys -cne ''/" 'install.ps1 -ReleaseKeys is given when it is bound, empty or not'
mutate release_empty_digest_is_absent "s/\\\$PSBoundParameters.ContainsKey\\('ReleaseKeysDigest'\\)/\\\$ReleaseKeysDigest -cne ''/" 'install.ps1 -ReleaseKeysDigest is given when it is bound, empty or not'
mutate release_one_option_accepted 's/if \(\$RELEASE_KEYS_GIVEN -ne \$RELEASE_KEYS_DIGEST_GIVEN\) \{/if (\$false) {/' "$OPTIONS_CHECK"
mutate release_digest_alone_accepted 's/if \(\$RELEASE_KEYS_GIVEN -ne \$RELEASE_KEYS_DIGEST_GIVEN\) \{/if (\$RELEASE_KEYS_GIVEN -and -not \$RELEASE_KEYS_DIGEST_GIVEN) {/' "$OPTIONS_CHECK"
mutate release_digest_grammar_dropped 's/if \(\$ReleaseKeysDigest -cnotmatch \$HEX_RE\) \{/if (\$false) {/' "$OPTIONS_CHECK"
mutate release_path_grammar_dropped "s/        Assert-Argument \\\$ReleaseKeys '-ReleaseKeys' \\\$PATH_RE\\n//" "$OPTIONS_CHECK"
mutate release_normal_form_dropped 's/if \(\[System.IO.Path\]::GetFullPath\(\$ReleaseKeys\) -cne \$ReleaseKeys\) \{/if (\$false) {/' "$OPTIONS_CHECK"
mutate release_type_unchecked 's/if \(-not \[System.IO.File\]::Exists\(\$ReleaseKeys\)\) \{/if (\$false) {/' "$READ_CHECK"
mutate release_link_accepted 's/    Assert-NotReparsePoint \$ReleaseKeys \$RELEASE_KEYS_LABEL\n//' "$READ_CHECK"
mutate release_junction_accepted "s/    Assert-NotReparsePoint \\\$directory 'the release keys directory'\\n//" "$READ_CHECK"
mutate release_ancestors_dropped "s/    Assert-RootAncestors \\\$directory 'release keys directory'\\n//" "$READ_CHECK"
mutate release_directory_list_dropped "s/    Assert-WritableByTrustedOnly \\\$directory \\\$true \\\$OWN_WRITE_MASK 'the release keys directory'\\n//" "$READ_CHECK"
mutate release_directory_mask_narrowed "s/\\\$directory \\\$true \\\$OWN_WRITE_MASK 'the release keys directory'/\\\$directory \\\$true \\\$ANCESTOR_WRITE_MASK 'the release keys directory'/" "$READ_CHECK"
mutate release_file_list_dropped 's/    Assert-WritableByTrustedOnly \$ReleaseKeys \$false \$OWN_WRITE_MASK \$RELEASE_KEYS_LABEL\n//' "$READ_CHECK"
mutate release_cap_unused 's/Read-Capped \$ReleaseKeys \$MAX_RELEASE_KEYS_BYTES/Read-Capped \$ReleaseKeys \$MAX_EXECUTABLE_BYTES/' "$READ_CHECK"
mutate release_digest_unchecked 's/if \(\(Get-HexDigest \$bytes\) -cne \$ReleaseKeysDigest\) \{/if (\$false) {/' "$READ_CHECK"
mutate release_read_twice 's/(\$script:Content\[\$RELEASE_KEYS_COPY_NAME\] = )\$bytes/$1Read-Capped \$ReleaseKeys \$MAX_RELEASE_KEYS_BYTES/' "$READ_CHECK"
mutate release_cap_raised 's/\$MAX_RELEASE_KEYS_BYTES = 16384\n/\$MAX_RELEASE_KEYS_BYTES = 16384000\n/' "install.ps1 the release keys cap equals the agent's"
mutate capped_read_uncapped 's/if \(\$memory.Length -gt \$Cap\) \{/if (\$false) {/' 'install.ps1 a capped read stops one byte after the cap'
mutate release_words_changed "s/does not match the digest given/differs from the digest given/" 'install.ps1 refuses the release keys in the words of agent-linux install.sh'
mutate release_operator_path_passed 's/\[System.IO.Path\]::Combine\(\$script:StagingDirectory, \$RELEASE_KEYS_COPY_NAME\)\)/\$ReleaseKeys)/' "$RUN_CHECK"
mutate release_flag_always_passed 's/(    \$vector = @\(.install.\)\n    if \()\$RELEASE_KEYS_GIVEN/$1\$true/' "$RUN_CHECK"
mutate release_flag_never_passed 's/(    \$vector = @\(.install.\)\n    if \()\$RELEASE_KEYS_GIVEN/$1\$false/' "$RUN_CHECK"
mutate release_one_line_expected 's/\$expected = 1 \+ \[int\]\$RELEASE_KEYS_GIVEN/\$expected = 1/' "$RUN_CHECK"
mutate release_second_line_unchecked 's/ -or \(\$RELEASE_KEYS_GIVEN -and \(\[string\]\$lines\[1\]\) -cne \$RELEASE_KEYS_LINE\)//' "$RUN_CHECK"
mutate release_read_back_dropped 's/if \(\$installedDigest -cne \$ReleaseKeysDigest\) \{/if (\$false) {/' "$RUN_CHECK"
mutate release_read_back_of_the_copy 's/Read-Capped \$RELEASE_KEYS_PATH/Read-Capped \$ReleaseKeys/' "$RUN_CHECK"
mutate release_line_text_changed "s/RELEASE_KEYS_LINE = 'release keys installed'/RELEASE_KEYS_LINE = 'release keys written'/" 'install.ps1 the second line is the one the exe prints'
mutate release_installed_path_changed 's/(\$RELEASE_KEYS_PATH = [^\n]*)release-keys.yaml/$1release.yaml/' "install.ps1 the installed release keys path is the agent's"
mutate release_copy_name_changed "s/RELEASE_KEYS_COPY_NAME = 'release-keys.yaml'/RELEASE_KEYS_COPY_NAME = '..\\\\release-keys.yaml'/" 'install.ps1 the staging copy of the release keys has a fixed name'
mutate release_copy_not_hashed 's/        \$pairs \+= , @\(\$RELEASE_KEYS_COPY_NAME, \$ReleaseKeysDigest\)\n//' 'install.ps1 the release keys copy is hashed against the digest given'
mutate release_copy_written_after_the_hash 's/(        New-ProtectedFile \$path \$RELEASE_KEYS_COPY_NAME [^\n]*\n)(.*?)(    \$script:Placed.Clear\(\)\n)/$2$1$3/s' 'install.ps1 the release keys copy is written before the copies are hashed'
mutate copies_forgotten_first 's/    \$script:Placed.Clear\(\)\n//; s/(    foreach \(\$pair in \$pairs\) \{\n)/    \$script:Placed.Clear()\n$1/' 'install.ps1 the copies are forgotten only once they are hashed'
mutate staging_kept_after_success 's/if \(\$script:StagingDirectory -cne ..(?= -and)/if (-not \$script:Success/' 'install.ps1 the staging directory is removed on every way out'
mutate release_options_unjudged 's/    Assert-ReleaseKeysArguments\n    Assert-OwnLocation/    Assert-OwnLocation/' "$ORDER_CHECK"
mutate release_file_unread 's/    if \(\$RELEASE_KEYS_GIVEN\) \{\n        Read-ReleaseKeys\n    \}\n//' "$ORDER_CHECK"
mutate release_read_before_the_rerun_check 's/    if \(\$RELEASE_KEYS_GIVEN\) \{\n        Read-ReleaseKeys\n    \}\n//; s/(    Assert-NotInstalled\n    Read-Stage)/    if (\$RELEASE_KEYS_GIVEN) {\n        Read-ReleaseKeys\n    }\n$1/' "$ORDER_CHECK"
mutate release_read_before_the_bundle 's/(    Read-Bundle\n)(    if \(\$RELEASE_KEYS_GIVEN\) \{\n        Read-ReleaseKeys\n    \}\n)/$2$1/' "$ORDER_CHECK"
mutate release_uninstall_ignores_file 's/ -or \$RELEASE_KEYS_GIVEN -or \$RELEASE_KEYS_DIGEST_GIVEN\)/ -or \$RELEASE_KEYS_DIGEST_GIVEN)/' 'install.ps1 -Uninstall refuses the options of the install, an empty release keys option included'
mutate release_uninstall_ignores_digest 's/ -or \$RELEASE_KEYS_GIVEN -or \$RELEASE_KEYS_DIGEST_GIVEN\)/ -or \$RELEASE_KEYS_GIVEN)/' 'install.ps1 -Uninstall refuses the options of the install, an empty release keys option included'

for right in 0x10000000 0x40000000 0x80000 0x40000 0x10000 0x100 0x40 0x10 0x4 0x2; do
    mutate "own_mask_without_$right" "s/^(\\\$OWN_WRITE_MASK = .*?)(?:$right -bor | -bor $right(?![0-9a-f]))/\$1/m" \
        'install.ps1 the own write mask names every write right'
done
for right in 0x10000000 0x80000 0x40000 0x10000 0x40; do
    mutate "ancestor_mask_without_$right" "s/^(\\\$ANCESTOR_WRITE_MASK = .*?)(?:$right -bor | -bor $right(?![0-9a-f]))/\$1/m" \
        'install.ps1 the ancestor write mask names every write right'
done
mutate root_ancestors_one_level 's/(function Assert-RootAncestors.*?)\$ancestor = \[System.IO.Path\]::GetDirectoryName\(\$ancestor\)/$1\$ancestor = \$null/s' \
    'install.ps1 the ancestor walk of a root climbs to the drive root'
mutate script_ancestors_one_level 's/(function Assert-OwnLocation.*?)\$ancestor = \[System.IO.Path\]::GetDirectoryName\(\$ancestor\)/$1\$ancestor = \$null/s' \
    'install.ps1 the ancestor walk of the script climbs to the drive root'

if [ "$failures" -ne 0 ]; then
    echo "mutants: $failures mutant(s) not refused as named" >&2
    exit 1
fi
echo "mutants: every mutant refused by its named check"
