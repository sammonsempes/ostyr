#!/bin/bash -p
# Usage: deploy/agent-windows/tests/static-test.sh [--built <stage dir> <digest file>]      (by hand, as root; it is not part of the gate)
# Checks of the Windows agent release recipe (W14A1) by behaviour: the refusals of build.sh that run before any cargo call, shellcheck, and the pins
# of the recipe's text. With --built, also checks a stage made by the real build.sh (usage: --built <stage> <file holding the printed digest>).
# FILE_BUILD and FILE_INSTALL point the checks at a mutated copy of build.sh and install.ps1, which must fail named checks. The cargo-config cases run in a
# scratch copy of the layout under target/, never in the real checkout.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_BUILD="${FILE_BUILD:-$AGENT_DIR/build.sh}"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.ps1}"
readonly ISSUE_AGENT="$REPO_DIR/deploy/compose/issue-agent.sh"
readonly LINUX_INSTALL="$REPO_DIR/deploy/agent-linux/install.sh"
export PATH="$HOME/.cargo/bin:$PATH"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

refused_naming() {
    local needle="$1"
    shift
    ! "$@" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out"
}

has() {
    grep -Fq -- "$1" "$FILE_BUILD"
}

ps_has() {
    grep -Fq -- "$1" "$FILE_INSTALL"
}

ps_absent() {
    ! grep -Pq -- "$1" "$FILE_INSTALL"
}

ps_line() {
    grep -nFm1 -- "$1" "$FILE_INSTALL" | cut -d: -f1
}

ps_before() {
    local first second
    first="$(ps_line "$1")"
    second="$(ps_line "$2")"
    [ -n "$first" ] && [ -n "$second" ] && [ "$first" -lt "$second" ]
}

ps_after_in_function() {
    local function_name="$1" first="$2" second="$3"
    awk -v name="$function_name" -v first="$first" -v second="$second" '
        index($0, "function " name "(") == 1 || index($0, "function " name " {") == 1 { inside = 1; next }
        inside && /^}/ { inside = 0 }
        inside && index($0, first) && !seen_first { seen_first = NR }
        inside && index($0, second) && !seen_second { seen_second = NR }
        END { exit !(seen_first && seen_second && seen_first < seen_second) }' "$FILE_INSTALL"
}

ps_list() {
    sed -n "s/^\$$1 = @('\(.*\)')\$/\1/p" "$FILE_INSTALL" | sed "s/', '/\n/g"
}

ps_value() {
    sed -n "s/^\$$1 = //p" "$FILE_INSTALL"
}

sh_list() {
    sed -n "s/^readonly $2=(\(.*\))\$/\1/p" "$1" | xargs -n 1 printf '%s\n'
}

sh_value() {
    sed -n "s/^readonly $2=//p" "$1"
}

same_text() {
    [ -n "$1" ] && [ "$1" = "$2" ]
}

keys_table_equals() {
    local other="$1" name
    for name in KEY_IDS KEY_CLASSES KEY_ACTIONS; do
        same_text "$(ps_list "$name")" "$(sh_list "$other" "$name")" || return 1
    done
    for name in MAX_KEYS_BYTES KEY_LINES KEYS_LINE_COUNT LEGACY_KEYS_LINE_COUNT; do
        same_text "$(ps_value "$name")" "$(sh_value "$other" "$name")" || return 1
    done
    same_text "$(ps_list KEY_IDS | wc -l)" "$(sh_value "$other" KEY_COUNT)"
}

keys_bytes_equal() {
    local set written
    set="$(sh_value "$1" KEYS_ALLOWED_BYTES)"
    set="${set#\'}"
    set="${set%\'}"
    written="$(ps_value KEYS_ALLOWED_CHARACTERS)"
    written="${written#\"}"
    written="${written%\"}"
    [ -n "$set" ] && [ -n "$written" ] && [ "$(all_bytes | LC_ALL=C tr -cd "$set" | sha256sum)" = "$(printf '%s' "${written/\`n/$'\n'}" | bytes_sorted | sha256sum)" ]
}

all_bytes() {
    local i
    for ((i = 0; i < 256; i++)); do printf '%b' "\\x$(printf '%02x' "$i")"; done
}

bytes_sorted() {
    local code
    od -An -v -tx1 -w1 | tr -d ' ' | LC_ALL=C sort | while read -r code; do printf '%b' "\\x$code"; done
}

service_control_words_are_known() {
    local lines words
    lines="$(grep -F "\$SC_PATH" "$FILE_INSTALL" | grep -vF "\$SC_PATH = 'C:\\Windows\\System32\\sc.exe'")"
    words="$(sed -n "s/^ *\$null = Invoke-Native 'sc\.exe \([a-z]*\)' \$SC_PATH @('\([a-z]*\)', \$SERVICE_NAME)\$/\2/p" <<<"$lines")"
    [ "$(LC_ALL=C sort <<<"$words" | tr '\n' ' ')" = 'delete start stop ' ] && [ "$(wc -l <<<"$lines")" -eq "$(wc -l <<<"$words")" ]
}

event_log_calls_are_known() {
    local expected
    expected="\$WEVTUTIL_PATH = 'C:\\Windows\\System32\\wevtutil.exe'
    \$text = (Invoke-Native 'wevtutil.exe gl' \$WEVTUTIL_PATH @('gl', \$DEFENDER_LOG, '/f:xml')) -join \"\`n\"
        Stop-Install 'wevtutil.exe gl did not answer with exactly one maximum size'
            \$null = Invoke-Native 'wevtutil.exe sl' \$WEVTUTIL_PATH @('sl', \$DEFENDER_LOG, \"/ms:\$DEFENDER_LOG_BYTES\")
        Write-Line 'defender event log size was NOT raised: wevtutil.exe could not be run'"
    [ "$(grep -iE 'wevtutil' "$FILE_INSTALL")" = "$expected" ]
}

log_step_is_last() {
    local expected
    expected="    Remove-Leftovers
}
if (\$exitCode -eq 0 -and -not \$Uninstall) {
    Set-DefenderLogSize
}
exit \$exitCode"
    [ "$(tail -n 6 "$FILE_INSTALL")" = "$expected" ]
}

ps_function() {
    sed -n "/^function $1[ (]/,/^}/p" "$FILE_INSTALL"
}

no_log_step_in() {
    local name body
    for name in "$@"; do
        body="$(ps_function "$name")"
        [ -n "$body" ] && ! grep -Fq 'DefenderLogSize' <<<"$body" || return 1
    done
}

function_holds_line() {
    ps_function "$1" | grep -Fxq -- "$2"
}

ps_first_statement() {
    ps_function "$1" | sed -n 2p
}

release_words_are_the_linux_ones() {
    local words
    for words in 'is not 64 lowercase hex digits' 'is not a regular file' 'does not match the digest given' 'is larger than ' ' bytes'; do
        grep -Fq -- "$words" "$LINUX_INSTALL" && ps_has "$words" || return 1
    done
    same_text "$(ps_value RELEASE_KEYS_LABEL | tr -d "'")" "the $(sh_value "$LINUX_INSTALL" RELEASE_LABEL | tr -d '"')"
}

log_refusals_are_caught() {
    [ "$(ps_function Set-DefenderLogSize | grep -c '^    } catch')" -eq 2 ] &&
        ps_after_in_function Set-DefenderLogSize '} catch [System.InvalidOperationException] {' 'NOT raised: $($_.Exception.Message)"' &&
        ps_after_in_function Set-DefenderLogSize '    } catch {' "NOT raised: wevtutil.exe could not be run'"
}

rust_const() {
    sed -n "s/^pub const $2: &str = \"\(.*\)\";/\1/p" "$REPO_DIR/crates/$1" | head -n 1
}

[ "$(id -u)" -eq 0 ] || { echo "static-test.sh needs root (build.sh checks owners)" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
CARGO_DIR_BEFORE="$([ -e "$REPO_DIR/.cargo" ] && echo present || echo absent)"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-windows-static.XXXXXX")"
readonly HARNESS
EXPECTED_ARGUMENTS="$(cat <<'EOF'
function Assert-ReleaseKeysArguments {
    if ($RELEASE_KEYS_GIVEN -ne $RELEASE_KEYS_DIGEST_GIVEN) {
        Stop-Install '-ReleaseKeys and -ReleaseKeysDigest go together, nothing was changed'
    }
    if ($RELEASE_KEYS_GIVEN) {
        if ($ReleaseKeysDigest -cnotmatch $HEX_RE) {
            Stop-Install 'the release keys digest is not 64 lowercase hex digits, nothing was changed'
        }
        Assert-Argument $ReleaseKeys '-ReleaseKeys' $PATH_RE
        if ([System.IO.Path]::GetFullPath($ReleaseKeys) -cne $ReleaseKeys) {
            Stop-Install 'the -ReleaseKeys path is not in its normal absolute form, nothing was changed'
        }
    }
}
EOF
)"
readonly EXPECTED_ARGUMENTS
EXPECTED_READ="$(cat <<'EOF'
function Read-ReleaseKeys {
    if (-not [System.IO.File]::Exists($ReleaseKeys)) {
        Stop-Install "$RELEASE_KEYS_LABEL is not a regular file, nothing was changed"
    }
    $directory = [System.IO.Path]::GetDirectoryName($ReleaseKeys)
    Assert-NotReparsePoint $ReleaseKeys $RELEASE_KEYS_LABEL
    Assert-NotReparsePoint $directory 'the release keys directory'
    Assert-RootAncestors $directory 'release keys directory'
    Assert-WritableByTrustedOnly $directory $true $OWN_WRITE_MASK 'the release keys directory'
    Assert-WritableByTrustedOnly $ReleaseKeys $false $OWN_WRITE_MASK $RELEASE_KEYS_LABEL
    $bytes = Read-Capped $ReleaseKeys $MAX_RELEASE_KEYS_BYTES $RELEASE_KEYS_LABEL
    if ((Get-HexDigest $bytes) -cne $ReleaseKeysDigest) {
        Stop-Install "$RELEASE_KEYS_LABEL does not match the digest given, nothing was changed"
    }
    $script:Content[$RELEASE_KEYS_COPY_NAME] = $bytes
}
EOF
)"
readonly EXPECTED_READ
EXPECTED_RUN="$(cat <<'EOF'
function Invoke-AgentInstall([string]$CopiedExe) {
    $vector = @('install')
    if ($RELEASE_KEYS_GIVEN) {
        $vector = @('install', '--release-keys', [System.IO.Path]::Combine($script:StagingDirectory, $RELEASE_KEYS_COPY_NAME))
    }
    $lines = Invoke-Native 'the installer' $CopiedExe $vector
    $expected = 1 + [int]$RELEASE_KEYS_GIVEN
    if ($lines.Count -ne $expected -or ($RELEASE_KEYS_GIVEN -and ([string]$lines[1]) -cne $RELEASE_KEYS_LINE) -or
        -not (([string]$lines[0]) -cmatch $INSTALL_LINE_RE)) {
        Stop-Install "the installer printed an unexpected line; the service may be registered: recovery is install.ps1 -Uninstall"
    }
    if ($Matches[2] -cne $script:Parsed['exe_digest']) {
        Stop-Install "the installed program digest differs from SHA256SUMS; the service is registered: recovery is install.ps1 -Uninstall"
    }
    Write-Line ([string]$lines[0])
    if ($RELEASE_KEYS_GIVEN) {
        $installedDigest = Get-HexDigest (Read-Capped $RELEASE_KEYS_PATH $MAX_RELEASE_KEYS_BYTES)
        if ($installedDigest -cne $ReleaseKeysDigest) {
            Stop-Install "the installed release keys differ from -ReleaseKeysDigest; the service is registered: recovery is install.ps1 -Uninstall"
        }
        Write-Line "release keys: $RELEASE_KEYS_PATH SHA-256 $installedDigest"
    }
}
EOF
)"
readonly EXPECTED_RUN
EXPECTED_INSTALL="$(cat <<'EOF'
function Invoke-Install {
    Assert-Elevated
    Assert-Argument $StageDigest '-StageDigest' $HEX_RE
    Assert-Argument $BundleDigest '-BundleDigest' $HEX_RE
    Assert-Argument $Stage '-Stage' $PATH_RE
    Assert-Argument $Enrol '-Enrol' $PATH_RE
    if ([System.IO.Path]::GetFullPath($Stage) -cne $Stage -or [System.IO.Path]::GetFullPath($Enrol) -cne $Enrol) {
        Stop-Install 'the -Stage or -Enrol path is not in its normal absolute form, nothing was changed'
    }
    Assert-ReleaseKeysArguments
    Assert-OwnLocation
    Assert-NotInstalled
    Read-Stage
    Read-Bundle
    if ($RELEASE_KEYS_GIVEN) {
        Read-ReleaseKeys
    }
    Build-Rendered
    $copiedExe = Copy-StageToProtectedDirectory
    Invoke-AgentInstall $copiedExe
    Install-Files
    Start-AgentService
}
EOF
)"
readonly EXPECTED_INSTALL
readonly SCRATCH="$HARNESS/repo"
readonly COPY="$SCRATCH/deploy/agent-windows/build.sh"
trap 'rm -rf "$HARNESS"' EXIT
chmod 755 "$HARNESS"
mkdir -p "$SCRATCH/deploy/agent-windows" "$SCRATCH/crates/agent-windows"
: >"$SCRATCH/crates/agent-windows/Cargo.toml"
cp "$REPO_DIR/rust-toolchain.toml" "$SCRATCH/rust-toolchain.toml"
cp "$FILE_BUILD" "$COPY"
chmod 755 "$COPY"

expect "shellcheck -x -S warning" shellcheck -x -S warning "$COPY"
expect "interpreter is /bin/bash -p" test "$(head -n 1 "$FILE_BUILD")" = '#!/bin/bash -p'
expect "release, locked, windows target" has 'build --release --locked --target "$WINDOWS_TARGET"'
expect "target constant is x86_64-pc-windows-gnu" has 'readonly WINDOWS_TARGET=x86_64-pc-windows-gnu'
expect "cargo runs under env -i" has 'env -i PATH="$FIXED_PATH"'
expect "fresh target directory" has '--target-dir "$CARGO_TARGET"'
expect "exe path from cargo json" has 'compiler-artifact'
expect "stage made with mkdir -m 0700" has 'mkdir -m 0700 "$STAGE"'
expect "stdout digest is hex only" has "sha256sum <\"\$STAGE/SHA256SUMS\" | cut -d' ' -f1"
expect "the exe is stripped" has 'readonly STRIP_FLAG=-Cstrip=symbols'
expect "the strip flag reaches cargo" has '$UNIT_SEPARATOR$STRIP_FLAG"'
expect "the exe size is capped at the installer's read cap" has 'readonly MAX_EXECUTABLE_BYTES=67108864'
expect "the size cap is checked on the built exe" has '[ "$(stat -c %s "$BUILT_BINARY")" -le "$MAX_EXECUTABLE_BYTES" ]'
expect "the size cap equals sys-windows MAX_EXECUTABLE_BYTES" grep -Fq 'pub const MAX_EXECUTABLE_BYTES: u64 = 64 * 1024 * 1024;' "$REPO_DIR/crates/sys-windows/src/service_plan.rs"

mkdir "$HARNESS/existing"
expect "an existing stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/existing"
ln -s "$HARNESS/existing" "$HARNESS/link"
expect "a symlink stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/link"
ln -s "$HARNESS/nowhere" "$HARNESS/dangling"
expect "a dangling symlink stage is refused" refused_naming "already exists" "$COPY" "$HARNESS/dangling"
expect "a stage that only resolves to an existing path is refused" refused_naming "already exists" "$COPY" "$HARNESS/missing/../existing"
mkdir -m 0777 "$HARNESS/open"
chmod 0777 "$HARNESS/open"
expect "a stage under a world-writable parent is refused" refused_naming "group- or other-writable" "$COPY" "$HARNESS/open/s6"
mkdir -m 0755 "$HARNESS/open/inner"
expect "a stage under a world-writable ancestor is refused" refused_naming "group- or other-writable" "$COPY" "$HARNESS/open/inner/s7"
mkdir -m 0755 "$HARNESS/foreign"
chown 12345 "$HARNESS/foreign"
expect "a stage under a parent owned by another user is refused" refused_naming "owned by uid 12345" "$COPY" "$HARNESS/foreign/s8"
expect "RUSTFLAGS is refused" refused_naming "RUSTFLAGS is set" env RUSTFLAGS=-Cdebuginfo=2 "$COPY" "$HARNESS/s1"
expect "CARGO_ENCODED_RUSTFLAGS is refused" refused_naming "CARGO_ENCODED_RUSTFLAGS is set" env CARGO_ENCODED_RUSTFLAGS=-Cdebuginfo=2 "$COPY" "$HARNESS/s9"
expect "CARGO_TARGET_DIR is refused" refused_naming "CARGO_TARGET_DIR is set" env CARGO_TARGET_DIR="$HARNESS/t" "$COPY" "$HARNESS/s2"
expect "RUSTC_WRAPPER is refused" refused_naming "RUSTC_WRAPPER is set" env RUSTC_WRAPPER=/bin/true "$COPY" "$HARNESS/s3"
expect "a differing CARGO_HOME is refused" refused_naming "CARGO_HOME differs" env CARGO_HOME="$HARNESS/h" "$COPY" "$HARNESS/s4"
mkdir "$SCRATCH/.cargo"
printf '[build]\ntarget-dir = "/tmp/x"\n' >"$SCRATCH/.cargo/config.toml"
expect "a cargo config in reach is refused" refused_naming "a cargo config file exists" "$COPY" "$HARNESS/s5"
rm -f "$SCRATCH/.cargo/config.toml"
rmdir "$SCRATCH/.cargo"
expect "no stage was made by a refused run" test ! -e "$HARNESS/s1" -a ! -e "$HARNESS/s5" -a ! -e "$HARNESS/open/s6" -a ! -e "$HARNESS/foreign/s8" -a ! -e "$HARNESS/s9"
expect "the real checkout .cargo directory is as this run found it" test "$CARGO_DIR_BEFORE" = "$([ -e "$REPO_DIR/.cargo" ] && echo present || echo absent)"

PS_DIRECTORY_SDDL="$(rust_const sys-windows/src/service_plan.rs DIRECTORY_SDDL)"
readonly PS_DIRECTORY_SDDL
expect "install.ps1 exists" test -f "$FILE_INSTALL"
expect "install.ps1 first assigns PATH" ps_before "\$env:Path = 'C:\\Windows\\System32;C:\\Windows'" "SetLocation('C:\\Windows\\System32')"
expect "install.ps1 fixes PSModulePath before the location" ps_before "\$env:PSModulePath = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules'" "SetLocation("
expect "install.ps1 sets the location before the first cmdlet" ps_before "SetLocation('C:\\Windows\\System32')" "Set-StrictMode"
expect "install.ps1 strict mode is module-qualified" ps_has 'Microsoft.PowerShell.Core\Set-StrictMode -Version 3.0'
expect "install.ps1 stops on error" ps_has "\$ErrorActionPreference = 'Stop'"
expect "install.ps1 names no unqualified cmdlet" ps_absent '(?<![\\\w-])(Get|Set|New|Remove|Join|Write|Test|Copy|Start|Stop|Where|ForEach|Sort|Select|Out|Invoke|Add|Move|Import|ConvertTo|ConvertFrom|Format|Measure|Compare|Resolve|Split|Rename|Clear|Push|Pop|Read|Wait|Register|Enable|Disable)-(Object|Item|ItemProperty|Content|Path|Service|Process|Acl|FileHash|Host|Output|Error|Verbose|Warning|Debug|Date|Random|Location|Expression|Command|Variable|ChildItem|Sleep|Member|Unique|Alias|Null|String|Json|Csv|Hash|Table|List|Size|WmiObject|CimInstance|LocalUser|Event|EventLog|WinEvent|Job|ScheduledTask|Module|Package)\b'
expect "install.ps1 uses no Invoke-Expression, iex, Start-Process or encoded command" ps_absent '(?i)\b(iex|Invoke-Expression|Start-Process|EncodedCommand)\b'
expect "install.ps1 pipes and redirects nothing to a file" ps_absent '(Out-File|Set-Content|Add-Content|>>|\s>\s)'
expect "install.ps1 sc.exe is an absolute constant" ps_has "\$SC_PATH = 'C:\\Windows\\System32\\sc.exe'"
expect "install.ps1 never runs a bare sc" ps_absent '&\s+sc(\.exe)?\b'
expect "install.ps1 the location call writes nothing" grep -Fxq "\$null = \$ExecutionContext.SessionState.Path.SetLocation('C:\Windows\System32')" "$FILE_INSTALL"
expect "install.ps1 the elevation check is the first statement of the install" test "$(ps_first_statement Invoke-Install)" = '    Assert-Elevated'
expect "install.ps1 the elevation check is the first statement of -Uninstall" test "$(ps_first_statement Invoke-Uninstall)" = '    Assert-Elevated'
expect "install.ps1 checks the elevation first" ps_before "    Assert-Elevated" "    Assert-OwnLocation"
expect "install.ps1 elevation checks the Administrator role" ps_has '.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)'
expect "install.ps1 refuses a non-elevated run by name" ps_has 'not elevated: run from an elevated PowerShell, nothing was changed'
expect "install.ps1 checks the arguments before reading anything" ps_before "    Assert-Argument \$Enrol" "    Read-Stage"
expect "install.ps1 checks its own location before reading the stage" ps_before "    Assert-OwnLocation" "    Read-Stage"
expect "install.ps1 checks the bundle before it installs" ps_before "    Read-Bundle" "    Invoke-AgentInstall"
expect "install.ps1 checks the stage digest" ps_has "if ((Get-HexDigest \$sums) -cne \$StageDigest) {"
expect "install.ps1 checks the bundle digest" ps_has "if (\$manifestDigest -cne \$BundleDigest) {"
expect "install.ps1 hashes the staged copies" ps_has "if ((Get-HexDigest \$copy) -cne \$pair[1]) {"
expect "install.ps1 compares the printed install digest" ps_has "if (\$Matches[2] -cne \$script:Parsed['exe_digest']) {"
expect "install.ps1 refuses a stage with an unlisted file" ps_has "Assert-ExactEntries \$Stage @(\$EXE_NAME, \$SUMS_NAME) 'stage'"
expect "install.ps1 refuses a bundle with an unlisted file" ps_has "Assert-ExactEntries \$Enrol \$names 'enrolment'"
expect "install.ps1 only the keys file is optional, by its presence" ps_after_in_function Read-Bundle 'if (-not (Test-PathTaken ([System.IO.Path]::Combine($Enrol, $KEYS_NAME)))) {' \
    '$names = @($BUNDLE_NAMES -cne $KEYS_NAME)'
expect "install.ps1 the manifest covers the names present" ps_has '    foreach ($name in $names) {'
expect "install.ps1 digests are anchored lowercase hex" ps_has "\$HEX_RE = '\\A[0-9a-f]{64}\\z'"
expect "install.ps1 manifest is the sha256sum text form" ps_has "\$manifest += (Get-HexDigest \$bytes) + '  ' + \$name + \"\`n\""
expect "install.ps1 bundle order is the manifest order of issue-agent.sh" same_text "$(ps_list BUNDLE_NAMES)" "$(sh_list "$ISSUE_AGENT" BUNDLE_FILES)"
expect "install.ps1 keys file name is the one of issue-agent.sh" same_text "$(ps_value KEYS_NAME | tr -d "'")" "$(sh_value "$ISSUE_AGENT" KEYS_NAME)"
expect "install.ps1 command key table equals the one of issue-agent.sh" keys_table_equals "$ISSUE_AGENT"
expect "install.ps1 command key table equals the one of agent-linux install.sh" keys_table_equals "$LINUX_INSTALL"
expect "install.ps1 keys byte allowlist equals the one of issue-agent.sh" keys_bytes_equal "$ISSUE_AGENT"
expect "install.ps1 keys byte allowlist equals the one of agent-linux install.sh" keys_bytes_equal "$LINUX_INSTALL"
expect "install.ps1 keys file is read under its cap" ps_after_in_function Read-Bundle '} elseif ($name -ceq $KEYS_NAME) {' '$cap = $MAX_KEYS_BYTES'
expect "install.ps1 checks the keys bytes against the allowlist before it decodes them" ps_after_in_function Assert-BundleKeys \
    'if ($KEYS_ALLOWED_CHARACTERS.IndexOf([char]$byte) -lt 0) {' '[System.Text.Encoding]::ASCII.GetString($Bytes)'
expect "install.ps1 checks the keys that were hashed, after the digest" ps_after_in_function Read-Bundle 'if ($manifestDigest -cne $BundleDigest) {' 'Assert-BundleKeys $script:Content[$KEYS_NAME]'
expect "install.ps1 public_key line is 64 lowercase hex digits" ps_has "\$KEYS_PUBLIC_KEY_RE = '\\A    public_key: [0-9a-f]{64}\\z'"
expect "install.ps1 not_before line has at most 19 digits" ps_has "\$KEYS_NOT_BEFORE_RE = '\\A    not_before: ([1-9][0-9]{0,18})\\z'"
expect "install.ps1 not_after line has at most 19 digits" ps_has "\$KEYS_NOT_AFTER_RE = '\\A    not_after: ([1-9][0-9]{0,18})\\z'"
expect "install.ps1 checks the public_key line of each key" ps_has '    Assert-KeysLine ($lines[$base + 2] -cmatch $KEYS_PUBLIC_KEY_RE) '
expect "install.ps1 checks the not_before line of each key" ps_has '    Assert-KeysLine ($lines[$base + 3] -cmatch $KEYS_NOT_BEFORE_RE) '
expect "install.ps1 checks the not_after line of each key" ps_has '    Assert-KeysLine ($lines[$base + 4] -cmatch $KEYS_NOT_AFTER_RE) '
expect "install.ps1 remembers each public key it read" ps_after_in_function Assert-BundleKeys 'if ($publicKeys -ccontains $lines[$base + 2]) {' '        $publicKeys += $lines[$base + 2]'
expect "install.ps1 checks the first line of the keys file" ps_has "Assert-KeysLine (\$lines[0] -ceq 'keys:') 0 'keys:'"
expect "install.ps1 checks the id of each key" ps_has '($lines[$base] -ceq "  - id: $id")'
expect "install.ps1 checks the class of each key" ps_has '($lines[$base + 1] -ceq "    class: $($KEY_CLASSES[$index])")'
expect "install.ps1 checks the scope of each key" ps_has '($lines[$base + 5] -ceq "    actions: $($KEY_ACTIONS[$index])")'
expect "install.ps1 refuses a public key named twice" ps_has 'if ($publicKeys -ccontains $lines[$base + 2]) {'
expect "install.ps1 checks the order of the two times" ps_has 'if (-not (Test-NumberBelow $notBefore $notAfter)) {'
expect "install.ps1 compares times as digit strings" ps_has '$First.Length -lt $Second.Length -or ($First.Length -eq $Second.Length -and [string]::CompareOrdinal($First, $Second) -lt 0)'
expect "install.ps1 requires exactly the lines of the table" ps_has 'if ($lineFeeds -ne $KEYS_LINE_COUNT -or $lines[$lineFeeds].Length -ne 0) {'
expect "install.ps1 names a routine-only keys file" ps_has 'holds the routine key only: rerun init.sh on the compose host and reissue the bundle, nothing was changed'
expect "install.ps1 writes keys: [] only without a keys file" ps_after_in_function Build-Rendered 'if (-not $script:Content.ContainsKey($KEYS_NAME)) {' 'keys: []'
expect "install.ps1 places the keys content it checked" ps_has '    New-ProtectedFile $STATE_DIRECTORY $KEYS_NAME $KEYS_NAME'
expect "install.ps1 refuses an unknown argument before it installs or removes" ps_before '    if ($args.Count -ne 0) {' '    if ($Uninstall) {'
expect "install.ps1 the release keys options come after the older ones" test "$(sed -n '6,9p' "$FILE_INSTALL")" = "    [switch]\$Uninstall,
    [string]\$ReleaseKeys = '',
    [string]\$ReleaseKeysDigest = ''
)"
expect "install.ps1 -ReleaseKeys is given when it is bound, empty or not" grep -Fxq "\$RELEASE_KEYS_GIVEN = \$PSBoundParameters.ContainsKey('ReleaseKeys')" "$FILE_INSTALL"
expect "install.ps1 -ReleaseKeysDigest is given when it is bound, empty or not" grep -Fxq "\$RELEASE_KEYS_DIGEST_GIVEN = \$PSBoundParameters.ContainsKey('ReleaseKeysDigest')" "$FILE_INSTALL"
expect "install.ps1 judges the release keys options as pinned" same_text "$(ps_function Assert-ReleaseKeysArguments)" "$EXPECTED_ARGUMENTS"
expect "install.ps1 judges, reads and compares the release keys file as pinned" same_text "$(ps_function Read-ReleaseKeys)" "$EXPECTED_READ"
expect "install.ps1 hands the exe the staging copy only, and reads the installed file back" same_text "$(ps_function Invoke-AgentInstall)" "$EXPECTED_RUN"
expect "install.ps1 runs the steps of the install in the pinned order" same_text "$(ps_function Invoke-Install)" "$EXPECTED_INSTALL"
expect "install.ps1 refuses the release keys in the words of agent-linux install.sh" release_words_are_the_linux_ones
expect "install.ps1 the release keys cap equals the agent's" test "$(ps_value MAX_RELEASE_KEYS_BYTES)" = "$(sed -n 's/^pub const MAX_RELEASE_KEYS_BYTES: u64 = \(.*\);/\1/p' "$REPO_DIR/crates/agent-command/src/release.rs" | tr -d _)"
expect "install.ps1 a capped read stops one byte after the cap" ps_after_in_function Read-Capped 'if ($memory.Length -gt $Cap) {' 'is larger than $Cap bytes, nothing was changed'
expect "install.ps1 the installed release keys path is the agent's" test "$(ps_value RELEASE_KEYS_PATH)" = "'C:\\ProgramData\\Ostyr\\state\\$(rust_const agent-windows/src/update_stage.rs RELEASE_KEYS_FILE)'"
expect "install.ps1 the release keys flag is the exe's" test "$(rust_const agent-windows/src/serve.rs RELEASE_KEYS_FLAG)" = --release-keys
expect "install.ps1 the second line is the one the exe prints" grep -Fq "writeln!(out, \"$(ps_value RELEASE_KEYS_LINE | tr -d "'")\")" "$REPO_DIR/crates/agent-windows/src/install.rs"
expect "install.ps1 the staging copy of the release keys has a fixed name" grep -Fxq "\$RELEASE_KEYS_COPY_NAME = 'release-keys.yaml'" "$FILE_INSTALL"
expect "install.ps1 the release keys copy is written before the copies are hashed" ps_after_in_function Copy-StageToProtectedDirectory \
    '        New-ProtectedFile $path $RELEASE_KEYS_COPY_NAME $RELEASE_KEYS_COPY_NAME' '    foreach ($pair in $pairs) {'
expect "install.ps1 the release keys copy is hashed against the digest given" ps_after_in_function Copy-StageToProtectedDirectory \
    '        $pairs += , @($RELEASE_KEYS_COPY_NAME, $ReleaseKeysDigest)' '    foreach ($pair in $pairs) {'
expect "install.ps1 the copies are forgotten only once they are hashed" ps_after_in_function Copy-StageToProtectedDirectory 'if ((Get-HexDigest $copy) -cne $pair[1]) {' '    $script:Placed.Clear()'
expect "install.ps1 the staging directory is removed on every way out" test "$(ps_function Remove-Leftovers | tail -n 4)" = "    if (\$script:StagingDirectory -cne '' -and [System.IO.Directory]::Exists(\$script:StagingDirectory)) {
        [System.IO.Directory]::Delete(\$script:StagingDirectory, \$true)
    }
}"
expect "install.ps1 the install counts as finished in one place" test "$(grep -c '\$script:Success = \$true' "$FILE_INSTALL")" -eq 1
expect "install.ps1 the install counts as finished once the service runs" ps_after_in_function Start-AgentService 'did not reach Running' '    $script:Success = $true'
expect "install.ps1 the install counts as finished before the line that says so" ps_after_in_function Start-AgentService '    $script:Success = $true' '    Write-Line "service $SERVICE_NAME is running"'
expect "install.ps1 names no value of an unknown argument" test "$(grep -c '\$args' "$FILE_INSTALL")" -eq 1
expect "install.ps1 calls sc.exe with start, stop and delete only" service_control_words_are_known
expect "install.ps1 never writes the recovery actions or the configuration of the service" ps_absent "(?i)\bfailure(flag)?\b|'config'|sc\.exe config"
expect "install.ps1 wevtutil.exe is an absolute constant" ps_has "\$WEVTUTIL_PATH = 'C:\\Windows\\System32\\wevtutil.exe'"
expect "install.ps1 calls wevtutil.exe with gl and sl /ms: only" event_log_calls_are_known
expect "install.ps1 the log is the channel the agent reads" grep -Fxq "\$DEFENDER_LOG = '$(sed -n 's/^ *name: "\(.*Defender.*\)",$/\1/p' "$REPO_DIR/crates/agent-windows/src/model.rs")'" "$FILE_INSTALL"
expect "install.ps1 the log target is 64 MiB" grep -Fxq '$DEFENDER_LOG_BYTES = 67108864' "$FILE_INSTALL"
expect "install.ps1 the log step comes last, after a finished install only" log_step_is_last
expect "install.ps1 the log step has one call" test "$(grep -c 'Set-DefenderLogSize' "$FILE_INSTALL")" -eq 2
expect "install.ps1 neither the install nor -Uninstall touches the log size" no_log_step_in Invoke-Install Invoke-Uninstall
expect "install.ps1 takes exactly one size of at most 19 digits" ps_has "\$LOG_SIZE_RE = '<maxSize>([0-9]{1,19})</maxSize>'"
expect "install.ps1 refuses an answer without exactly one size" ps_after_in_function Read-DefenderLogSize 'if ($sizes.Count -ne 1) {' '[decimal]$sizes[0].Groups[1].Value'
expect "install.ps1 never lowers the log size" ps_after_in_function Set-DefenderLogSize '        if ($size -lt $DEFENDER_LOG_BYTES) {' "'wevtutil.exe sl'"
expect "install.ps1 reads the log size back after the write" ps_after_in_function Set-DefenderLogSize "'wevtutil.exe sl'" '$readBack = Read-DefenderLogSize'
expect "install.ps1 judges the log size it read back" ps_after_in_function Set-DefenderLogSize '$readBack = Read-DefenderLogSize' 'if ($readBack -lt $DEFENDER_LOG_BYTES) {'
expect "install.ps1 prints the log size it read back" ps_after_in_function Set-DefenderLogSize '$size = $readBack' 'Write-Line "defender event log size is $size bytes ($outcome)"'
expect "install.ps1 a log size that cannot be raised never fails the install" log_refusals_are_caught
expect "install.ps1 the log step neither ends the script nor throws" test "$(ps_function Set-DefenderLogSize | grep -ciwE 'exit|throw|return')" -eq 0
expect "install.ps1 enrol.yaml is read capped at 1024 bytes" ps_has '$MAX_ENROL_BYTES = 1024'
expect "install.ps1 tenant grammar has no dot" ps_has "\$NAME_RE = '\\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\\z'"
expect "install.ps1 refuses the reserved tenants" ps_has "@('all', 'platform') -cnotcontains \$Value.ToLowerInvariant()"
expect "install.ps1 created files carry the const descriptor" ps_has "\$FILE_SDDL = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'"
expect "install.ps1 directory descriptor equals sys-windows DIRECTORY_SDDL" ps_has "\$DIRECTORY_SDDL = '$PS_DIRECTORY_SDDL'"
expect "install.ps1 file is created with CreateNew and the descriptor" ps_has '[System.IO.FileMode]::CreateNew, $rights, [System.IO.FileShare]::None, $CHUNK_BYTES,'
expect "install.ps1 refuses a taken name, a dangling link included, before creating a file" ps_after_in_function New-ProtectedFile 'if (Test-PathTaken $path) {' '[System.IO.FileStream]::new('
expect "install.ps1 tests a taken name by attributes, which do not follow a link" ps_has '$null = [System.IO.File]::GetAttributes($Path)'
expect "install.ps1 reads the descriptor back from the empty handle before the write" ps_after_in_function New-ProtectedFile 'if ($handleSddl -cne $FILE_READBACK) {' '$stream.Write('
expect "install.ps1 the handle read-back comes from the open stream" ps_has '$handleSddl = $stream.GetAccessControl().GetSecurityDescriptorSddlForm('
expect "install.ps1 reads the descriptor back by path after the write" ps_after_in_function New-ProtectedFile '$stream.Write(' 'if ((Get-Readback $path $false) -cne $FILE_READBACK) {'
expect "install.ps1 refuses a reparse point after the write" ps_after_in_function New-ProtectedFile 'if ((Get-Readback $path $false) -cne $FILE_READBACK) {' '[System.IO.FileAttributes]::ReparsePoint'
expect "install.ps1 checks the state directory before writing" ps_before "    Assert-ProtectedDirectory \$STATE_DIRECTORY 'state'" "    New-ProtectedFile \$STATE_DIRECTORY 'agent.key' 'agent.key'"
expect "install.ps1 directory read-back is exact" ps_has "if ((Get-Readback \$Path \$true) -cne \$DIRECTORY_READBACK) {"
expect "install.ps1 the key is written only through a stream" ps_has '$stream.Write($script:Content[$ContentKey], 0, $script:Content[$ContentKey].Length)'
expect "install.ps1 key bytes never reach a cmdlet" ps_absent '(?i)(ReadAllBytes|ReadAllText|Get-Content|Set-Content|ConvertTo-SecureString|Write-Host|Write-Output)'
expect "install.ps1 removes placed files and the staging copy in a finally" ps_has '    Remove-Leftovers'
expect "install.ps1 failure removes the placed files" ps_has '    if (-not $script:Success) {'
expect "install.ps1 caps the service start poll" ps_has '$attempt -lt $START_ATTEMPTS'
expect "install.ps1 has one native call site" test "$(grep -c '^    \$output = @(& ' "$FILE_INSTALL")" -eq 1
expect "install.ps1 checks the exit code of that call" ps_has '    if ($LASTEXITCODE -ne 0) {'
expect "install.ps1 checks the exit code right after the call" ps_before '$output = @(& $Program @Arguments)' 'if ($LASTEXITCODE -ne 0) {'
expect "install.ps1 service state comes from the enum, not sc text" ps_has '$state = [string]$found[0].Status'
expect "install.ps1 reads the service through Get-Service" ps_has 'Microsoft.PowerShell.Management\Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue'
expect "install.ps1 never reads localised sc query text" ps_absent "(?i)'query'|sc\.exe query|\bqc\b"
expect "install.ps1 the own write mask names every write right" grep -Fxq \
    '$OWN_WRITE_MASK = 0x10000000 -bor 0x40000000 -bor 0x80000 -bor 0x40000 -bor 0x10000 -bor 0x100 -bor 0x40 -bor 0x10 -bor 0x4 -bor 0x2' "$FILE_INSTALL"
expect "install.ps1 the ancestor write mask names every write right" grep -Fxq \
    '$ANCESTOR_WRITE_MASK = 0x10000000 -bor 0x80000 -bor 0x40000 -bor 0x10000 -bor 0x40' "$FILE_INSTALL"
expect "install.ps1 the ancestor walk of a root climbs to the drive root" function_holds_line Assert-RootAncestors \
    '        $ancestor = [System.IO.Path]::GetDirectoryName($ancestor)'
expect "install.ps1 the ancestor walk of the script climbs to the drive root" function_holds_line Assert-OwnLocation \
    '        $ancestor = [System.IO.Path]::GetDirectoryName($ancestor)'
expect "install.ps1 refuses a script location writable by others" ps_has 'grants write access to a principal outside SYSTEM and Administrators'
expect "install.ps1 service name equals the agent's" grep -Fq "pub const SERVICE_NAME: &str = \"OstyrAgent\";" "$REPO_DIR/crates/agent-windows/src/service.rs"
expect "install.ps1 state directory equals the agent's" test "$(rust_const agent-windows/src/install.rs STATE_DIRECTORY | sed 's/\\\\/\\/g')" = 'C:\ProgramData\Ostyr\state'
expect "install.ps1 uses that state directory" ps_has "\$STATE_DIRECTORY = 'C:\\ProgramData\\Ostyr\\state'"
expect "install.ps1 uses the agent's spool file" ps_has "\$SPOOL_FILE = 'C:\\ProgramData\\Ostyr\\spool\\spool'"
expect "install.ps1 uses the agent's program path" ps_has "\$PROGRAM_PATH = 'C:\\Program Files\\Ostyr\\ostyr-agent-windows.exe'"
expect "install.ps1 never writes a double-quoted YAML value" ps_absent ': `"'
expect "install.ps1 exe cap equals sys-windows" ps_has '$MAX_EXECUTABLE_BYTES = 67108864'
expect "install.ps1 staging directory is created with a descriptor" ps_has '[System.IO.Directory]::CreateDirectory($path, $security)'
expect "install.ps1 staging directory is read back before use" ps_has "Assert-ProtectedDirectory \$path 'staging'"
expect "install.ps1 the stage and the bundle may not be reparse points" ps_has "the \$Name directory is a reparse point, nothing was changed"
expect "install.ps1 paths must be in normal form" ps_has '[System.IO.Path]::GetFullPath($Stage) -cne $Stage'

PS_STOP_MILLIS="$(sed -n 's/^pub const MAX_STOP_PENDING_MILLIS: u64 = \([0-9_]*\);/\1/p' "$REPO_DIR/crates/agent-windows/src/service.rs" | tr -d _)"
PS_STOP_ATTEMPTS="$(sed -n 's/^\$STOP_ATTEMPTS = \([0-9]*\)$/\1/p' "$FILE_INSTALL")"
PS_STOP_DELAY="$(sed -n 's/^\$STOP_DELAY_MILLIS = \([0-9]*\)$/\1/p' "$FILE_INSTALL")"
readonly PS_STOP_MILLIS PS_STOP_ATTEMPTS PS_STOP_DELAY
stop_poll_covers_pending() {
    [[ "$PS_STOP_MILLIS" =~ ^[0-9]+$ && "$PS_STOP_ATTEMPTS" =~ ^[0-9]+$ && "$PS_STOP_DELAY" =~ ^[0-9]+$ ]] &&
        [ $((PS_STOP_ATTEMPTS * PS_STOP_DELAY)) -ge "$PS_STOP_MILLIS" ]
}
expect "install.ps1 the stop poll covers MAX_STOP_PENDING_MILLIS of the agent" stop_poll_covers_pending
expect "install.ps1 the stop poll is capped" ps_has 'while ($state -cne '"''"' -and $state -cne '"'Stopped'"' -and $attempt -lt $STOP_ATTEMPTS) {'
expect "install.ps1 has an -Uninstall switch" ps_has '[switch]$Uninstall'
expect "install.ps1 dispatches -Uninstall" ps_has '        Invoke-Uninstall'
expect "install.ps1 -Uninstall checks the elevation first" ps_after_in_function Invoke-Uninstall 'Assert-Elevated' 'Assert-OwnLocation'
expect "install.ps1 -Uninstall takes no other argument" ps_has "-Uninstall takes no other argument, nothing was changed"
expect "install.ps1 -Uninstall refuses the options of the install, an empty release keys option included" ps_has \
    "if (\$Stage -cne '' -or \$Enrol -cne '' -or \$BundleDigest -cne '' -or \$StageDigest -cne '' -or \$RELEASE_KEYS_GIVEN -or \$RELEASE_KEYS_DIGEST_GIVEN) {"
expect "install.ps1 -Uninstall checks both trees before it stops the service" ps_after_in_function Invoke-Uninstall "Assert-TrustedTree \$DATA_DIRECTORY 'data directory'" 'Stop-AgentService'
expect "install.ps1 -Uninstall checks the program tree before any removal" ps_after_in_function Invoke-Uninstall "Assert-TrustedTree \$PROGRAM_DIRECTORY 'program directory'" 'Remove-Tree'
expect "install.ps1 -Uninstall stops the service before it deletes it" ps_after_in_function Invoke-Uninstall 'Stop-AgentService' 'Remove-AgentService'
expect "install.ps1 -Uninstall deletes the service before it removes the trees" ps_after_in_function Invoke-Uninstall 'Remove-AgentService' 'Remove-Tree $PROGRAM_DIRECTORY'
expect "install.ps1 -Uninstall reads everything back" ps_after_in_function Invoke-Uninstall 'Remove-Tree $DATA_DIRECTORY' 'still present after the removal'
expect "install.ps1 the tree walk tests attributes, which do not follow a link" ps_after_in_function Assert-TrustedEntries 'GetFileSystemEntries($directory)' '[System.IO.File]::GetAttributes($entry)'
expect "install.ps1 each directory is judged before its entries are listed" ps_after_in_function Assert-TrustedEntries 'Test-TrustedDirectory $directory' 'GetFileSystemEntries($directory)'
expect "install.ps1 each directory is refused when it is a reparse point before it is judged" ps_after_in_function Assert-TrustedEntries '[System.IO.FileAttributes]::ReparsePoint) -ne 0) {' 'Test-TrustedDirectory $directory'
expect "install.ps1 a directory is trusted only with the installer's descriptor or the inherited one" ps_has '$trusted = $text -ceq $DIRECTORY_READBACK -or $text -ceq $INHERITED_READBACK_SYSTEM -or $text -ceq $INHERITED_READBACK_ADMINISTRATORS'
expect "install.ps1 the inherited descriptors are the measured ones" ps_has "\$INHERITED_READBACK_SYSTEM = 'O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)'"
expect "install.ps1 the installer's directory descriptor is the read-back text" ps_has "\$DIRECTORY_READBACK = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'"
expect "install.ps1 the ancestors of a root are judged before the root is recorded" ps_after_in_function Assert-TrustedTree 'Assert-RootAncestors $Root $Name' 'Test-PathTaken $Root'
expect "install.ps1 every ancestor of a root is no reparse point and trusted-writable only" ps_after_in_function Assert-RootAncestors 'Assert-NotReparsePoint $ancestor' 'Assert-WritableByTrustedOnly $ancestor $true $ANCESTOR_WRITE_MASK'
expect "install.ps1 removes a tree only when the walk found it present" ps_after_in_function Remove-Tree 'if ($WasPresent) {' '[System.IO.Directory]::Delete($Root, $true)'
expect "install.ps1 refuses a root that appeared after the walk" ps_after_in_function Remove-Tree 'elseif (Test-PathTaken $Root) {' 'appeared after it was checked'
expect "install.ps1 -Uninstall passes what the walk found to the removal" ps_has 'Remove-Tree $DATA_DIRECTORY '"'data directory'"' $dataPresent $dataRecovery'
expect "install.ps1 a walked name never reaches a refusal line" ps_absent 'Stop-Install [^\n]*\$(directory|entry)\b'
expect "install.ps1 the recovery line is the fixed rename of the program directory" ps_has "\$PROGRAM_RECOVERY = \"Microsoft.PowerShell.Management\\Rename-Item -LiteralPath 'C:\\Program Files\\Ostyr' -NewName 'Ostyr.leftover'\""
expect "install.ps1 the recovery line is the fixed rename of the data directory" ps_has "\$DATA_RECOVERY = \"Microsoft.PowerShell.Management\\Rename-Item -LiteralPath 'C:\\ProgramData\\Ostyr' -NewName 'Ostyr.leftover'\""
expect "install.ps1 the recovery never changes an access list" ps_absent '(?i)takeown|icacls|SetAccessControl|Set-Acl'
expect "install.ps1 the rerun refusal names the recovery" ps_has 'moved aside by hand, program directory: $programRecovery; data directory: $dataRecovery;'
expect "install.ps1 the walk refusal names the recovery" ps_has 'nothing was removed; $Recovery; then run install.ps1 -Uninstall again'
expect "install.ps1 the second recovery names are the fixed Ostyr.leftover2 renames" ps_has "\$DATA_RECOVERY_SECOND = \"Microsoft.PowerShell.Management\\Rename-Item -LiteralPath 'C:\\ProgramData\\Ostyr' -NewName 'Ostyr.leftover2'\""
expect "install.ps1 the recovery choice tests the first name, then the second, and else offers no rename" ps_after_in_function Get-RecoveryChoice 'if (-not (Test-PathTaken $FirstPath)) {' '} elseif (-not (Test-PathTaken $SecondPath)) {'
expect "install.ps1 the recovery says the renamed tree is never deleted recursively by an administrator" ps_has 'an administrator must never delete it recursively'
expect "install.ps1 the recovery offers no rename when both names exist" ps_has 'both Ostyr.leftover and Ostyr.leftover2 already exist beside the tree, so no rename is offered'
expect "install.ps1 a directory is judged on the owner and the access list read back whole" ps_has '        $text = Get-Readback $Path $true'
expect "install.ps1 the read-back text is never rewritten before the compare" ps_absent '(?i)-c?replace'
expect "install.ps1 an entry that is a reparse point is refused" ps_has 'if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {'
expect "install.ps1 an entry that is a reparse point is refused with the recovery" ps_has 'Stop-Install "an entry of the $Name is a reparse point, $recoveryText"'
expect "install.ps1 a root that is not a directory is refused" ps_has 'if (([System.IO.File]::GetAttributes($Root) -band [System.IO.FileAttributes]::Directory) -eq 0) {'
expect "install.ps1 a root that is not a directory is refused with the recovery" ps_has 'Stop-Install "the $Name is not a directory, $recoveryText"'
expect "install.ps1 a walk that cannot be read to the end is refused" ps_has 'Stop-Install "the $Name could not be read to the end, $recoveryText"'
expect "install.ps1 the walk refusal for a read failure is the catch of the walk" ps_after_in_function Assert-TrustedTree 'Assert-TrustedEntries $Root $Name $Recovery' 'could not be read to the end'
expect "install.ps1 the tree walk is bounded" ps_has 'if ($seen -gt $MAX_TREE_ENTRIES) {'
expect "install.ps1 removes a tree with the .NET call, never Remove-Item" ps_has '[System.IO.Directory]::Delete($Root, $true)'
expect "install.ps1 never uses Remove-Item or a recursive provider call" ps_absent '(?i)Remove-Item|Get-ChildItem|-Recurse'
expect "install.ps1 refuses a rerun before it reads anything" ps_before '    Assert-NotInstalled' '    Read-Stage'
expect "install.ps1 refuses a rerun after the location check" ps_before '    Assert-OwnLocation' '    Assert-NotInstalled'
expect "install.ps1 the rerun check covers the service" ps_after_in_function Assert-NotInstalled 'Get-ServiceState' 'Stop-Install'
expect "install.ps1 the rerun check covers the program directory" ps_after_in_function Assert-NotInstalled 'Test-PathTaken $PROGRAM_DIRECTORY' 'Stop-Install'
expect "install.ps1 the rerun check covers the data directory" ps_after_in_function Assert-NotInstalled 'Test-PathTaken $DATA_DIRECTORY' 'Stop-Install'
expect "install.ps1 refuses a reparse point in its own location, file included" ps_after_in_function Assert-OwnLocation "Assert-NotReparsePoint \$PSCommandPath 'the script file'" 'Assert-WritableByTrustedOnly $PSCommandPath'
expect "install.ps1 refuses a reparse point at every ancestor" ps_after_in_function Assert-OwnLocation "Assert-NotReparsePoint \$ancestor 'an ancestor of the script directory'" 'Assert-WritableByTrustedOnly $ancestor'
expect "install.ps1 refuses a reparse point in the script directory" ps_has "Assert-NotReparsePoint \$directory 'the script directory'"
expect "install.ps1 program directory equals the agent's" grep -Fq 'pub const PROGRAM_DIRECTORY: &str = "C:\\Program Files\\Ostyr";' "$REPO_DIR/crates/agent-windows/src/install.rs"
expect "install.ps1 uses that program directory" ps_has "\$PROGRAM_DIRECTORY = 'C:\\Program Files\\Ostyr'"
expect "install.ps1 data directory equals the agent's" ps_has "\$DATA_DIRECTORY = 'C:\\ProgramData\\Ostyr'"

check_built() {
    local stage="$1"
    local digest="$2"
    [ "$(stat -c %a "$stage")" = 700 ] && [ "$(ls -A "$stage" | sort | tr '\n' ' ')" = 'SHA256SUMS ostyr-agent-windows.exe ' ] &&
        [ "$(head -c 2 "$stage/ostyr-agent-windows.exe")" = MZ ] && [ "$(wc -l <"$stage/SHA256SUMS")" -eq 1 ] &&
        (cd "$stage" && sha256sum --strict -c SHA256SUMS >/dev/null) &&
        [[ "$digest" =~ ^[0-9a-f]{64}$ ]] && [ "$(sha256sum <"$stage/SHA256SUMS" | cut -d' ' -f1)" = "$digest" ]
}
if [ "${1:-}" = --built ]; then
    expect "built stage: mode 0700, exe and SHA256SUMS only, MZ, one line, strict digest, printed digest" check_built "${2:?stage}" "$(cat "${3:?digest file}")"
fi

if [ "$failures" -ne 0 ]; then
    echo "static-test: $failures check(s) failed" >&2
    exit 1
fi
echo "static-test: all checks passed"
