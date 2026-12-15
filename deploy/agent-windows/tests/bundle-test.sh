#!/bin/bash -p
# Usage: deploy/agent-windows/tests/bundle-test.sh <lab id> <built stage> <digest file>      (by hand, as root on the build host; not part of the gate)
# <built stage> and <digest file> are the output of build.sh (the stage and a file holding its printed digest): the W14A3 checks install the real agent.
# Behaviour checks of install.ps1 (W14A2) on the ws VM of a windows-single lab (lab/up.sh <id> with LAB_PROFILE=windows-single): a PowerShell parse check,
# then one run per refusal, each of which must exit 1 with its named line and leave nothing installed (no Program Files directory, no data directory, no
# service, no staging copy). The stage holds a fake executable, so a run that wrongly goes past a check fails at the exe run instead of installing.
# The W14A3 checks run the real lifecycle on the VM (install, rerun, -Uninstall, taken names, links and junctions in the trees, a standard user's
# leftover directory) and leave the VM as they found it. FILE_INSTALL points the checks at a mutated copy of install.ps1, which must fail named checks.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.ps1}"
readonly LAB_ID="${1:?usage: bundle-test.sh <lab id> <built stage> <digest file>}"
readonly REAL_STAGE="${2:?usage: bundle-test.sh <lab id> <built stage> <digest file>}"
REAL_DIGEST="$(cat "${3:?usage: bundle-test.sh <lab id> <built stage> <digest file>}")"
readonly REAL_DIGEST
readonly LAB_DIR="$REPO_DIR/lab/state/$LAB_ID"
readonly REMOTE_ROOT='C:\ostyr-install'
readonly REMOTE_TEST="$REMOTE_ROOT\\bt$$"
readonly REMOTE_UNSAFE='C:\Windows\Temp\ostyr-bt'"$$"
readonly REMOTE_TARGET='C:\Windows\Temp\ostyr-target'"$$"
readonly POWERSHELL_EXE='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass'
readonly ZERO_DIGEST=0000000000000000000000000000000000000000000000000000000000000000
failures=0

expect() {
    local description="$1"
    shift
    if [ -n "${ONLY:-}" ] && [[ "$description" != *$ONLY* ]]; then return 0; fi
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

[ "$(id -u)" -eq 0 ] || { echo "bundle-test.sh needs root" >&2; exit 1; }
[ -f "$LAB_DIR/vms.txt" ] || { echo "bundle-test.sh: no lab $LAB_ID (missing $LAB_DIR/vms.txt)" >&2; exit 1; }
read -r _ WS_USER WS_ADDRESS < <(awk '$1 == "ws"' "$LAB_DIR/vms.txt")
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-windows-bundle.XXXXXX")"
readonly HARNESS
SSH_OPTIONS=(-i "$LAB_DIR/id_ed25519" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
readonly SSH_OPTIONS

vm() {
    { ssh -n "${SSH_OPTIONS[@]}" "$WS_USER@$WS_ADDRESS" "$1" || true; } | tr -d '\r'
}

cleanup_remote() {
    vm "if (Test-Path '$REMOTE_TEST\\install.ps1') { & '$POWERSHELL_EXE' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$REMOTE_TEST\\install.ps1' -Uninstall | Out-Null }; \
Remove-Item -Recurse -Force '$REMOTE_TEST', '$REMOTE_UNSAFE', '$REMOTE_TARGET', 'C:\\victim', 'C:\\ProgramData\\Ostyr.leftover', 'C:\\ProgramData\\Ostyr.moved', 'C:\\ProgramData\\Ostyr.leftover2', 'C:\\Program Files\\Ostyr.leftover' -ErrorAction SilentlyContinue; \
Unregister-ScheduledTask -TaskName ostyrbt -Confirm:\$false -ErrorAction SilentlyContinue; Remove-LocalUser -Name ostyrtest -ErrorAction SilentlyContinue" >/dev/null 2>&1 || true
}
trap 'cleanup_remote; rm -rf "$HARNESS"' EXIT

sums_digest() {
    sha256sum <"$1/SHA256SUMS" | cut -d' ' -f1
}

bundle_digest() {
    (cd "$1" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml) | sha256sum | cut -d' ' -f1
}

make_stage() {
    local name="$1"
    mkdir -p "$HARNESS/tree/stages/$name"
    head -c 1000 /dev/zero >"$HARNESS/tree/stages/$name/ostyr-agent-windows.exe"
    printf 'MZ' | dd of="$HARNESS/tree/stages/$name/ostyr-agent-windows.exe" conv=notrunc 2>/dev/null
    (cd "$HARNESS/tree/stages/$name" && sha256sum ostyr-agent-windows.exe >SHA256SUMS)
}

make_bundle() {
    local name="$1"
    mkdir -p "$HARNESS/tree/bundles/$name"
    printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' >"$HARNESS/tree/bundles/$name/agent.crt"
    printf -- '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n' >"$HARNESS/tree/bundles/$name/agent.key"
    printf -- '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n' >"$HARNESS/tree/bundles/$name/platform-ca.pem"
    printf 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: host1\n' >"$HARNESS/tree/bundles/$name/enrol.yaml"
}

make_enrol_bundle() {
    make_bundle "$1"
    printf "$2" >"$HARNESS/tree/bundles/$1/enrol.yaml"
}

make_stage good
make_stage extra
printf 'x' >"$HARNESS/tree/stages/extra/note.txt"
make_stage tampered
printf 'Z' | dd of="$HARNESS/tree/stages/tampered/ostyr-agent-windows.exe" bs=1 seek=500 conv=notrunc 2>/dev/null
make_stage twolines
printf '%s  second.exe\n' "$ZERO_DIGEST" >>"$HARNESS/tree/stages/twolines/SHA256SUMS"
make_stage notpe
printf 'XX' | dd of="$HARNESS/tree/stages/notpe/ostyr-agent-windows.exe" conv=notrunc 2>/dev/null
(cd "$HARNESS/tree/stages/notpe" && sha256sum ostyr-agent-windows.exe >SHA256SUMS)
make_bundle good
make_bundle extra
printf 'x' >"$HARNESS/tree/bundles/extra/note.txt"
make_bundle missing
rm "$HARNESS/tree/bundles/missing/agent.crt"
make_enrol_bundle port 'server: 10.20.30.40:70000\nserver_name: gateway\ntenant: acme\nagent_id: host1\n'
make_enrol_bundle zero_host 'server: 0.0.0.0:7443\nserver_name: gateway\ntenant: acme\nagent_id: host1\n'
make_enrol_bundle name_server 'server: gateway.example:7443\nserver_name: gateway\ntenant: acme\nagent_id: host1\n'
make_enrol_bundle numeric_name 'server: 10.20.30.40:7443\nserver_name: 1.2.3\ntenant: acme\nagent_id: host1\n'
make_enrol_bundle dotted_tenant 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: pc02.corp\nagent_id: host1\n'
make_enrol_bundle reserved_tenant 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: ALL\nagent_id: host1\n'
make_enrol_bundle dash_tenant 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: -x\nagent_id: host1\n'
make_enrol_bundle dotted_agent 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: pc02.corp\n'
make_enrol_bundle five_lines 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: host1\nextra: 1\n'
make_enrol_bundle no_final_lf 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: host1'
make_enrol_bundle crlf 'server: 10.20.30.40:7443\r\nserver_name: gateway\r\ntenant: acme\r\nagent_id: host1\r\n'
make_enrol_bundle non_ascii 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acm\303\251\nagent_id: host1\n'
make_enrol_bundle tab 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\tx\nagent_id: host1\n'
make_enrol_bundle swapped 'server_name: gateway\nserver: 10.20.30.40:7443\ntenant: acme\nagent_id: host1\n'
make_enrol_bundle oversize "server: 10.20.30.40:7443\\nserver_name: gateway\\ntenant: acme\\nagent_id: host1\\n$(head -c 1100 /dev/zero | tr '\0' '#')\\n"
cp -r "$REAL_STAGE" "$HARNESS/tree/stages/real"
cp "$FILE_INSTALL" "$HARNESS/tree/install.ps1"

vm "Remove-Item -Recurse -Force '$REMOTE_TEST' -ErrorAction SilentlyContinue" >/dev/null
scp -q -r "${SSH_OPTIONS[@]}" "$HARNESS/tree" "$WS_USER@$WS_ADDRESS:${REMOTE_TEST//\\//}"

GOOD_STAGE_DIGEST="$(sums_digest "$HARNESS/tree/stages/good")"
GOOD_BUNDLE_DIGEST="$(bundle_digest "$HARNESS/tree/bundles/good")"
readonly GOOD_STAGE_DIGEST GOOD_BUNDLE_DIGEST

run_script() {
    local script="$1"
    shift
    vm "$POWERSHELL -File $script $*; \"exit=\$LASTEXITCODE\"" >"$HARNESS/last.out" 2>&1 || true
}

nothing_installed() {
    local answer
    answer="$(vm "@((Test-Path 'C:\\Program Files\\Ostyr'), (Test-Path 'C:\\ProgramData\\Ostyr'), [bool](Get-Service OstyrAgent -ErrorAction SilentlyContinue), \
[bool](Get-ChildItem '$REMOTE_TEST' -Force -Filter '.ostyr-install-*' -ErrorAction SilentlyContinue)) -join ','")"
    [ "$answer" = False,False,False,False ]
}

refuses() {
    local fragment="$1"
    shift
    run_script "$REMOTE_TEST\\install.ps1" "$@"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq -- "$fragment" "$HARNESS/last.out" && nothing_installed
}

arguments() {
    local stage="$1" bundle="$2" stage_digest="$3" bundle_digest="$4"
    printf "%s" "-Stage '$REMOTE_TEST\\stages\\$stage' -Enrol '$REMOTE_TEST\\bundles\\$bundle' -StageDigest '$stage_digest' -BundleDigest '$bundle_digest'"
}

enrol_case() {
    local name="$1" fragment="$2"
    refuses "$fragment" "$(arguments good "$name" "$GOOD_STAGE_DIGEST" "$(bundle_digest "$HARNESS/tree/bundles/$name")")"
}

parse_clean() {
    [ "$(vm "\$errors = \$null; [System.Management.Automation.Language.Parser]::ParseFile('$REMOTE_TEST\\install.ps1', [ref]\$null, [ref]\$errors) | Out-Null; \
@(\$errors).Count")" = 0 ]
}

standard_user_refused() {
    vm "New-Item -ItemType Directory '$REMOTE_UNSAFE' -Force | Out-Null; Copy-Item '$REMOTE_TEST\\install.ps1' '$REMOTE_UNSAFE\\install.ps1'" >/dev/null
    vm "\$secret = 'Ostyr-' + [guid]::NewGuid().ToString('N') + '-Aa1x'; \$sec = ConvertTo-SecureString \$secret -AsPlainText -Force; \
New-LocalUser -Name ostyrtest -Password \$sec -AccountNeverExpires | Out-Null; Add-LocalGroupMember -SID S-1-5-32-559 -Member ostyrtest; \
icacls.exe '$REMOTE_UNSAFE' /grant 'ostyrtest:(OI)(CI)M' | Out-Null; \
schtasks.exe /create /tn ostyrbt /sc once /st 23:59 /ru ostyrtest /rp \$secret /rl LIMITED /tr \"cmd.exe /c $POWERSHELL -File $REMOTE_UNSAFE\\install.ps1 > $REMOTE_UNSAFE\\out.txt 2>&1\" /f | Out-Null; \
schtasks.exe /run /tn ostyrbt | Out-Null; \
for (\$i = 0; \$i -lt 60 -and -not ((Test-Path '$REMOTE_UNSAFE\\out.txt') -and (Get-Item '$REMOTE_UNSAFE\\out.txt').Length -gt 0); \$i++) { Start-Sleep 1 }; \
Get-Content '$REMOTE_UNSAFE\\out.txt'; schtasks.exe /delete /tn ostyrbt /f | Out-Null; Remove-LocalUser -Name ostyrtest" >"$HARNESS/last.out" 2>&1 || true
    grep -Fq 'not elevated' "$HARNESS/last.out" && nothing_installed
}

unsafe_location_refused() {
    vm "New-Item -ItemType Directory '$REMOTE_UNSAFE' -Force | Out-Null; Copy-Item '$REMOTE_TEST\\install.ps1' '$REMOTE_UNSAFE\\install.ps1'" >/dev/null
    run_script "$REMOTE_UNSAFE\\install.ps1" "$(arguments good good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'grants write access to a principal outside SYSTEM and Administrators' "$HARNESS/last.out" && nothing_installed
}

writable_script_refused() {
    vm "icacls.exe '$REMOTE_TEST\\install.ps1' /grant '*S-1-5-32-545:(W)' | Out-Null" >/dev/null
    run_script "$REMOTE_TEST\\install.ps1" "$(arguments good good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
    vm "icacls.exe '$REMOTE_TEST\\install.ps1' /remove:g '*S-1-5-32-545' | Out-Null" >/dev/null
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the script file grants write access' "$HARNESS/last.out" && nothing_installed
}

junction_refused() {
    vm "cmd.exe /c mklink /J '$REMOTE_TEST\\bundles\\junction' '$REMOTE_TEST\\bundles\\good' | Out-Null" >/dev/null
    refuses 'the enrolment directory is a reparse point' "$(arguments good junction "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
}

linked_key_refused() {
    vm "Copy-Item -Recurse '$REMOTE_TEST\\bundles\\good' '$REMOTE_TEST\\bundles\\linkkey'; Remove-Item '$REMOTE_TEST\\bundles\\linkkey\\agent.key'; \
cmd.exe /c mklink '$REMOTE_TEST\\bundles\\linkkey\\agent.key' '$REMOTE_TEST\\bundles\\good\\agent.key' | Out-Null" >/dev/null
    refuses 'an input file is a reparse point' "$(arguments good linkkey "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
}

stage_junction_refused() {
    vm "cmd.exe /c mklink /J '$REMOTE_TEST\\stages\\junction' '$REMOTE_TEST\\stages\\good' | Out-Null" >/dev/null
    refuses 'the stage directory is a reparse point' "$(arguments junction good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
}

expect "install.ps1 parses without error under PowerShell 5.1" parse_clean
expect "a standard user is refused as not elevated, nothing installed" standard_user_refused
expect "an install.ps1 in a directory users can write is refused" unsafe_location_refused
expect "an install.ps1 file users can write is refused" writable_script_refused
expect "a valid stage and bundle reach the run of the staged exe and nothing is installed" refuses 'failed to run' \
    "$(arguments good good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
expect "an uppercase -StageDigest is refused" refuses 'the -StageDigest argument is missing or malformed' \
    "$(arguments good good "${GOOD_STAGE_DIGEST^^}" "$GOOD_BUNDLE_DIGEST")"
expect "a missing -BundleDigest is refused" refuses 'the -BundleDigest argument is missing or malformed' \
    "-Stage '$REMOTE_TEST\\stages\\good' -Enrol '$REMOTE_TEST\\bundles\\good' -StageDigest '$GOOD_STAGE_DIGEST'"
expect "a wrong -StageDigest is refused" refuses 'SHA256SUMS does not match the -StageDigest given' "$(arguments good good "$ZERO_DIGEST" "$GOOD_BUNDLE_DIGEST")"
expect "a wrong -BundleDigest is refused" refuses 'the enrolment bundle does not match the -BundleDigest given' \
    "$(arguments good good "$GOOD_STAGE_DIGEST" "$ZERO_DIGEST")"
expect "a stage with an unlisted file is refused" refuses 'the stage directory does not hold exactly its expected files' \
    "$(arguments extra good "$(sums_digest "$HARNESS/tree/stages/extra")" "$GOOD_BUNDLE_DIGEST")"
expect "a staged exe that differs from SHA256SUMS is refused on the copy" refuses 'a staged copy does not match its digest' \
    "$(arguments tampered good "$(sums_digest "$HARNESS/tree/stages/tampered")" "$GOOD_BUNDLE_DIGEST")"
expect "a SHA256SUMS with a second line is refused" refuses 'SHA256SUMS does not hold exactly one line' \
    "$(arguments twolines good "$(sums_digest "$HARNESS/tree/stages/twolines")" "$GOOD_BUNDLE_DIGEST")"
expect "a staged file that is not a PE is refused" refuses 'the staged program is not a Windows executable' \
    "$(arguments notpe good "$(sums_digest "$HARNESS/tree/stages/notpe")" "$GOOD_BUNDLE_DIGEST")"
expect "a bundle with an unlisted file is refused" refuses 'the enrolment directory does not hold exactly its expected files' \
    "$(arguments good extra "$GOOD_STAGE_DIGEST" "$(bundle_digest "$HARNESS/tree/bundles/good")")"
expect "a bundle without agent.crt is refused" refuses 'the enrolment directory does not hold exactly its expected files' \
    "$(arguments good missing "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST")"
expect "an enrol.yaml port above 65535 is refused" enrol_case port 'enrol.yaml server is not <IPv4>:<port>'
expect "an enrol.yaml server 0.0.0.0 is refused" enrol_case zero_host 'enrol.yaml server is not <IPv4>:<port>'
expect "an enrol.yaml server by name is refused" enrol_case name_server 'enrol.yaml server is not <IPv4>:<port>'
expect "an enrol.yaml numeric server_name is refused" enrol_case numeric_name 'enrol.yaml server_name is not a DNS name'
expect "an enrol.yaml tenant with a dot is refused" enrol_case dotted_tenant 'enrol.yaml tenant is not a tenant name'
expect "an enrol.yaml reserved tenant is refused" enrol_case reserved_tenant 'enrol.yaml tenant is not a tenant name'
expect "an enrol.yaml tenant with a leading dash is refused" enrol_case dash_tenant 'enrol.yaml tenant is not a tenant name'
expect "an enrol.yaml agent id with a dot is refused" enrol_case dotted_agent 'enrol.yaml agent_id is not an agent id'
expect "an enrol.yaml of five lines is refused" enrol_case five_lines 'enrol.yaml is not exactly 4 LF-terminated lines'
expect "an enrol.yaml without a final LF is refused" enrol_case no_final_lf 'enrol.yaml is not exactly 4 LF-terminated lines'
expect "an enrol.yaml with CRLF is refused" enrol_case crlf 'enrol.yaml holds a byte that is not printable ASCII or LF'
expect "an enrol.yaml with a non-ASCII byte is refused" enrol_case non_ascii 'enrol.yaml holds a byte that is not printable ASCII or LF'
expect "an enrol.yaml with a tab is refused" enrol_case tab 'enrol.yaml holds a byte that is not printable ASCII or LF'
expect "an enrol.yaml with its keys swapped is refused" enrol_case swapped 'enrol.yaml line 1 is not server: <value>'
expect "an enrol.yaml over 1024 bytes is refused" enrol_case oversize 'an input file is larger than its cap'
expect "an -Enrol junction is refused" junction_refused
expect "a -Stage junction is refused" stage_junction_refused
expect "an -Enrol file that is a symbolic link is refused" linked_key_refused
expect "a -Stage path with .. is refused" refuses 'not in its normal absolute form' \
    "-Stage '$REMOTE_TEST\\bundles\\..\\stages\\good' -Enrol '$REMOTE_TEST\\bundles\\good' -StageDigest '$GOOD_STAGE_DIGEST' -BundleDigest '$GOOD_BUNDLE_DIGEST'"
expect "a -Stage path with a trailing dot is refused" refuses 'not in its normal absolute form' \
    "-Stage '$REMOTE_TEST\\stages\\good.' -Enrol '$REMOTE_TEST\\bundles\\good' -StageDigest '$GOOD_STAGE_DIGEST' -BundleDigest '$GOOD_BUNDLE_DIGEST'"
expect "an -Enrol path naming an alternate data stream is refused" refuses 'the -Enrol argument is missing or malformed' \
    "-Stage '$REMOTE_TEST\\stages\\good' -Enrol '$REMOTE_TEST\\bundles\\good::\$DATA' -StageDigest '$GOOD_STAGE_DIGEST' -BundleDigest '$GOOD_BUNDLE_DIGEST'"
expect "a -Stage path on a UNC share is refused" refuses 'the -Stage argument is missing or malformed' \
    "-Stage '\\\\localhost\\c\$\\ostyr-install' -Enrol '$REMOTE_TEST\\bundles\\good' -StageDigest '$GOOD_STAGE_DIGEST' -BundleDigest '$GOOD_BUNDLE_DIGEST'"

vm_ps() {
    local text="\$t = '$REMOTE_TEST'; \$u = '$REMOTE_UNSAFE'; \$x = '$REMOTE_TARGET'; \$ErrorActionPreference = 'Continue'; \$ProgressPreference = 'SilentlyContinue'; $1"
    { ssh -n "${SSH_OPTIONS[@]}" "$WS_USER@$WS_ADDRESS" "powershell -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $(printf '%s' "$text" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" || true; } |
        tr -d '\r'
}

state_line() {
    vm_ps '@((Test-Path "C:\Program Files\Ostyr"), (Test-Path "C:\ProgramData\Ostyr"), [bool](Get-Service OstyrAgent -ErrorAction SilentlyContinue), [bool](Get-ChildItem $t -Force -Filter ".ostyr-install-*" -ErrorAction SilentlyContinue)) -join ","'
}

run_ps() {
    local script="$1"
    shift
    vm_ps "& '$POWERSHELL_EXE' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$script' $* 2>&1 | ForEach-Object { [string]\$_ }; \"exit=\$LASTEXITCODE\"" >"$HARNESS/last.out" 2>&1
}

uninstall() {
    run_ps "$REMOTE_TEST\\install.ps1" -Uninstall
}

real_arguments() {
    arguments real good "$REAL_DIGEST" "$GOOD_BUNDLE_DIGEST"
}

install_real() {
    run_ps "${1:-$REMOTE_TEST\\install.ps1}" "$(real_arguments)"
}

cleared() {
    vm_ps 'Remove-Item -Recurse -Force C:\ProgramData\Ostyr.leftover -ErrorAction SilentlyContinue' >/dev/null
    uninstall
    [ "$(state_line)" = False,False,False,False ]
}

sealed_directories() {
    vm_ps '$sd = [System.Security.AccessControl.DirectorySecurity]::new(); $sd.SetSecurityDescriptorSddlForm("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); foreach ($d in "C:\ProgramData\Ostyr", "C:\ProgramData\Ostyr\state", "C:\ProgramData\Ostyr\spool") { [System.IO.Directory]::CreateDirectory($d, $sd) | Out-Null }' >/dev/null
}

lifecycle_ok() {
    cleared || return 1
    install_real
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fq "service OstyrAgent is running" "$HARNESS/last.out" || return 1
    local before after
    before="$(vm_ps '(Get-FileHash "C:\ProgramData\Ostyr\state\agent.key").Hash + (Get-Service OstyrAgent).Status')"
    install_real
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a rerun is refused' "$HARNESS/last.out" || return 1
    after="$(vm_ps '(Get-FileHash "C:\ProgramData\Ostyr\state\agent.key").Hash + (Get-Service OstyrAgent).Status')"
    [ -n "$before" ] && [ "$before" = "$after" ] && [[ "$after" == *Running ]] || return 1
    uninstall
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fq 'removed the service OstyrAgent' "$HARNESS/last.out" && grep -Fq 'uninstalled: nothing of the agent is left' "$HARNESS/last.out" &&
        [ "$(state_line)" = False,False,False,False ]
}

reinstall_after_uninstall() {
    install_real
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fq "service OstyrAgent is running" "$HARNESS/last.out" && cleared
}

uninstall_clean_machine() {
    cleared && uninstall && grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fq 'uninstalled: nothing of the agent is left' "$HARNESS/last.out"
}

uninstall_extra_argument() {
    install_real
    run_ps "$REMOTE_TEST\\install.ps1" -Uninstall -Stage "'$REMOTE_TEST\\stages\\real'"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq -- '-Uninstall takes no other argument' "$HARNESS/last.out" &&
        [ "$(state_line)" = True,True,True,False ] && cleared
}

uninstall_stopped_service() {
    install_real
    vm_ps 'Stop-Service OstyrAgent; (Get-Service OstyrAgent).Status' >"$HARNESS/last.out"
    grep -Fq Stopped "$HARNESS/last.out" && uninstall && grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

uninstall_junction_refused() {
    cleared || return 1
    install_real
    vm_ps 'New-Item -ItemType Directory $x -Force | Out-Null; Set-Content "$x\sentinel" "keep"; cmd.exe /c mklink /J "C:\Program Files\Ostyr\jn" $x | Out-Null' >/dev/null
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'an entry of the program directory is a reparse point' "$HARNESS/last.out" || return 1
    [ "$(vm_ps '@((Get-Service OstyrAgent).Status, (Test-Path "C:\Program Files\Ostyr\ostyr-agent-windows.exe"), (Test-Path "C:\ProgramData\Ostyr\state\agent.key"), (Test-Path "$x\sentinel")) -join ","')" = Running,True,True,True ] || return 1
    vm_ps 'cmd.exe /c rmdir "C:\Program Files\Ostyr\jn"' >/dev/null
    uninstall
    grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ] && [ "$(vm_ps 'Test-Path "$x\sentinel"')" = True ]
}

uninstall_data_link_refused() {
    cleared || return 1
    install_real
    vm_ps 'cmd.exe /c mklink "C:\ProgramData\Ostyr\spool\link" "$x\nowhere" | Out-Null' >/dev/null
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'an entry of the data directory is a reparse point' "$HARNESS/last.out" || return 1
    [ "$(vm_ps '@((Get-Service OstyrAgent).Status, (Test-Path "C:\ProgramData\Ostyr\state\agent.key")) -join ","')" = Running,True ] || return 1
    vm_ps 'cmd.exe /c del "C:\ProgramData\Ostyr\spool\link"' >/dev/null
    cleared
}

dotnet_delete_keeps_link_target() {
    vm_ps 'New-Item -ItemType Directory "$x\victim", "$x\tree" -Force | Out-Null; Set-Content "$x\victim\sentinel" "keep"; cmd.exe /c mklink /J "$x\tree\jn" "$x\victim" | Out-Null; try { [System.IO.Directory]::Delete("$x\tree", $true) } catch { "threw" }; "sentinel=" + (Test-Path "$x\victim\sentinel"); cmd.exe /c rmdir "$x\tree\jn"; Remove-Item -Recurse -Force $x' >"$HARNESS/last.out"
    [ "$(tail -n 1 "$HARNESS/last.out")" = sentinel=True ]
}

readonly RECOVERY_DATA="Rename-Item -LiteralPath 'C:\\ProgramData\\Ostyr' -NewName 'Ostyr.leftover'"
readonly SDDL_ROOT='O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

standard_user_make_tree() {
    vm_ps '$secret = "Ostyr-" + [guid]::NewGuid().ToString("N") + "-Aa1x"; $sec = ConvertTo-SecureString $secret -AsPlainText -Force; New-LocalUser -Name ostyrtest -Password $sec -AccountNeverExpires | Out-Null; Add-LocalGroupMember -SID S-1-5-32-559 -Member ostyrtest; schtasks.exe /create /tn ostyrbt /sc once /st 23:59 /ru ostyrtest /rp $secret /rl LIMITED /tr "cmd.exe /c mkdir C:\ProgramData\Ostyr & mkdir C:\ProgramData\Ostyr\b & echo x> C:\ProgramData\Ostyr\b\f.txt" /f | Out-Null; schtasks.exe /run /tn ostyrbt | Out-Null; for ($i = 0; $i -lt 60 -and -not (Test-Path "C:\ProgramData\Ostyr\b\f.txt"); $i++) { Start-Sleep 1 }; schtasks.exe /delete /tn ostyrbt /f | Out-Null; Remove-LocalUser -Name ostyrtest; $owner = (Get-Acl "C:\ProgramData\Ostyr").GetOwner([System.Security.Principal.SecurityIdentifier]).Value; "owner-trusted=" + (@("S-1-5-18", "S-1-5-32-544") -contains $owner)' >"$HARNESS/last.out"
    grep -Fxq 'owner-trusted=False' "$HARNESS/last.out"
}

moved_aside_then_clean() {
    vm_ps "$RECOVERY_DATA; Remove-Item -Recurse -Force 'C:\\ProgramData\\Ostyr.leftover'" >/dev/null
    uninstall
    grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

standard_user_leftover() {
    cleared || return 1
    standard_user_make_tree || return 1
    install_real
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a rerun is refused' "$HARNESS/last.out" && grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" &&
        [ "$(state_line)" = False,True,False,False ] || return 1
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'nothing was removed; move the tree aside with: ' "$HARNESS/last.out" && grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" &&
        ! grep -Fq 'removed the data directory' "$HARNESS/last.out" && ! grep -Fq 'takeown' "$HARNESS/last.out" || return 1
    [ "$(vm_ps '(Test-Path "C:\ProgramData\Ostyr\b\f.txt").ToString()')" = True ] || return 1
    moved_aside_then_clean && install_real && grep -Fq "service OstyrAgent is running" "$HARNESS/last.out" && cleared
}

swap_race_script() {
    vm_ps 'New-Item -ItemType Directory $u -Force | Out-Null; Set-Content "$u\swap.cmd" -Value @("@echo off", "mkdir C:\ProgramData\Ostyr", "mkdir C:\ProgramData\Ostyr\b", "echo x> C:\ProgramData\Ostyr\b\f.txt", "for /L %%i in (1,1,3000) do (", "  rd /s /q C:\ProgramData\Ostyr\b", "  mklink /J C:\ProgramData\Ostyr\b C:\victim > nul", "  rd C:\ProgramData\Ostyr\b", "  mkdir C:\ProgramData\Ostyr\b", ")") -Encoding ASCII; icacls.exe $u /grant "ostyrtest:(OI)(CI)RX" | Out-Null'
}

standard_user_swap_race_refused() {
    cleared || return 1
    vm_ps 'Remove-Item -Recurse -Force C:\victim -ErrorAction SilentlyContinue; New-Item -ItemType Directory C:\victim | Out-Null; icacls.exe C:\victim /inheritance:r /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null; Set-Content C:\victim\keep1 "keep"; Set-Content C:\victim\keep2 "keep"' >/dev/null
    vm_ps '$secret = "Ostyr-" + [guid]::NewGuid().ToString("N") + "-Aa1x"; $sec = ConvertTo-SecureString $secret -AsPlainText -Force; New-LocalUser -Name ostyrtest -Password $sec -AccountNeverExpires | Out-Null; Add-LocalGroupMember -SID S-1-5-32-559 -Member ostyrtest; Set-Content "$env:TEMP\ostyr-secret" $secret' >/dev/null
    swap_race_script
    vm_ps '$secret = (Get-Content "$env:TEMP\ostyr-secret"); Remove-Item "$env:TEMP\ostyr-secret"; schtasks.exe /create /tn ostyrbt /sc once /st 23:59 /ru ostyrtest /rp $secret /rl LIMITED /tr "cmd.exe /c $u\swap.cmd" /f | Out-Null; schtasks.exe /run /tn ostyrbt | Out-Null; for ($i = 0; $i -lt 60 -and -not (Test-Path "C:\ProgramData\Ostyr\b"); $i++) { Start-Sleep 1 }' >/dev/null
    local refused=0 _round
    for _round in 1 2 3 4 5; do
        uninstall
        if grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'nothing was removed; move the tree aside with: ' "$HARNESS/last.out" && ! grep -Fq 'removed the data directory' "$HARNESS/last.out"; then
            refused=$((refused + 1))
        fi
    done
    vm_ps 'for ($i = 0; $i -lt 120 -and ((schtasks.exe /query /tn ostyrbt /fo csv /nh) -join "") -match "Running"; $i++) { Start-Sleep 1 }; schtasks.exe /end /tn ostyrbt | Out-Null; Start-Sleep 2; schtasks.exe /delete /tn ostyrbt /f | Out-Null; Remove-LocalUser -Name ostyrtest' >/dev/null
    local victim
    victim="$(vm_ps '@((Test-Path C:\victim\keep1), (Test-Path C:\victim\keep2)) -join ","')"
    vm_ps 'cmd.exe /c rmdir C:\ProgramData\Ostyr\b 2>$null; Remove-Item -Recurse -Force C:\victim' >/dev/null
    [ "$refused" -eq 5 ] && [ "$victim" = True,True ] && moved_aside_then_clean
}

MAKE_EXACT_SCRIPT=$(
    cat <<'EOF'
$d = Split-Path $PSCommandPath
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$sd = [System.Security.AccessControl.DirectorySecurity]::new()
$sd.SetSecurityDescriptorSddlForm("O:${sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
[System.IO.Directory]::CreateDirectory("$d\root", $sd) | Out-Null
[System.IO.Directory]::CreateDirectory("$d\sub", $sd) | Out-Null
Set-Content "$d\done" $sid
EOF
)
readonly MAKE_EXACT_SCRIPT

standard_user_exact_directories() {
    local encoded
    encoded="$(printf '%s\n' "$MAKE_EXACT_SCRIPT" | base64 -w0)"
    vm_ps '$secret = "Ostyr-" + [guid]::NewGuid().ToString("N") + "-Aa1x"; $sec = ConvertTo-SecureString $secret -AsPlainText -Force; New-LocalUser -Name ostyrtest -Password $sec -AccountNeverExpires | Out-Null; Add-LocalGroupMember -SID S-1-5-32-559 -Member ostyrtest; Remove-Item -Recurse -Force $u -ErrorAction SilentlyContinue; New-Item -ItemType Directory $u -Force | Out-Null; icacls.exe $u /grant "ostyrtest:(OI)(CI)M" | Out-Null; [System.IO.File]::WriteAllBytes("$u\mk.ps1", [Convert]::FromBase64String("'"$encoded"'")); schtasks.exe /create /tn ostyrbt /sc once /st 23:59 /ru ostyrtest /rp $secret /rl LIMITED /tr "cmd.exe /c powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $u\mk.ps1" /f | Out-Null; schtasks.exe /run /tn ostyrbt | Out-Null; for ($i = 0; $i -lt 90 -and -not (Test-Path "$u\done"); $i++) { Start-Sleep 1 }; schtasks.exe /delete /tn ostyrbt /f | Out-Null; Remove-LocalUser -Name ostyrtest; foreach ($n in "root", "sub") { $a = Get-Acl "$u\$n"; $n + "-owner-trusted=" + (@("S-1-5-18", "S-1-5-32-544") -contains $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) + " dacl=" + $a.GetSecurityDescriptorSddlForm("Access") }' >"$HARNESS/last.out"
    grep -Fxq 'root-owner-trusted=False dacl=D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' "$HARNESS/last.out" && grep -Fxq 'sub-owner-trusted=False dacl=D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' "$HARNESS/last.out"
}

user_owned_exact_refused() {
    local place="$1"
    cleared || return 1
    standard_user_exact_directories || return 1
    if [ "$place" = root ]; then
        vm_ps 'Move-Item "$u\root" C:\ProgramData\Ostyr; Set-Content C:\ProgramData\Ostyr\f.txt x' >/dev/null
    else
        vm_ps '$sd = [System.Security.AccessControl.DirectorySecurity]::new(); $sd.SetSecurityDescriptorSddlForm("'"$SDDL_ROOT"'"); [System.IO.Directory]::CreateDirectory("C:\ProgramData\Ostyr", $sd) | Out-Null; Move-Item "$u\sub" C:\ProgramData\Ostyr\b; Set-Content C:\ProgramData\Ostyr\b\f.txt x' >/dev/null
    fi
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'has an owner or access list other than the installer' "$HARNESS/last.out" && grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" &&
        ! grep -Fq 'removed the data directory' "$HARNESS/last.out" || return 1
    [ "$(vm_ps '@((Test-Path C:\ProgramData\Ostyr\f.txt), (Test-Path C:\ProgramData\Ostyr\b\f.txt)) -contains $true')" = True ] && moved_aside_then_clean
}

root_removed_before_the_walk() {
    cleared || return 1
    sealed_directories
    vm_ps '$sd = [System.Security.AccessControl.DirectorySecurity]::new(); $sd.SetSecurityDescriptorSddlForm("'"$SDDL_ROOT"'"); [System.IO.Directory]::CreateDirectory("C:\Program Files\Ostyr", $sd) | Out-Null' >/dev/null
    vm_ps '$flag = 0; (Get-Content "$t\install.ps1") | ForEach-Object { if ($flag -eq 1 -and $_ -ceq "        try {") { "        if (`$Name -ceq `"data directory`") { [System.IO.Directory]::Delete(`$Root, `$true) }"; $flag = 2 }; if ($_ -clike "*the `$Name is not a directory*") { $flag = 1 }; $_ } | Set-Content "$t\install-gone.ps1"' >/dev/null
    run_ps "$REMOTE_TEST\\install-gone.ps1" -Uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the data directory could not be read to the end, nothing was removed; ' "$HARNESS/last.out" &&
        ! grep -Fq 'removed the' "$HARNESS/last.out" && [ "$(state_line)" = True,False,False,False ] && cleared
}

recovery_names() {
    cleared || return 1
    sealed_directories
    install_real
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" && ! grep -Fq "Ostyr.leftover2" "$HARNESS/last.out" &&
        grep -Fq 'an administrator must never delete it recursively' "$HARNESS/last.out" || return 1
    vm_ps 'New-Item -ItemType Directory C:\ProgramData\Ostyr.leftover | Out-Null' >/dev/null
    install_real
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq -- "-LiteralPath 'C:\\ProgramData\\Ostyr' -NewName 'Ostyr.leftover2'" "$HARNESS/last.out" && ! grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" || return 1
    vm_ps 'New-Item -ItemType Directory C:\ProgramData\Ostyr.leftover2 | Out-Null' >/dev/null
    install_real
    local both=0
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'both Ostyr.leftover and Ostyr.leftover2 already exist beside the tree, so no rename is offered' "$HARNESS/last.out" &&
        ! grep -Fq -- "LiteralPath 'C:\\ProgramData\\Ostyr' -NewName" "$HARNESS/last.out" && both=1
    vm_ps 'Remove-Item -Recurse -Force C:\ProgramData\Ostyr.leftover, C:\ProgramData\Ostyr.leftover2 -ErrorAction SilentlyContinue' >/dev/null
    [ "$both" -eq 1 ] && cleared
}

refused_descriptor() {
    local sddl="$1" place="$2"
    cleared || return 1
    vm_ps "\$a = [System.Security.AccessControl.DirectorySecurity]::new(); \$a.SetSecurityDescriptorSddlForm('$SDDL_ROOT'); \$b = [System.Security.AccessControl.DirectorySecurity]::new(); \$b.SetSecurityDescriptorSddlForm('$sddl'); \
if ('$place' -eq 'root') { \$ra = \$b; \$rb = \$a } else { \$ra = \$a; \$rb = \$b }; [System.IO.Directory]::CreateDirectory('C:\\ProgramData\\Ostyr', \$ra) | Out-Null; \
[System.IO.Directory]::CreateDirectory('C:\\ProgramData\\Ostyr\\b', \$rb) | Out-Null; Set-Content 'C:\\ProgramData\\Ostyr\\b\\f.txt' x" >"$HARNESS/last.out" 2>&1
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'has an owner or access list other than the installer' "$HARNESS/last.out" && grep -Fq "$RECOVERY_DATA" "$HARNESS/last.out" &&
        [ "$(vm_ps '(Test-Path "C:\ProgramData\Ostyr\b\f.txt").ToString()')" = True ] && moved_aside_then_clean
}

descriptor_cases() {
    refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIID;0x6;;;BU)' sub &&
        refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;;0x6;;;BU;(Exists WIN://SYSAPPID))' sub &&
        refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(OA;;0x6;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)' sub &&
        refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(D;;0x6;;;BU)(A;;0x6;;;BU)' sub &&
        refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;CO)' sub &&
        refused_descriptor 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;;0x6;;;BU;(Exists WIN://SYSAPPID))' root
}

policy_directory_accepted() {
    cleared || return 1
    install_real
    grep -Fq 'exit=0' "$HARNESS/last.out" || return 1
    vm_ps 'Stop-Service OstyrAgent; schtasks.exe /create /tn ostyrpol /sc once /st 23:59 /ru SYSTEM /rl HIGHEST /tr "cmd.exe /c mkdir C:\ProgramData\Ostyr\state\policy" /f | Out-Null; schtasks.exe /run /tn ostyrpol | Out-Null; for ($i = 0; $i -lt 30 -and -not (Test-Path "C:\ProgramData\Ostyr\state\policy"); $i++) { Start-Sleep 1 }; schtasks.exe /delete /tn ostyrpol /f | Out-Null' >/dev/null
    [ "$(vm_ps '[System.IO.Directory]::GetAccessControl("C:\ProgramData\Ostyr\state\policy").GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]"Owner,Access")')" = 'O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)' ] || return 1
    uninstall
    grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

root_created_after_the_walk() {
    cleared || return 1
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { $_; if ($_ -clike "*dataPresent = Assert-TrustedTree*") { "    [System.IO.Directory]::CreateDirectory(`"C:\ProgramData\Ostyr`") | Out-Null" } } | Set-Content "$t\install-race.ps1"' >/dev/null
    run_ps "$REMOTE_TEST\\install-race.ps1" -Uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the data directory appeared after it was checked and was not touched' "$HARNESS/last.out" &&
        [ "$(state_line)" = False,True,False,False ] && moved_aside_then_clean
}

service_without_data_root() {
    cleared || return 1
    install_real
    grep -Fq 'exit=0' "$HARNESS/last.out" || return 1
    vm_ps 'Stop-Service OstyrAgent' >/dev/null
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { $_; if ($_ -clike "*programPresent = Assert-TrustedTree*") { "    Microsoft.PowerShell.Management\Rename-Item -LiteralPath `"C:\ProgramData\Ostyr`" -NewName Ostyr.moved" } } | Set-Content "$t\install-move.ps1"' >/dev/null
    run_ps "$REMOTE_TEST\\install-move.ps1" -Uninstall
    vm_ps 'Remove-Item -Recurse -Force C:\ProgramData\Ostyr.moved' >/dev/null
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fq 'removed the program directory' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}


taken_link_refused_before_anything() {
    cleared || return 1
    sealed_directories
    vm_ps 'cmd.exe /c mklink "C:\ProgramData\Ostyr\state\agent.key" "$x\nowhere" | Out-Null' >/dev/null
    install_real
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a rerun is refused' "$HARNESS/last.out" &&
        [ "$(state_line)" = False,True,False,False ] && [ "$(vm_ps 'Test-Path "$x\nowhere"')" = False ] || return 1
    vm_ps 'cmd.exe /c del "C:\ProgramData\Ostyr\state\agent.key"' >/dev/null
    cleared
}

without_rerun_check() {
    vm_ps '(Get-Content "$t\install.ps1") | Where-Object { $_ -cne "    Assert-NotInstalled" } | Set-Content "$t\install-nocheck.ps1"; (Get-Content "$t\install-nocheck.ps1" | Select-String -SimpleMatch "Assert-NotInstalled" | Measure-Object).Count' | grep -Fxq 1
}

taken_link_refused_by_the_file_checks() {
    cleared || return 1
    without_rerun_check || return 1
    sealed_directories
    vm_ps 'cmd.exe /c mklink "C:\ProgramData\Ostyr\state\agent.key" "$x\nowhere" | Out-Null' >/dev/null
    install_real "$REMOTE_TEST\\install-nocheck.ps1"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a file named agent.key already exists (a link included), nothing was written to it' "$HARNESS/last.out" &&
        [ "$(vm_ps 'Test-Path "$x\nowhere"')" = False ] || return 1
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'an entry of the data directory is a reparse point' "$HARNESS/last.out" || return 1
    vm_ps 'cmd.exe /c del "C:\ProgramData\Ostyr\state\agent.key"' >/dev/null
    cleared
}

taken_name_refused_by_the_file_checks() {
    cleared || return 1
    sealed_directories
    vm_ps 'Set-Content "C:\ProgramData\Ostyr\state\agent.key" "planted"' >/dev/null
    install_real "$REMOTE_TEST\\install-nocheck.ps1"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a file named agent.key already exists (a link included), nothing was written to it' "$HARNESS/last.out" &&
        [ "$(vm_ps 'Get-Content "C:\ProgramData\Ostyr\state\agent.key"')" = planted ] && cleared
}

uninstall_refuses_foreign_state() {
    uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'has an owner or access list other than the installer' "$HARNESS/last.out"
}

foreign_state_descriptor_refused() {
    cleared || return 1
    vm_ps 'New-Item -ItemType Directory "C:\ProgramData\Ostyr\state" -Force | Out-Null; New-Item -ItemType Directory "C:\ProgramData\Ostyr\spool" | Out-Null' >/dev/null
    install_real "$REMOTE_TEST\\install-nocheck.ps1"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Eq 'does not carry the protected descriptor of the installer|failed with exit code' "$HARNESS/last.out" &&
        [ "$(vm_ps 'Test-Path "C:\ProgramData\Ostyr\state\agent.key"')" = False ] && uninstall_refuses_foreign_state && moved_aside_then_clean
}

script_behind_junction_refused() {
    cleared || return 1
    vm_ps 'cmd.exe /c mklink /J "$t\jlink" "$t" | Out-Null' >/dev/null
    run_ps "$REMOTE_TEST\\jlink\\install.ps1" "$(real_arguments)"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'is a reparse point' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ] || return 1
    run_ps "$REMOTE_TEST\\jlink\\install.ps1" -Uninstall
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'is a reparse point' "$HARNESS/last.out"
}

script_file_link_refused() {
    cleared || return 1
    vm_ps 'cmd.exe /c mklink "$t\linked.ps1" "$t\install.ps1" | Out-Null' >/dev/null
    run_ps "$REMOTE_TEST\\linked.ps1" "$(real_arguments)"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the script file is a reparse point' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

expect "the real agent installs, a rerun is refused and changes nothing, -Uninstall leaves nothing" lifecycle_ok
expect "an install after -Uninstall works and is removed again" reinstall_after_uninstall
expect "-Uninstall on a clean machine succeeds" uninstall_clean_machine
expect "-Uninstall with another argument is refused, nothing removed" uninstall_extra_argument
expect "-Uninstall of a stopped service removes it and both directories" uninstall_stopped_service
expect "-Uninstall refuses a junction inside the program directory, then succeeds without following it" uninstall_junction_refused
expect "-Uninstall refuses a link inside the data directory, then succeeds" uninstall_data_link_refused
expect "System.IO.Directory.Delete never follows a junction (it fails on one, the target survives)" dotnet_delete_keeps_link_target
expect "a standard user's leftover C:\\ProgramData\\Ostyr is refused before the exe is written, -Uninstall refuses it with nothing removed, the rename recovery then -Uninstall and an install work" standard_user_leftover
expect "the B1 swap race (a standard user swapping a subdirectory for a junction to C:\\victim while -Uninstall runs) is refused before any delete, the victim keeps its files" standard_user_swap_race_refused
expect "an inherited ACE, a conditional ACE, an object ACE, a deny-then-allow pair and a CREATOR OWNER ACE on a directory are refused, the root too, nothing removed" descriptor_cases
expect "a user-owned directory whose access list is exactly the installer's, as the root, is refused with nothing removed" user_owned_exact_refused root
expect "a user-owned directory whose access list is exactly the installer's, as a subdirectory, is refused with nothing removed" user_owned_exact_refused sub
expect "a root removed between the presence check and the walk is refused as unreadable, nothing removed" root_removed_before_the_walk
expect "the refusal offers Ostyr.leftover, then Ostyr.leftover2, then no rename" recovery_names
expect "the descriptor an agent-made state\\policy directory carries (inherited, owner SYSTEM) is accepted and removed" policy_directory_accepted
expect "a data root that appears after the walk is refused and left alone" root_created_after_the_walk
expect "a data root absent at the walk is never removed, the program directory still is" service_without_data_root
expect "pre-made directories with a dangling link at agent.key are refused before anything is written, the target is not created" taken_link_refused_before_anything
expect "without the rerun check the file checks refuse the dangling link, the target is not created, -Uninstall refuses the link" taken_link_refused_by_the_file_checks
expect "without the rerun check a planted agent.key is not overwritten" taken_name_refused_by_the_file_checks
expect "without the rerun check a state directory with the wrong descriptor is refused" foreign_state_descriptor_refused
expect "an install.ps1 reached through a junction is refused (install and -Uninstall)" script_behind_junction_refused
expect "an install.ps1 that is a symbolic link is refused" script_file_link_refused

if [ "$failures" -ne 0 ]; then
    echo "bundle-test: $failures check(s) failed" >&2
    exit 1
fi
echo "bundle-test: all checks passed"
