#!/bin/bash -p
# Usage: deploy/agent-windows/tests/bundle-test.sh <lab id>      (by hand, as root on the build host; it is not part of the gate)
# Behaviour checks of install.ps1 (W14A2) on the ws VM of a windows-single lab (lab/up.sh <id> with LAB_PROFILE=windows-single): a PowerShell parse check,
# then one run per refusal, each of which must exit 1 with its named line and leave nothing installed (no Program Files directory, no data directory, no
# service, no staging copy). The stage holds a fake executable, so a run that wrongly goes past a check fails at the exe run instead of installing.
# FILE_INSTALL points the checks at a mutated copy of install.ps1, which must fail named checks.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.ps1}"
readonly LAB_ID="${1:?usage: bundle-test.sh <lab id>}"
readonly LAB_DIR="$REPO_DIR/lab/state/$LAB_ID"
readonly REMOTE_ROOT='C:\ostyr-install'
readonly REMOTE_TEST="$REMOTE_ROOT\\bt$$"
readonly REMOTE_UNSAFE='C:\Windows\Temp\ostyr-bt'"$$"
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass'
readonly ZERO_DIGEST=0000000000000000000000000000000000000000000000000000000000000000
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
    vm "Remove-Item -Recurse -Force '$REMOTE_TEST', '$REMOTE_UNSAFE' -ErrorAction SilentlyContinue; \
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

if [ "$failures" -ne 0 ]; then
    echo "bundle-test: $failures check(s) failed" >&2
    exit 1
fi
echo "bundle-test: all checks passed"
