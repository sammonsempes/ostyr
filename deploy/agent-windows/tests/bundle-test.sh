#!/bin/bash -p
# Usage: deploy/agent-windows/tests/bundle-test.sh <lab id> <built stage> <digest file>      (by hand, as root on the build host; not part of the gate)
# <built stage> and <digest file> are the output of build.sh (the stage and a file holding its printed digest): the W14A3 checks install the real agent.
# Behaviour checks of install.ps1 (W14A2) on the ws VM of a windows-single lab (lab/up.sh <id> with LAB_PROFILE=windows-single): a PowerShell parse check,
# then one run per refusal, each of which must exit 1 with its named line and leave nothing installed (no Program Files directory, no data directory, no
# service, no staging copy). The stage holds a fake executable, so a run that wrongly goes past a check fails at the exe run instead of installing.
# The W14A3 checks run the real lifecycle on the VM (install, rerun, -Uninstall, taken names, links and junctions in the trees, a standard user's
# leftover directory) and leave the VM as they found it. The R02M4C checks change the size of the Defender event log, put stand-ins before wevtutil.exe
# (an Image File Execution Options debugger) and unregister the Defender event provider for a moment: a throwaway VM only. They end with the provider
# imported again and the size at 1052672, the Windows default; the other Defender channel, Microsoft-Windows-Windows Defender/WHC, does not come back after
# that import. A killed run leaves its Image File Execution Options value on wevtutil.exe until the next run removes it.
# The W13C2 checks install a release keys file made by the recipe of deploy/agent-linux/README.md, with target/debug/examples/command_tool
# (cargo build --locked -p agent-command --example command_tool; COMMAND_TOOL names another): without it this script stops. FILE_INSTALL points the checks at a mutated copy of install.ps1, which must fail named checks.
# The R02K1A and R02K2AW checks (ONLY='-ReplaceKeys' runs them alone) run each case of keys-cases.ps1 against the installed agent, which has no server.
# The test directory is made under C:\Program Files as the guide does. keys-cases.ps1 writes its paths unquoted, so its cases run on a subst drive of that directory.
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
readonly COMPOSE_DIR="$REPO_DIR/deploy/compose"
readonly UNREACHABLE_RELAY=10.20.30.40
readonly RUN_LOG_ATTEMPTS=90
readonly UNKNOWN_ARGUMENT='an argument this script does not know was given, nothing was changed'
readonly CONNECTION_FAILURE='cannot connect: transport error'
readonly KEYS_FAILURE='command-keys.yaml'
readonly KEYS_TAKEN='the agent took its command keys (this does not say that the PC is connected)'
mapfile -t BUNDLE_FILES < <(sed -n 's/^readonly BUNDLE_FILES=(\(.*\))$/\1/p' "$COMPOSE_DIR/issue-agent.sh" | tr ' ' '\n')
readonly BUNDLE_FILES
readonly REMOTE_ROOT='C:\Program Files\ostyr-install'
readonly KEYS_DRIVE='K:'
readonly REMOTE_TEST="$REMOTE_ROOT\\bt$$"
readonly REMOTE_UNSAFE='C:\Windows\Temp\ostyr-bt'"$$"
readonly REMOTE_TARGET='C:\Windows\Temp\ostyr-target'"$$"
readonly WEVTUTIL='C:\Windows\System32\wevtutil.exe'
readonly DEFENDER_LOG='Microsoft-Windows-Windows Defender/Operational'
readonly STAND_IN_KEY='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\wevtutil.exe'
readonly DEFAULT_LOG_BYTES=1052672
readonly TARGET_LOG_BYTES=67108864
readonly LOG_LINE='defender event log size'
readonly POWERSHELL_EXE='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass'
readonly ZERO_DIGEST=0000000000000000000000000000000000000000000000000000000000000000
readonly COMMAND_TOOL="${COMMAND_TOOL:-$REPO_DIR/target/debug/examples/command_tool}"
readonly RELEASE_CAP=16384
readonly RELEASE_INSTALLED='C:\ProgramData\Ostyr\state\release-keys.yaml'
readonly RELEASE_PAIR='-ReleaseKeys and -ReleaseKeysDigest go together, nothing was changed'
readonly RELEASE_REFUSED='the release keys file is not a valid release keys file'
readonly KEYS_CASES=(args-stage args-stagedigest args-uninstall args-releasekeys args-releasedigest no-digest switch-false location
    replaced from-empty same-keys-later again older-last same-date-last other-agent other-tenant four-files stopped pending data-descriptor descriptor edited keys-link
    weak no-record old-digest order-text applied-then-refused refused-then-applied unfinished halves twice twice-far-record twice-refused
    cut-copy-same cut-copy-later cut-new-same cut-new-later cut-swap-same cut-swap-later cut-proof-same cut-proof-later cut-weak cut-taken-weak cut-unproved-weak cut-older
    new-left copy-damaged copy-descriptor copy-link absent-copy absent-damaged absent-nothing lost swap-held swap-held-cut swap-refused swap-0497 swap-lied differs put-back-held
    six-added six-from-empty six-newer six-older-second six-older-fourth six-older-sixth six-fewer six-cut-fewer six-weak table-count table-row table-twice table-bytes
    started-refused started-reload started-mention started-nothing started-long started-long-refused started-applied started-record-refused
    lock-left lock-link second-run bad-crlf bad-tab bad-bom bad-oversize bad-eighteen bad-twenty bad-duplicate bad-scope bundle-junction bundle-changed disk-full)
readonly SIX_KEYS='routine-1 routine [ping, collect_status]
update-1 sensitive [update]
policy-1 sensitive [change_policy]
scan-1 sensitive [av_scan]
deploy-1 sensitive [deploy_package]
shell-1 sensitive [open_shell]'
failures=0
root_made=''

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
[ -x "$COMMAND_TOOL" ] || { echo "bundle-test.sh: no $COMMAND_TOOL: run cargo build --locked -p agent-command --example command_tool" >&2; exit 1; }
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

restore_defender_log() {
    vm "Remove-Item '$STAND_IN_KEY' -ErrorAction SilentlyContinue; & '$WEVTUTIL' gl '$DEFENDER_LOG' 2>&1 | Out-Null; \
if (\$LASTEXITCODE -ne 0) { & '$WEVTUTIL' im '$REMOTE_TEST\\defender.man' 2>&1 | Out-Null }; & '$WEVTUTIL' sl '$DEFENDER_LOG' /e:true /ms:$DEFAULT_LOG_BYTES" >/dev/null 2>&1 || true
}

cleanup_remote() {
    restore_defender_log
    vm "if (Test-Path '$REMOTE_TEST\\install.ps1') { & '$POWERSHELL_EXE' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$REMOTE_TEST\\install.ps1' -Uninstall | Out-Null }; \
Remove-Item -Recurse -Force '$REMOTE_TEST', '$REMOTE_UNSAFE', '$REMOTE_TARGET', 'C:\\victim', 'C:\\ProgramData\\Ostyr.leftover', 'C:\\ProgramData\\Ostyr.moved', 'C:\\ProgramData\\Ostyr.leftover2', 'C:\\Program Files\\Ostyr.leftover' -ErrorAction SilentlyContinue; \
Unregister-ScheduledTask -TaskName ostyrbt -Confirm:\$false -ErrorAction SilentlyContinue; Remove-LocalUser -Name ostyrtest -ErrorAction SilentlyContinue" >/dev/null 2>&1 || true
    if [ -n "$root_made" ]; then vm "Remove-Item -Recurse -Force '$REMOTE_ROOT' -ErrorAction SilentlyContinue" >/dev/null 2>&1 || true; fi
}
trap 'cleanup_remote; rm -rf "$HARNESS"' EXIT

sums_digest() {
    sha256sum <"$1/SHA256SUMS" | cut -d' ' -f1
}

bundle_digest() {
    local name
    local -a present=()
    for name in "${BUNDLE_FILES[@]}"; do
        if [ -e "$1/$name" ]; then present+=("$name"); fi
    done
    (cd "$1" && sha256sum "${present[@]}") | sha256sum | cut -d' ' -f1
}

issue_real_bundle() {
    mkdir -p "$HARNESS/compose/secrets" "$HARNESS/tree/bundles"
    chmod 0700 "$HARNESS/compose/secrets"
    cp "$COMPOSE_DIR/init.sh" "$COMPOSE_DIR/issue-agent.sh" "$HARNESS/compose/"
    "$HARNESS/compose/init.sh" issue.example >"$HARNESS/init.log" 2>&1 || { tail -n 5 "$HARNESS/init.log" >&2; exit 1; }
    "$HARNESS/compose/issue-agent.sh" acme win-1 "$HARNESS/tree/bundles/issued" "$UNREACHABLE_RELAY" >"$HARNESS/issue.log"
    ISSUED_DIGEST="$(sed -n 's/^manifest_digest: //p' "$HARNESS/issue.log")"
    readonly ISSUED_DIGEST
}

make_keys_bundle() {
    local name="$1"
    shift
    make_bundle "$name"
    "$@" <"$HARNESS/tree/bundles/issued/command-keys.yaml" >"$HARNESS/tree/bundles/$name/command-keys.yaml"
}

fourth_key() {
    cat
    printf '  - id: shell-1\n    class: sensitive\n    public_key: %s\n    not_before: 1\n    not_after: 2\n    actions: [update]\n' "$ZERO_DIGEST"
}

with_bom() {
    printf '\357\273\277'
    cat
}

# Three keys only: six keys in UTF-16 are over the 2048 bytes of the file, and that limit would answer before the byte check.
utf16_of_three_keys() {
    head -n 19 | iconv -f UTF-8 -t UTF-16LE
}

command_keys_text() {
    local id class actions
    printf 'keys:\n'
    while read -r id class actions; do
        printf '  - id: %s\n    class: %s\n    public_key: %s\n    not_before: %s\n    not_after: 1900000000\n    actions: %s\n' "$id" "$class" "$1" "$2" "$actions"
        shift 2
    done < <(head -n $(($# / 2)) <<<"$SIX_KEYS")
}

# table_bundle <name> <the words of the refusal>: a bundle of the case table-<name>, its key file on stdin
table_bundle() {
    make_bundle "t_$1"
    cat >"$HARNESS/tree/bundles/t_$1/command-keys.yaml"
    bundle_digest "$HARNESS/tree/bundles/t_$1" >"$HARNESS/tree/bundles/t_$1.digest"
    printf '%s\n' "$2" >"$HARNESS/tree/bundles/t_$1.says"
}

seven_keys() {
    cat "$1"
    printf '  - id: query-1\n    class: sensitive\n    public_key: %s\n    not_before: 1\n    not_after: 2\n    actions: [ping]\n' "$ZERO_DIGEST"
}

# same_public_key <line> <line> <file>: the second line gets the public key of the first
same_public_key() {
    sed "$2s/.*/$(sed -n "$1p" "$3")/" "$3"
}

make_table_bundles() {
    local six="$1" three="$2" count row=0 base id class other actions
    local lines='is not exactly 19 or 37 LF-terminated lines' bytes='holds a byte outside the allowed set' twice='names one public key twice'
    head -n 7 "$three" | table_bundle count_07 'holds the routine key only'
    for count in 13 18 20 25 31 36; do head -n "$count" "$six" | table_bundle "count_$count" "$lines"; done
    { cat "$six"; echo '    actions: [update]'; } | table_bundle count_38 "$lines"
    seven_keys "$six" | table_bundle count_43 "$lines"
    while read -r id class actions; do
        base=$((2 + row * 6))
        other=routine
        if [ "$class" = routine ]; then other=sensitive; fi
        sed "${base}s/.*/  - id: other-1/" "$six" | table_bundle "row_${id%-1}_id" "line $base is not the id $id,"
        sed "$((base + 1))s/.*/    class: $other/" "$six" | table_bundle "row_${id%-1}_class" "line $((base + 1)) is not the class $class,"
        sed "$((base + 5))s/.*/    actions: [revoke_certificate]/" "$six" | table_bundle "row_${id%-1}_scope" "line $((base + 5)) is not the scope $actions,"
        sed "$((base + 5))s/\]\$/, update]/" "$six" | table_bundle "row_${id%-1}_wider" "line $((base + 5)) is not the scope $actions,"
        row=$((row + 1))
    done <<<"$SIX_KEYS"
    { head -n 19 "$six"; sed -n '26,31p' "$six"; sed -n '20,25p' "$six"; sed -n '32,37p' "$six"; } | table_bundle row_swapped 'line 20 is not the id scan-1,'
    same_public_key 28 34 "$six" | table_bundle twice_new "$twice"
    same_public_key 10 28 "$six" | table_bundle twice_old_new "$twice"
    same_public_key 4 34 "$six" | table_bundle twice_first_last "$twice"
    sed 's/$/\r/' "$six" | table_bundle bytes_crlf "$bytes"
    sed '20s/  - /\t- /' "$six" | table_bundle bytes_tab "$bytes"
    sed '20s/$/ # x/' "$six" | table_bundle bytes_comment "$bytes"
    sed '21s/sensitive/*a/' "$six" | table_bundle bytes_alias "$bytes"
    with_bom <"$six" | table_bundle bytes_bom "$bytes"
    sed '20s/$/\x00/' "$six" | table_bundle bytes_nul "$bytes"
    head -c -1 "$six" | table_bundle bytes_no_final_lf "$lines"
    padded_to 2048 <"$six" | table_bundle bytes_2048 "$lines"
    padded_to 2049 <"$six" | table_bundle bytes_2049 'is larger than 2048 bytes'
}

new_public_key() {
    "$COMMAND_TOOL" keygen | sed -n 's/.*public[^ ]* *//p' | tr -d ' '
}

make_replace_bundle() {
    make_bundle "r_$1"
    sed -i "s/^MII[BC]\$/&${1//_/}/" "$HARNESS/tree/bundles/r_$1/agent.crt" "$HARNESS/tree/bundles/r_$1/agent.key" "$HARNESS/tree/bundles/r_$1/platform-ca.pem"
    cat >"$HARNESS/tree/bundles/r_$1/command-keys.yaml"
}

make_replace_bundles() {
    local start name table="$HARNESS/newer.txt" six="$HARNESS/six.txt" old1 old2 old3 new1 new2 new3 last1 last2 last3 scan deploy shell scan2 deploy2 shell2
    start=$(($(date +%s) - 1000))
    for name in old1 old2 old3 new1 new2 new3 last1 last2 last3 scan deploy shell scan2 deploy2 shell2; do printf -v "$name" '%s' "$(new_public_key)"; done
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" $((start + 10)) >"$table"
    command_keys_text "$old1" "$start" "$old2" "$start" "$old3" "$start" | make_replace_bundle base
    command_keys_text "$old1" $((start + 10)) "$old2" $((start + 10)) "$old3" $((start + 10)) | make_replace_bundle later
    command_keys_text "$last1" $((start + 20)) "$last2" $((start + 20)) "$last3" $((start + 20)) | make_replace_bundle later2
    command_keys_text "$ZERO_DIGEST" $((start + 30)) "$last2" $((start + 30)) "$last3" $((start + 30)) | make_replace_bundle weak
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" $((start - 10)) | make_replace_bundle older_last
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" "$start" | make_replace_bundle same_date_last
    command_keys_text "$new1" $((start + 10)) "$new1" $((start + 10)) "$new3" $((start + 10)) | make_replace_bundle bad_duplicate
    for name in newer other_agent other_tenant four; do make_replace_bundle "$name" <"$table"; done
    sed -i 's/^agent_id: .*/agent_id: host2/' "$HARNESS/tree/bundles/r_other_agent/enrol.yaml"
    sed -i 's/^tenant: .*/tenant: acme2/' "$HARNESS/tree/bundles/r_other_tenant/enrol.yaml"
    rm "$HARNESS/tree/bundles/r_four/command-keys.yaml"
    command_keys_text "$old1" "$start" "$old2" "$start" "$old3" "$start" "$scan" "$start" "$deploy" "$start" "$shell" "$start" >"$six"
    make_replace_bundle six <"$six"
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" $((start + 10)) "$scan2" $((start + 10)) "$deploy2" $((start + 10)) "$shell2" $((start + 10)) |
        make_replace_bundle six_later
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" $((start + 10)) "$scan2" $((start - 10)) "$deploy2" $((start + 10)) "$shell2" $((start + 10)) |
        make_replace_bundle six_older_fourth
    command_keys_text "$new1" $((start + 10)) "$new2" $((start + 10)) "$new3" $((start + 10)) "$scan2" $((start + 10)) "$deploy2" $((start + 10)) "$shell2" $((start - 10)) |
        make_replace_bundle six_older_sixth
    command_keys_text "$new1" $((start + 10)) "$new2" $((start - 10)) "$new3" $((start + 10)) "$scan" "$start" "$deploy" "$start" "$shell" "$start" | make_replace_bundle six_older_second
    command_keys_text "$old1" "$start" "$old2" "$start" "$old3" "$start" "$scan" "$start" "$deploy" "$start" "$ZERO_DIGEST" "$start" | make_replace_bundle six_weak
    make_table_bundles "$six" "$table"
    sed 's/$/\r/' "$table" | make_replace_bundle bad_crlf
    sed '2s/  - /\t- /' "$table" | make_replace_bundle bad_tab
    with_bom <"$table" | make_replace_bundle bad_bom
    padded_to 2049 <"$table" | make_replace_bundle bad_oversize
    head -n 18 "$table" | make_replace_bundle bad_eighteen
    sed '$a\    actions: [update]' "$table" | make_replace_bundle bad_twenty
    sed 's/\[update\]/[update, change_policy]/' "$table" | make_replace_bundle bad_scope
    for name in "$HARNESS"/tree/bundles/r_*/; do bundle_digest "$name" >"${name%/}.digest"; done
}

padded_to() {
    local text
    text="$(cat)"
    printf '%s\n%*s' "$text" $(($1 - ${#text} - 1)) ''
}

duplicate_public_key() {
    awk '/public_key/ && !seen { seen = $0 } /public_key/ { print seen; next } { print }'
}

release_recipe() {
    mkdir -m 0700 "$HARNESS/recipe"
    ln -s "$COMMAND_TOOL" "$HARNESS/recipe/command_tool"
    { echo 'set -euo pipefail'; sed -n '/^### Make the keys /,/^### The file$/s/^    //p' "$REPO_DIR/deploy/agent-linux/README.md"; } >"$HARNESS/recipe.sh"
    (cd "$HARNESS/recipe" && PATH="$HARNESS/recipe:$PATH" bash "$HARNESS/recipe.sh") >"$HARNESS/recipe.log" 2>&1 || { tail -n 5 "$HARNESS/recipe.log" >&2; exit 1; }
}

release_text() {
    cat "$HARNESS/recipe/release-keys.yaml"
}

release_padded_to() {
    release_text
    head -c $(($1 - $(release_text | wc -c))) /dev/zero | tr '\0' '\n'
}

make_release_files() {
    local directory="$HARNESS/tree/release" short
    release_recipe
    mkdir -p "$directory" "$HARNESS/tree/sp ace"
    release_text >"$directory/keys.yaml"
    release_text >"$directory/k --x;y.yaml"
    release_text >"$HARNESS/tree/sp ace/keys.yaml"
    short="$(head -c 31 /dev/urandom | base64 -w0)"
    release_text | sed "s|public_key: .*|public_key: $short|" >"$directory/short.yaml"
    release_text | sed '1s/$/ #/' >"$directory/comment.yaml"
    release_padded_to "$RELEASE_CAP" >"$directory/cap.yaml"
    release_padded_to $((RELEASE_CAP + 1)) >"$directory/over.yaml"
    : >"$directory/empty.yaml"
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
issue_real_bundle
make_keys_bundle keys_routine_only head -n 7
make_keys_bundle keys_fourth fourth_key
make_keys_bundle keys_header sed '1s/^keys:$/keyz:/'
make_keys_bundle keys_routine_scope sed 's/\[ping, collect_status\]/[update]/'
make_keys_bundle keys_routine_wider sed 's/\[ping, collect_status\]/[ping, collect_status, update]/'
make_keys_bundle keys_policy_scope sed 's/\[change_policy\]/[update]/'
make_keys_bundle keys_class sed '9s/sensitive/routine/'
make_keys_bundle keys_bom with_bom
make_keys_bundle keys_crlf sed 's/$/\r/'
make_keys_bundle keys_utf16 utf16_of_three_keys
make_keys_bundle keys_nul sed '1s/$/\x00/'
make_keys_bundle keys_comment sed '1s/$/ #/'
make_keys_bundle keys_no_final_lf head -c -1
make_keys_bundle keys_extra_lf sed '$a\\'
printf '\n' >>"$HARNESS/tree/bundles/keys_extra_lf/command-keys.yaml"
make_keys_bundle keys_uppercase sed '4s/: .*/: '"$(printf 'A%.0s' {1..64})"'/'
make_keys_bundle keys_short_hex sed '4s/.$//'
make_keys_bundle keys_swapped sed 's/update-1/x/; s/policy-1/update-1/; s/- id: x/- id: policy-1/'
make_keys_bundle keys_duplicate duplicate_public_key
make_keys_bundle keys_equal_times sed '11s/: .*/: 1800000000/; 12s/: .*/: 1800000000/'
make_keys_bundle keys_shorter_after sed '11s/: .*/: 10/; 12s/: .*/: 9/'
make_keys_bundle keys_long_time sed '12s/: .*/: 10000000000000000000/'
make_keys_bundle keys_zero_time sed '11s/: .*/: 01/'
make_keys_bundle keys_oversize padded_to 2049
make_keys_bundle keys_empty head -c 0
make_keys_bundle keys_case cat
mv "$HARNESS/tree/bundles/keys_case/command-keys.yaml" "$HARNESS/tree/bundles/keys_case/Command-Keys.yaml"
make_keys_bundle keys_link cat
cp -r "$HARNESS/tree/bundles/issued" "$HARNESS/tree/bundles/keys_removed"
rm "$HARNESS/tree/bundles/keys_removed/command-keys.yaml"
cp -r "$HARNESS/tree/bundles/issued" "$HARNESS/tree/bundles/weak_key"
sed -i "10s/: .*/: $ZERO_DIGEST/" "$HARNESS/tree/bundles/weak_key/command-keys.yaml"
cp -r "$REAL_STAGE" "$HARNESS/tree/stages/real"
make_release_files
make_replace_bundles
cp "$TESTS_DIR/keys-cases.ps1" "$HARNESS/tree/keys-cases.ps1"
cp "$FILE_INSTALL" "$HARNESS/tree/install.ps1"
cp "$FILE_INSTALL" "$HARNESS/tree/sp ace/install.ps1"
cat >"$HARNESS/tree/defender.man" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events"><instrumentation><events>
<provider name="Microsoft-Windows-Windows Defender" guid="{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}" symbol="D" resourceFileName="C:\Program Files\Windows Defender\MpEvMsg.dll" messageFileName="C:\Program Files\Windows Defender\MpEvMsg.dll">
<channels><channel name="Microsoft-Windows-Windows Defender/Operational" chid="O" symbol="O" type="Operational" enabled="true" isolation="System"/></channels>
<events><event value="1116" symbol="E" channel="O" level="win:Warning"/></events>
</provider></events></instrumentation></instrumentationManifest>
EOF

root_made="$(vm "mkdir '$REMOTE_ROOT' -ErrorAction Stop | Out-Null; \
icacls.exe '$REMOTE_ROOT' /setowner '*S-1-5-32-544' | Out-Null; \
icacls.exe '$REMOTE_ROOT' /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null; \
'made=' + @(Get-ChildItem -Force '$REMOTE_ROOT').Count")"
[ "$root_made" = made=0 ] || { root_made=''; echo "bundle-test.sh: $REMOTE_ROOT was not made new and empty on the VM, nothing was copied" >&2; exit 1; }
scp -q -r "${SSH_OPTIONS[@]}" "$HARNESS/tree" "$WS_USER@$WS_ADDRESS:${REMOTE_TEST//\\//}"

GOOD_STAGE_DIGEST="$(sums_digest "$HARNESS/tree/stages/good")"
GOOD_BUNDLE_DIGEST="$(bundle_digest "$HARNESS/tree/bundles/good")"
readonly GOOD_STAGE_DIGEST GOOD_BUNDLE_DIGEST

run_script() {
    local script="$1"
    shift
    vm "$POWERSHELL -File '$script' $*; \"exit=\$LASTEXITCODE\"" >"$HARNESS/last.out" 2>&1 || true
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
for (\$i = 0; \$i -lt 60 -and -not ((Test-Path '$REMOTE_UNSAFE\\out.txt') -and [string](Get-Content '$REMOTE_UNSAFE\\out.txt' -Raw -ErrorAction SilentlyContinue) -match '\S.*\n'); \$i++) { Start-Sleep 1 }; \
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
expect "an enrol.yaml over 1024 bytes is refused" enrol_case oversize 'an input file is larger than 1024 bytes'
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
    "-Stage '\\\\localhost\\c\$\\Program Files\\ostyr-install' -Enrol '$REMOTE_TEST\\bundles\\good' -StageDigest '$GOOD_STAGE_DIGEST' -BundleDigest '$GOOD_BUNDLE_DIGEST'"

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

install_with() {
    local bundle="$1" digest="$2" script="${3:-install.ps1}"
    run_ps "$REMOTE_TEST\\$script" "$(arguments real "$bundle" "$REAL_DIGEST" "$digest")"
}

remote_keys_digest() {
    vm_ps '(Get-FileHash "C:\ProgramData\Ostyr\state\command-keys.yaml").Hash.ToLower()'
}

run_failure() {
    vm_ps '$line = ""; for ($i = 0; $i -lt '"$RUN_LOG_ATTEMPTS"' -and $line -eq ""; $i++) { Start-Sleep 1; $f = [System.IO.FileStream]::new("C:\ProgramData\Ostyr\state\agent.log", "Open", "Read", "ReadWrite, Delete"); $r = [System.IO.StreamReader]::new($f); $line = [string](@($r.ReadToEnd() -split "`n" | Where-Object { $_ -like "*agent run failed*" })[0]); $r.Dispose() }; [string](Get-Service OstyrAgent).Status; $line'
}

issued_bundle_installs() {
    local copy
    cleared || return 1
    install_with issued "$ISSUED_DIGEST"
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fxq "$KEYS_TAKEN" "$HARNESS/last.out" || return 1
    copy="$(sha256sum <"$HARNESS/tree/bundles/issued/command-keys.yaml" | cut -d' ' -f1)"
    [ "$(remote_keys_digest)" = "$copy" ] || return 1
    [ "$(vm_ps '[System.IO.File]::GetAccessControl("C:\ProgramData\Ostyr\state\command-keys.yaml").GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]"Owner,Access")')" = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)' ] || return 1
    ! grep -Fiq 'release keys' "$HARNESS/last.out" && release_absent || return 1
    run_failure >"$HARNESS/last.out"
    sed 's/^/     issued keys: /' "$HARNESS/last.out"
    grep -Fxq Running "$HARNESS/last.out" && grep -Fq 'agent run failed' "$HARNESS/last.out" && grep -Fq "$CONNECTION_FAILURE" "$HARNESS/last.out" &&
        ! grep -Fq "$KEYS_FAILURE" "$HARNESS/last.out"
}

recovery_actions_are_registered() {
    cleared || return 1
    install_real
    vm_ps 'sc.exe qfailure OstyrAgent; sc.exe qfailureflag OstyrAgent' >"$HARNESS/last.out"
    sed 's/^/     /' "$HARNESS/last.out"
    [ "$(grep -cF 'RESTART -- Delay = 60000 milliseconds.' "$HARNESS/last.out")" -eq 3 ] && [ "$(grep -c 'Delay = ' "$HARNESS/last.out")" -eq 3 ] &&
        grep -Eq 'RESET_PERIOD \(in seconds\) *: 86400$' "$HARNESS/last.out" && grep -Eq 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES: *TRUE' "$HARNESS/last.out"
}

weak_key_is_named_by_the_agent() {
    cleared || return 1
    install_with weak_key "$(bundle_digest "$HARNESS/tree/bundles/weak_key")"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the agent runs but refuses its command keys and sends nothing (reason in agent.log)' "$HARNESS/last.out" || return 1
    run_failure >"$HARNESS/last.out"
    sed 's/^/     weak key: /' "$HARNESS/last.out"
    grep -Fxq Running "$HARNESS/last.out" && grep -Fq "$KEYS_FAILURE" "$HARNESS/last.out" && ! grep -Fq "$CONNECTION_FAILURE" "$HARNESS/last.out" && cleared
}

six_keys_install() {
    cleared || return 1
    install_with r_six "$(cat "$HARNESS/tree/bundles/r_six.digest")"
    grep -Fq 'exit=0' "$HARNESS/last.out" && grep -Fxq "$KEYS_TAKEN" "$HARNESS/last.out" && [ "$(remote_keys_digest)" = "$(sha256sum <"$HARNESS/six.txt" | cut -d' ' -f1)" ] && cleared
}

four_files_install_no_key() {
    cleared || return 1
    install_with good "$GOOD_BUNDLE_DIGEST"
    grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(remote_keys_digest)" = "$(printf 'keys: []\n' | sha256sum | cut -d' ' -f1)" ] && cleared
}

swapped_keys_are_not_installed() {
    cleared || return 1
    vm_ps 'Copy-Item -Recurse "$t\bundles\issued" "$t\bundles\swap"; (Get-Content "$t\install.ps1") | ForEach-Object { if ($_ -ceq "    Build-Rendered") { "    [System.IO.File]::WriteAllText(`"$t\bundles\swap\command-keys.yaml`", `"planted`")" }; $_ } | Set-Content "$t\install-swap.ps1"' >/dev/null
    install_with swap "$ISSUED_DIGEST" install-swap.ps1
    grep -Fq 'exit=0' "$HARNESS/last.out" && [ "$(vm_ps '[System.IO.File]::ReadAllText("$t\bundles\swap\command-keys.yaml")')" = planted ] &&
        [ "$(remote_keys_digest)" = "$(sha256sum <"$HARNESS/tree/bundles/issued/command-keys.yaml" | cut -d' ' -f1)" ] && cleared
}

linked_keys_refused() {
    vm "Remove-Item '$REMOTE_TEST\\bundles\\keys_link\\command-keys.yaml'; \
cmd.exe /c mklink '$REMOTE_TEST\\bundles\\keys_link\\command-keys.yaml' '$REMOTE_TEST\\bundles\\issued\\command-keys.yaml' | Out-Null" >/dev/null
    enrol_case keys_link 'an input file is a reparse point'
}

keys_agent_installed() {
    if [ -z "${KEYS_AGENT:-}" ]; then
        cleared && install_with r_base "$(cat "$HARNESS/tree/bundles/r_base.digest")" && grep -Fq 'exit=0' "$HARNESS/last.out" && KEYS_AGENT=installed
    fi
}

keys_case() {
    keys_agent_installed || return 1
    vm_ps "subst.exe $KEYS_DRIVE \$t; & '$POWERSHELL_EXE' -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$KEYS_DRIVE\\keys-cases.ps1' -Root '$KEYS_DRIVE' -Script install.ps1 -Case '$1' 2>&1 | ForEach-Object { [string]\$_ }; subst.exe $KEYS_DRIVE /d" >"$HARNESS/last.out" 2>&1
    grep -Fxq "case $1: ok" "$HARNESS/last.out"
}

release_digest() {
    sha256sum <"$HARNESS/tree/$1" | cut -d' ' -f1
}

release_options() {
    printf '%s' "-ReleaseKeys '$REMOTE_TEST\\${1//\//\\}' -ReleaseKeysDigest '${2:-$(release_digest "$1")}'"
}

release_option_refused() {
    refuses "$1" "$(arguments good good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST") $2"
}

release_file_refused() {
    release_option_refused "$1" "$(release_options "$2" "${3:-$(release_digest release/keys.yaml)}")"
}

planted_release_refused() {
    local fragment="$1" path="$2" plan="$3"
    vm_ps "$plan" >/dev/null
    release_file_refused "$fragment" "$path"
}

install_with_release() {
    run_ps "${3:-$REMOTE_TEST\\install.ps1}" "$(real_arguments) $(release_options "$1" "${2:-}")"
}

release_placed() {
    [ "$(vm_ps "(Get-FileHash '$RELEASE_INSTALLED').Hash.ToLower()")" = "$1" ] &&
        [ "$(vm_ps "[System.IO.File]::GetAccessControl('$RELEASE_INSTALLED').GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]'Owner,Access')")" = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)' ]
}

release_absent() {
    [ "$(vm_ps "Test-Path '$RELEASE_INSTALLED'")" = False ]
}

release_installs() {
    local path="$1" script="${2:-$REMOTE_TEST\\install.ps1}" digest
    digest="$(release_digest "$path")"
    cleared || return 1
    install_with_release "$path" "$digest" "$script"
    sed 's/^/     release keys: /' "$HARNESS/last.out"
    grep -Fxq 'exit=0' "$HARNESS/last.out" && grep -Fxq "release keys: $RELEASE_INSTALLED SHA-256 $digest" "$HARNESS/last.out" &&
        grep -Fxq 'service OstyrAgent is running' "$HARNESS/last.out" && release_placed "$digest" && [ "$(state_line)" = True,True,True,False ] || return 1
    vm_ps "icacls.exe '$RELEASE_INSTALLED'" | sed 's/^/     /'
}

release_keys_install() {
    release_installs release/keys.yaml || return 1
    install_with_release release/keys.yaml
    grep -Fxq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a rerun is refused' "$HARNESS/last.out" && release_placed "$(release_digest release/keys.yaml)" || return 1
    cleared && release_absent
}

release_verifies_for_windows() {
    local signature
    signature="$("$COMMAND_TOOL" release-sign "$HARNESS/recipe/release.seed" windows 9.8.7 "$REAL_DIGEST" 4096)" &&
        [ "$("$COMMAND_TOOL" release-verify "$HARNESS/tree/release/keys.yaml" windows 9.8.7 "$REAL_DIGEST" 4096 "$signature" 2>"$HARNESS/last.out")" = 'accepted owner-2026' ] &&
        ! "$COMMAND_TOOL" release-verify "$HARNESS/tree/release/keys.yaml" linux 9.8.7 "$REAL_DIGEST" 4096 "$signature" >"$HARNESS/last.out" 2>&1
}

release_installs_then_clears() {
    release_installs "$@" && cleared
}

exe_refuses_release_file() {
    cleared || return 1
    install_with_release "$1"
    grep -Fxq 'exit=1' "$HARNESS/last.out" && grep -Fq "$RELEASE_REFUSED" "$HARNESS/last.out" && grep -Fq 'ostyr-install: the installer failed with exit code' "$HARNESS/last.out" &&
        [ "$(state_line)" = False,False,False,False ]
}

swapped_release_keys_are_not_installed() {
    cleared || return 1
    vm_ps 'Copy-Item "$t\release\keys.yaml" "$t\release\swap.yaml"; (Get-Content "$t\install.ps1") | ForEach-Object { if ($_ -ceq "    Build-Rendered") { "    [System.IO.File]::WriteAllText(`"$t\release\swap.yaml`", `"planted`")" }; $_ } | Set-Content "$t\install-swaprel.ps1"' >/dev/null
    install_with_release release/swap.yaml "$(release_digest release/keys.yaml)" "$REMOTE_TEST\\install-swaprel.ps1"
    grep -Fxq 'exit=0' "$HARNESS/last.out" && [ "$(vm_ps '[System.IO.File]::ReadAllText("$t\release\swap.yaml")')" = planted ] &&
        release_placed "$(release_digest release/keys.yaml)" && cleared
}

tampered_release_copy_refused() {
    cleared || return 1
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { if ($_ -ceq "    foreach (`$pair in `$pairs) {") { "    [System.IO.File]::WriteAllText([System.IO.Path]::Combine(`$path, `$RELEASE_KEYS_COPY_NAME), `"planted`")" }; $_ } | Set-Content "$t\install-tamper.ps1"' >/dev/null
    install_with_release release/keys.yaml '' "$REMOTE_TEST\\install-tamper.ps1"
    grep -Fxq 'exit=1' "$HARNESS/last.out" && grep -Fq 'a staged copy does not match its digest, nothing was installed' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

stopped_service_keeps_release_keys_until_uninstall() {
    cleared || return 1
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { $_.Replace("STATE_DIRECTORY '\''agent.yaml'\'' '\''agent.yaml'\''", "STATE_DIRECTORY '\''agent.yaml'\'' '\''settings.yaml'\''") } | Set-Content "$t\install-stop.ps1"' >/dev/null
    install_with_release release/keys.yaml '' "$REMOTE_TEST\\install-stop.ps1"
    sed 's/^/     stopped service: /' "$HARNESS/last.out"
    grep -Fxq 'exit=1' "$HARNESS/last.out" && grep -Fq 'did not reach Running' "$HARNESS/last.out" && [ "$(state_line)" = True,True,True,False ] &&
        release_placed "$(release_digest release/keys.yaml)" && [ "$(vm_ps 'Test-Path "C:\ProgramData\Ostyr\state\agent.key"')" = False ] && cleared && release_absent
}

cut_after_the_start_keeps_the_key() {
    cleared || return 1
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { if ($_ -ceq "    Write-Line `"service `$SERVICE_NAME is running`"") { "    throw `"cut`"" } else { $_ } } | Set-Content "$t\install-cut.ps1"' >/dev/null
    install_real "$REMOTE_TEST\\install-cut.ps1"
    grep -Fxq 'exit=1' "$HARNESS/last.out" && grep -Fq 'ostyr-install: cut' "$HARNESS/last.out" &&
        [ "$(vm_ps '[string](Get-Service OstyrAgent).Status + "," + (Test-Path "C:\ProgramData\Ostyr\state\agent.key")')" = Running,True ] && cleared
}

killed_after_the_exe_is_recovered() {
    cleared || return 1
    vm_ps '(Get-Content "$t\install.ps1") | ForEach-Object { if ($_ -ceq "    Install-Files") { "    [System.Diagnostics.Process]::GetCurrentProcess().Kill()" }; $_ } | Set-Content "$t\install-kill.ps1"' >/dev/null
    install_with_release release/keys.yaml '' "$REMOTE_TEST\\install-kill.ps1"
    [ "$(state_line)" = True,True,True,True ] && [ "$(vm_ps '[System.IO.Directory]::GetFiles(@(Get-ChildItem $t -Force -Filter ".ostyr-install-*")[0].FullName).Count')" = 3 ] || return 1
    vm_ps 'Get-ChildItem $t -Force -Filter ".ostyr-install-*" | Remove-Item -Recurse -Force' >/dev/null
    cleared && release_absent
}

unknown_argument_refused() {
    refuses "$UNKNOWN_ARGUMENT" "$(arguments good good "$GOOD_STAGE_DIGEST" "$GOOD_BUNDLE_DIGEST") $1"
}

uninstall_refuses() {
    local fragment="$1"
    shift
    run_ps "$REMOTE_TEST\\install.ps1" "$@"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq -- "$fragment" "$HARNESS/last.out" && [ "$(state_line)" = True,True,True,False ]
}

uninstall_refuses_other_arguments() {
    cleared || return 1
    install_real
    uninstall_refuses '-Uninstall takes no other argument' -Uninstall -ReleaseKeys 'C:\none.yaml' && uninstall_refuses '-Uninstall takes no other argument' -Uninstall -ReleaseKeysDigest "$ZERO_DIGEST" &&
        uninstall_refuses '-Uninstall takes no other argument' -Uninstall -ReleaseKeys "'\"\"'" && uninstall_refuses '-Uninstall takes no other argument' -Uninstall -ReleaseKeysDigest "'\"\"'" &&
        uninstall_refuses "$UNKNOWN_ARGUMENT" -Uninstall --release-keys x &&
        uninstall_refuses '-Uninstall takes no other argument' -Uninstall stray &&
        uninstall_refuses '-Uninstall takes no other argument' "$(real_arguments)" -Unins && cleared
}

script_file_link_refused() {
    cleared || return 1
    vm_ps 'cmd.exe /c mklink "$t\linked.ps1" "$t\install.ps1" | Out-Null' >/dev/null
    run_ps "$REMOTE_TEST\\linked.ps1" "$(real_arguments)"
    grep -Fq 'exit=1' "$HARNESS/last.out" && grep -Fq 'the script file is a reparse point' "$HARNESS/last.out" && [ "$(state_line)" = False,False,False,False ]
}

log_ps() {
    vm_ps "\$w = '$WEVTUTIL'; \$ch = '$DEFENDER_LOG'; \$k = '$STAND_IN_KEY'; $1"
}

log_size() {
    log_ps '([xml](& $w gl $ch /f:xml)).channel.logging.maxSize'
}

log_enabled() {
    log_ps '([xml](& $w gl $ch /f:xml)).channel.enabled'
}

new_log_record() {
    log_ps 'Add-MpPreference -ExclusionPath C:\ostyr-none; Start-Sleep 2; Remove-MpPreference -ExclusionPath C:\ostyr-none; $id = ""; for ($i = 0; $i -lt 30 -and -not $id; $i++) { Start-Sleep 1; $id = [string]([regex]::Match(((& $w qe $ch /c:1 /rd:true /f:xml) -join ""), "<EventRecordID>(\d+)<").Groups[1].Value) }; $id'
}

log_holds_record() {
    [[ "$1" =~ ^[0-9]+$ ]] && log_ps "(& \$w qe \$ch '/q:*[System[(EventRecordID=$1)]]' /f:xml) -join ''" | grep -Fq "<EventRecordID>$1</EventRecordID>"
}

set_log_size() {
    log_ps "& \$w sl \$ch /ms:$1" >/dev/null
    [ "$(log_size)" = "$1" ]
}

installed_saying() {
    install_real
    grep -Fxq 'exit=0' "$HARNESS/last.out" && [ "$(grep -F "$LOG_LINE" "$HARNESS/last.out")" = "$LOG_LINE $1" ] &&
        [ "$(vm_ps '[string](Get-Service OstyrAgent).Status + "," + (Test-Path "C:\ProgramData\Ostyr\state\agent.key")')" = Running,True ]
}

log_case() {
    local start="$1" end="$2" outcome="$3" record
    cleared && set_log_size "$start" || return 1
    record="$(new_log_record)"
    log_holds_record "$record" || return 1
    installed_saying "is $end bytes ($outcome)" && [ "$(log_size)" = "$end" ] && [ "$(log_enabled)" = true ] || return 1
    log_holds_record "$record" || return 1
    uninstall
    grep -Fxq 'exit=0' "$HARNESS/last.out" && ! grep -Fq "$LOG_LINE" "$HARNESS/last.out" && [ "$(log_size)" = "$end" ]
}

absent_log_is_named() {
    local named=0
    cleared && set_log_size "$DEFAULT_LOG_BYTES" || return 1
    log_ps '& $w um "$t\defender.man"; & $w gl $ch 2>&1 | Out-Null; "gl=$LASTEXITCODE"' | grep -Fxq 'gl=15007' &&
        installed_saying 'was NOT raised: wevtutil.exe gl failed with exit code 15007 (its own message is on stderr)' && named=1
    restore_defender_log
    [ "$named" -eq 1 ] && [ "$(log_size)" = "$DEFAULT_LOG_BYTES" ] && cleared
}

plant_stand_in() {
    log_ps "Copy-Item \$w \"\$t\\real.exe\" -Force; \$plain = (& \$w gl \$ch /f:xml) -join '|'; [System.IO.File]::WriteAllText(\"\$t\\stub.cmd\", \"@echo off\`r\`n$1\`r\`n\"); \
\$short = (New-Object -ComObject Scripting.FileSystemObject).GetFile(\"\$t\\stub.cmd\").ShortPath; New-Item -Force \$k | Out-Null; Set-ItemProperty \$k Debugger \"C:\\Windows\\System32\\cmd.exe /c \$short\"; 'same=' + (((& \$w gl \$ch /f:xml) -join '|') -ceq \$plain)"
}

stand_in_case() {
    local body="$1" same="$2" outcome="$3" named=0
    cleared && set_log_size "$DEFAULT_LOG_BYTES" || return 1
    plant_stand_in "$body" | grep -Fxq "same=$same" && installed_saying "$outcome" && named=1
    log_ps 'Remove-Item $k' >/dev/null
    [ "$named" -eq 1 ] && [ "$(log_size)" = "$DEFAULT_LOG_BYTES" ] && cleared
}

unstartable_wevtutil() {
    local named=0
    cleared && set_log_size "$DEFAULT_LOG_BYTES" || return 1
    log_ps 'New-Item -Force $k | Out-Null; Set-ItemProperty $k Debugger "$t\nothere.exe"' >/dev/null
    installed_saying 'was NOT raised: wevtutil.exe could not be run' && named=1
    log_ps 'Remove-Item $k' >/dev/null
    [ "$named" -eq 1 ] && cleared
}

readonly REAL_ANSWER='%~dp0real.exe %2 %3 %4'

expect "a keys file of three keys reaches the run of the staged exe" enrol_case r_newer 'failed to run'
expect "a keys file of six keys reaches the run of the staged exe" enrol_case r_six 'failed to run'
expect "a routine-only keys file is refused by name" enrol_case keys_routine_only 'holds the routine key only: rerun init.sh on the compose host and reissue the bundle'
expect "a keys file whose first line is not keys: is refused" enrol_case keys_header 'command-keys.yaml line 1 is not keys:'
expect "a keys file with a fourth key is refused" enrol_case keys_fourth 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines'
expect "a keys file giving the routine key update is refused" enrol_case keys_routine_scope 'command-keys.yaml line 7 is not the scope [ping, collect_status]'
expect "a keys file widening the routine key is refused" enrol_case keys_routine_wider 'command-keys.yaml line 7 is not the scope [ping, collect_status]'
expect "a keys file giving the policy key update is refused" enrol_case keys_policy_scope 'command-keys.yaml line 19 is not the scope [change_policy]'
expect "a keys file with the update key of the routine class is refused" enrol_case keys_class 'command-keys.yaml line 9 is not the class sensitive'
expect "a keys file with a byte order mark is refused" enrol_case keys_bom 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file with CRLF is refused" enrol_case keys_crlf 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file in UTF-16 is refused" enrol_case keys_utf16 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file with a NUL is refused" enrol_case keys_nul 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file with a comment is refused" enrol_case keys_comment 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file without a final LF is refused" enrol_case keys_no_final_lf 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines'
expect "a keys file with one more LF is refused" enrol_case keys_extra_lf 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines'
expect "a keys file with uppercase hex is refused" enrol_case keys_uppercase 'command-keys.yaml holds a byte outside the allowed set'
expect "a keys file with 63 hex digits is refused" enrol_case keys_short_hex 'command-keys.yaml line 4 is not a 64 hex digit public_key'
expect "a keys file with two keys swapped is refused" enrol_case keys_swapped 'command-keys.yaml line 8 is not the id update-1'
expect "a keys file naming one public key twice is refused" enrol_case keys_duplicate 'command-keys.yaml names one public key twice'
expect "a keys file with not_before equal to not_after is refused" enrol_case keys_equal_times 'command-keys.yaml not_before is not before not_after for update-1'
expect "a keys file with a shorter not_after is refused" enrol_case keys_shorter_after 'command-keys.yaml not_before is not before not_after for update-1'
expect "a keys file with a 20-digit time is refused" enrol_case keys_long_time 'command-keys.yaml line 12 is not a not_after'
expect "a keys file with a leading zero in a time is refused" enrol_case keys_zero_time 'command-keys.yaml line 11 is not a not_before'
expect "an empty keys file is refused" enrol_case keys_empty 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines'
expect "a keys file named in another case is refused" enrol_case keys_case 'the enrolment directory does not hold exactly its expected files'
expect "a keys file of 2049 bytes is refused" enrol_case keys_oversize 'an input file is larger than 2048 bytes'
expect "a keys file that is a symbolic link is refused" linked_keys_refused
expect "a five-file bundle whose keys file was removed is refused" refuses 'the enrolment bundle does not match the -BundleDigest given' \
    "$(arguments good keys_removed "$GOOD_STAGE_DIGEST" "$ISSUED_DIGEST")"
expect "a keys file added to a four-file bundle is refused" refuses 'the enrolment bundle does not match the -BundleDigest given' \
    "$(arguments good issued "$GOOD_STAGE_DIGEST" "$(bundle_digest "$HARNESS/tree/bundles/keys_removed")")"
expect "an unknown -ReleaseKeysFile is refused" unknown_argument_refused '-ReleaseKeysFile x'
expect "the Linux spelling --release-keys is refused" unknown_argument_refused '--release-keys x'
expect "a stray value is refused (it lands in -ReleaseKeys, alone)" release_option_refused "$RELEASE_PAIR" stray
expect "three stray values are refused" unknown_argument_refused 'stray stray stray'
expect "-ReleaseKeysFile beside a good digest is refused" unknown_argument_refused "-ReleaseKeysFile '$REMOTE_TEST\\release\\keys.yaml' -ReleaseKeysDigest '$(release_digest release/keys.yaml)'"
expect "-ReleaseKeys alone is refused" release_option_refused "$RELEASE_PAIR" "-ReleaseKeys '$REMOTE_TEST\\release\\keys.yaml'"
expect "-ReleaseKeysDigest alone is refused" release_option_refused "$RELEASE_PAIR" "-ReleaseKeysDigest '$(release_digest release/keys.yaml)'"
expect "an empty -ReleaseKeys alone is refused" release_option_refused "$RELEASE_PAIR" "-ReleaseKeys '\"\"'"
expect "an empty -ReleaseKeysDigest alone is refused" release_option_refused "$RELEASE_PAIR" "-ReleaseKeysDigest '\"\"'"
expect "both release keys options empty are refused" release_option_refused 'the release keys digest is not 64 lowercase hex digits' "-ReleaseKeys '\"\"' -ReleaseKeysDigest '\"\"'"
expect "an empty -ReleaseKeys with a good digest is refused" release_option_refused 'the -ReleaseKeys argument is missing or malformed' "-ReleaseKeys '\"\"' -ReleaseKeysDigest '$(release_digest release/keys.yaml)'"
expect "an empty -ReleaseKeysDigest with a good file is refused" release_option_refused 'the release keys digest is not 64 lowercase hex digits' "-ReleaseKeys '$REMOTE_TEST\\release\\keys.yaml' -ReleaseKeysDigest '\"\"'"
expect "an uppercase -ReleaseKeysDigest is refused" release_file_refused 'the release keys digest is not 64 lowercase hex digits' release/keys.yaml "${ZERO_DIGEST//0/A}"
expect "a wrong -ReleaseKeysDigest is refused" release_file_refused 'the release keys file does not match the digest given' release/keys.yaml "$ZERO_DIGEST"
expect "a release keys file one byte over the cap is refused" release_file_refused "the release keys file is larger than $RELEASE_CAP bytes" release/over.yaml "$(release_digest release/over.yaml)"
expect "a missing release keys file is refused" release_file_refused 'the release keys file is not a regular file' release/none.yaml
expect "a directory as the release keys file is refused" release_file_refused 'the release keys file is not a regular file' release
expect "a release keys path with .. is refused" release_file_refused 'the -ReleaseKeys path is not in its normal absolute form' release/../release/keys.yaml
expect "a release keys path with a trailing dot is refused" release_file_refused 'the -ReleaseKeys path is not in its normal absolute form' release/keys.yaml.
expect "the NUL device as the release keys file is refused" release_file_refused 'the -ReleaseKeys path is not in its normal absolute form' release/NUL
expect "a release keys path naming an alternate data stream is refused" release_file_refused 'the -ReleaseKeys argument is missing or malformed' release/keys.yaml:s
expect "a release keys path on a UNC share is refused" release_option_refused 'the -ReleaseKeys argument is missing or malformed' \
    "-ReleaseKeys '\\\\localhost\\c\$\\Program Files\\ostyr-install\\keys.yaml' -ReleaseKeysDigest '$ZERO_DIGEST'"
expect "a release keys path that tries to add an argument of the exe is refused" release_file_refused 'the release keys file is not a regular file' 'release/keys.yaml --release-keys x'
expect "a release keys path with a double quote is refused" release_option_refused 'the -ReleaseKeys argument is missing or malformed' \
    "-ReleaseKeys '$REMOTE_TEST\\release\\keys.yaml\\\"--x' -ReleaseKeysDigest '$ZERO_DIGEST'"
expect "a release keys file that is a symbolic link is refused" planted_release_refused 'the release keys file is a reparse point (a link or junction' release/link.yaml \
    'cmd.exe /c mklink "$t\release\link.yaml" "$t\release\keys.yaml"'
expect "a release keys file in a junction is refused" planted_release_refused 'the release keys directory is a reparse point' reljn/keys.yaml 'cmd.exe /c mklink /J "$t\reljn" "$t\release"'
expect "a release keys file below a junction is refused" planted_release_refused 'an ancestor of the release keys directory is a link, a junction or a mounted volume' treejn/release/keys.yaml 'cmd.exe /c mklink /J "$t\treejn" "$t"'
expect "a release keys file in a directory users can write is refused" planted_release_refused 'the release keys directory grants write access' relopen/keys.yaml \
    'Copy-Item -Recurse "$t\release" "$t\relopen"; icacls.exe "$t\relopen" /grant "*S-1-5-32-545:(OI)(CI)M"'
expect "a release keys file whose directory lets users add files is refused" planted_release_refused 'the release keys directory grants write access' reladd/keys.yaml \
    'Copy-Item -Recurse "$t\release" "$t\reladd"; icacls.exe "$t\reladd" /grant "*S-1-5-32-545:(WD)"'
expect "a release keys file users can write is refused" planted_release_refused 'the release keys file grants write access' release/open.yaml \
    'Copy-Item "$t\release\keys.yaml" "$t\release\open.yaml"; icacls.exe "$t\release\open.yaml" /grant "*S-1-5-32-545:(W)"'
expect "a release keys file owned by another principal is refused" planted_release_refused 'the release keys file is owned by a principal outside SYSTEM and Administrators' release/owned.yaml \
    'Copy-Item "$t\release\keys.yaml" "$t\release\owned.yaml"; icacls.exe "$t\release\owned.yaml" /setowner "*S-1-5-32-545"'
expect "a release keys file below a directory whose entries users can delete is refused" planted_release_refused 'an ancestor of the release keys directory grants write access' relanc/release/keys.yaml \
    'New-Item -ItemType Directory "$t\relanc"; Copy-Item -Recurse "$t\release" "$t\relanc\release"; icacls.exe "$t\relanc" /grant "*S-1-5-32-545:(DC)"'
expect "a valid release keys file reaches the run of the staged exe and nothing is installed" release_file_refused 'failed to run' release/keys.yaml
expect "the recipe's file is installed for SYSTEM and Administrators only, a rerun changes nothing, -Uninstall removes it" release_keys_install
expect "a signature made for windows is accepted with the recipe's file, for windows only" release_verifies_for_windows
expect "a script and a release keys file in a directory with a space install" release_installs_then_clears 'sp ace/keys.yaml' "$REMOTE_TEST\\sp ace\\install.ps1"
expect "a release keys file whose name looks like options installs as a file" release_installs_then_clears 'release/k --x;y.yaml'
expect "a release keys file of exactly the cap installs" release_installs_then_clears release/cap.yaml
expect "a release keys file with a 31-byte key is refused by the exe, nothing is left" exe_refuses_release_file release/short.yaml
expect "a release keys file with a forbidden character is refused by the exe, nothing is left" exe_refuses_release_file release/comment.yaml
expect "an empty release keys file is refused by the exe, nothing is left" exe_refuses_release_file release/empty.yaml
expect "a release keys file swapped after the check is not the one installed" swapped_release_keys_are_not_installed
expect "a staging copy of the release keys that changed is refused, nothing is left" tampered_release_copy_refused
expect "a service that does not run leaves release-keys.yaml and no agent key, -Uninstall clears both" stopped_service_keeps_release_keys_until_uninstall
expect "an install cut right after the service runs keeps its key" cut_after_the_start_keeps_the_key
expect "an installer killed after the exe leaves its staging copies, -Uninstall removes release-keys.yaml" killed_after_the_exe_is_recovered
expect "-Uninstall with an unknown name, a stray value or as an abbreviation beside the install arguments is refused, nothing removed" uninstall_refuses_other_arguments
expect "the bundle of issue-agent.sh installs, its keys file is placed byte for byte and the agent fails on the connection, not on the keys" issued_bundle_installs
for keys_name in "${KEYS_CASES[@]}"; do expect "-ReplaceKeys: $keys_name" keys_case "$keys_name"; done
expect "the service restarts three times 60 s apart with a reset period of a day, non-crash failures included" recovery_actions_are_registered
expect "a weak public key is installed, the service runs, the install says that the agent refuses its keys and agent.log names the file" weak_key_is_named_by_the_agent
expect "a bundle of six keys installs and the agent takes them" six_keys_install
expect "a four-file bundle installs keys: []" four_files_install_no_key
expect "a keys file swapped after the digest check is not the one installed" swapped_keys_are_not_installed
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
expect "defender log: 1 MiB is raised to 64 MiB, no event lost, and -Uninstall leaves it" log_case "$DEFAULT_LOG_BYTES" "$TARGET_LOG_BYTES" raised
expect "defender log: a size just below 64 MiB is raised" log_case 67043328 "$TARGET_LOG_BYTES" raised
expect "defender log: exactly 64 MiB is kept" log_case "$TARGET_LOG_BYTES" "$TARGET_LOG_BYTES" kept
expect "defender log: 128 MiB is kept, never lowered, no event lost" log_case 134217728 134217728 kept
expect "defender log: the largest size Windows takes is kept" log_case 9223372036854775807 9223372036854775807 kept
expect "defender log: an absent log is named with 15007 and the agent stays installed" absent_log_is_named
expect "defender log: a write that changes nothing is not called raised" stand_in_case "if %2==sl exit /b 0\`r\`n$REAL_ANSWER" True \
    'was NOT raised: the size read back is still too small'
expect "defender log: a refused write is named with its exit code" stand_in_case "if %2==sl exit /b 5\`r\`n$REAL_ANSWER" True \
    'was NOT raised: wevtutil.exe sl failed with exit code 5 (its own message is on stderr)'
expect "defender log: an answer with two sizes is refused" stand_in_case "$REAL_ANSWER\`r\`n$REAL_ANSWER" False \
    'was NOT raised: wevtutil.exe gl did not answer with exactly one maximum size'
expect "defender log: an answer with no size is refused" stand_in_case 'exit /b 0' False \
    'was NOT raised: wevtutil.exe gl did not answer with exactly one maximum size'
expect "defender log: a wevtutil.exe that cannot start gives the fixed line" unstartable_wevtutil

if [ "$failures" -ne 0 ]; then
    echo "bundle-test: $failures check(s) failed" >&2
    exit 1
fi
echo "bundle-test: all checks passed"
