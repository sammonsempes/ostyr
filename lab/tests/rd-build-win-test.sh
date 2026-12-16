#!/usr/bin/env bash
# Usage: lab/tests/rd-build-win-test.sh
# No VM boots. Checks the pin file format, the per-profile egress allowlist (and that the global one is untouched), the proxy filter of the profile, the
# profile fields and quota, and the host fetch checks against file:// fixtures with a throwaway signing key, each check with a mutant that must fail it.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly PROFILE_EGRESS="$LAB_DIR/profiles/rd-build-win.egress"
readonly PROFILE_YAML="$LAB_DIR/profiles/rd-build-win.yaml"
readonly PINS_FILE="$LAB_DIR/rd-build-win-pins.env"
readonly FETCH="$LAB_DIR/rd-build-win-fetch.sh"
readonly EXPECTED_PROFILE_HOSTS="aka.ms
aomedia.googlesource.com
c.pki.goog
crl.microsoft.com
crl.pki.goog
crl.sectigo.com
crl.usertrust.com
crl2.microsoft.com
crl3.digicert.com
crl4.digicert.com
ctldl.windowsupdate.com
download.visualstudio.microsoft.com
ocsp.digicert.com
ocsp.pki.goog
ocsp.sectigo.com
ocsp.usertrust.com
oneocsp.microsoft.com
www.microsoft.com"
readonly EXPECTED_UNITS=4
readonly EXPECTED_ASSETS=46

mkdir -p "$REPO_DIR/target"
work="$(mktemp -d "$REPO_DIR/target/rd-build-win-test.XXXXXX")"
gnupg_home="$(mktemp -d "$REPO_DIR/target/gp.XXXXXX")"
trap 'gpgconf --homedir "$gnupg_home" --kill gpg-agent || true; rm -rf "$work" "$gnupg_home"' EXIT
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        log "ok   $description"
    else
        log "FAIL $description"
        failures=$((failures + 1))
    fi
}

fails() {
    ! "$@"
}

egress_set_is_pinned() {
    [[ "$(sort "$1")" == "$EXPECTED_PROFILE_HOSTS" ]]
}

global_is_untouched() {
    ! grep -qxF -f "$1" "$2"
}

host_allowed() {
    proxy_filter_regexes "$1" >"$work/regexes"
    grep -Eiq -f "$work/regexes" <<<"$2"
}

pins_are_well_formed() (
    # shellcheck source=../rd-build-win-pins.env
    source "$1"
    local entry digest
    for value in "$RDW_VS_BOOTSTRAPPER_SHA256" "$RDW_VS_CHANNEL_SHA256" "$RDW_MINGIT_SHA256" "$RDW_LLVM_SHA256" "$RDW_RUST_SHA256"; do
        [[ "$value" =~ ^[0-9a-f]{64}$ ]] || exit 1
    done
    [[ "$RDW_VS_BOOTSTRAPPER_THUMBPRINT" =~ ^[0-9A-F]{40}$ && "$RDW_RUST_KEY_FINGERPRINT" =~ ^[0-9A-F]{40}$ && "$RDW_VCPKG_COMMIT" =~ ^[0-9a-f]{40}$ ]] || exit 1
    [[ "${#RDW_VCPKG_ASSETS[@]}" -eq "$EXPECTED_ASSETS" ]] || exit 1
    for entry in "${RDW_VCPKG_ASSETS[@]}"; do
        read -r digest url <<<"$entry"
        [[ "$digest" =~ ^[0-9a-f]{128}$ && "$url" == https://* ]] || exit 1
    done
    [[ "$(printf '%s\n' "${RDW_VCPKG_ASSETS[@]}" | cut -d' ' -f1 | sort -u | wc -l)" -eq "$EXPECTED_ASSETS" ]]
)

expect "pin file is well formed" pins_are_well_formed "$PINS_FILE"
sed "s/^RDW_VS_CHANNEL_SHA256=\"./RDW_VS_CHANNEL_SHA256=\"Z/" "$PINS_FILE" >"$work/bad-pins.env"
expect "a malformed pin is refused" fails pins_are_well_formed "$work/bad-pins.env"

expect "the per-profile egress set is exactly the measured one" egress_set_is_pinned "$PROFILE_EGRESS"
{
    cat "$PROFILE_EGRESS"
    echo unmeasured.example.com
} >"$work/egress-extra"
expect "mutant: an unmeasured host in the profile list is refused" fails egress_set_is_pinned "$work/egress-extra"
expect "no profile host is in the global allowlist" global_is_untouched "$PROFILE_EGRESS" "$LAB_DIR/egress-allow.txt"
{
    cat "$LAB_DIR/egress-allow.txt"
    echo aka.ms
} >"$work/allow-extra"
expect "mutant: a profile host added to the global list is refused" fails global_is_untouched "$PROFILE_EGRESS" "$work/allow-extra"
expect "the global allowlist alone refuses aka.ms" fails host_allowed "$LAB_DIR/egress-allow.txt" aka.ms
expect "the profile list allows aka.ms" host_allowed "$PROFILE_EGRESS" aka.ms
expect "the profile list allows an OCSP host on port 80" host_allowed "$PROFILE_EGRESS" http://ocsp.pki.goog:80/
expect "the profile list refuses telemetry" fails host_allowed "$PROFILE_EGRESS" telemetry.visualstudio.microsoft.com
expect "the profile list refuses a suffix trick" fails host_allowed "$PROFILE_EGRESS" aka.ms.evil.test
expect "the profile list refuses the msys2 redirector" fails host_allowed "$PROFILE_EGRESS" mirror.msys2.org

expect "memory_gb 16 is a valid choice" validate_profile_choices "$PROFILE_YAML"
expect "the profile counts $EXPECTED_UNITS quota units" test "$(profile_units "$PROFILE_YAML")" -eq "$EXPECTED_UNITS"
expect "the profile has egress proxy" test "$(profile_egress "$PROFILE_YAML")" = proxy
expect "the profile VM name is valid" validate_profile_fields "$PROFILE_YAML"

mkdir -p "$work/files"
printf 'bootstrapper' >"$work/files/vs.exe"
printf 'channel' >"$work/files/channel"
printf 'mingit' >"$work/files/mingit.zip"
printf 'llvm' >"$work/files/llvm.exe"
printf 'rust' >"$work/files/rust.msi"
printf 'source' >"$work/files/src.tgz"
printf 'asset' >"$work/files/asset"
GNUPGHOME="$gnupg_home"
export GNUPGHOME
gpg --batch --quiet --passphrase '' --quick-generate-key "fixture <fixture@example.test>" ed25519 sign never 2>/dev/null
fingerprint="$(gpg --batch --with-colons --list-keys fixture | awk -F: '$1 == "fpr" && !seen {print $10; seen = 1}')"
gpg --batch --armor --export fixture >"$work/files/key.asc"
gpg --batch --armor --detach-sign --output "$work/files/rust.msi.asc" "$work/files/rust.msi" 2>/dev/null
unset GNUPGHOME
sum256() { sha256sum "$work/files/$1" | cut -d' ' -f1; }
sum512() { sha512sum "$work/files/$1" | cut -d' ' -f1; }

write_pins() {
    local rust_sha="$1" asset_sha="$2" key_fingerprint="$3"
    cat >"$work/pins.env" <<PINS
RDW_VS_BOOTSTRAPPER_URL="file://$work/files/vs.exe"
RDW_VS_BOOTSTRAPPER_SHA256="$(sum256 vs.exe)"
RDW_VS_CHANNEL_URL="file://$work/files/channel"
RDW_VS_CHANNEL_SHA256="$(sum256 channel)"
RDW_MINGIT_URL="file://$work/files/mingit.zip"
RDW_MINGIT_SHA256="$(sum256 mingit.zip)"
RDW_LLVM_URL="file://$work/files/llvm.exe"
RDW_LLVM_SHA256="$(sum256 llvm.exe)"
RDW_RUST_URL="file://$work/files/rust.msi"
RDW_RUST_SHA256="$rust_sha"
RDW_RUST_KEY_URL="file://$work/files/key.asc"
RDW_RUST_KEY_FINGERPRINT="$key_fingerprint"
RDW_VCPKG_ASSETS=("$asset_sha file://$work/files/asset")
PINS
    printf 'RD_ARCHIVE_URL="file://%s/files/src.tgz"\nRD_ARCHIVE_SHA256="%s"\n' "$work" "$(sum256 src.tgz)" >"$work/source-pins.env"
}

fetch_with() {
    rm -rf "$work/out"
    RD_WIN_PINS="$work/pins.env" RD_BUILD_PINS="$work/source-pins.env" "$FETCH" "$work/out" >/dev/null 2>"$work/fetch.err"
}

write_pins "$(sum256 rust.msi)" "$(sum512 asset)" "$fingerprint"
expect "fetch accepts matching pins and a valid signature" fetch_with
expect "fetch stores an asset under its SHA-512" test -f "$work/out/assetcache/$(sum512 asset)"
write_pins "$(sum256 rust.msi | tr 0-9a-f 1-9a-f0)" "$(sum512 asset)" "$fingerprint"
expect "mutant: an altered SHA-256 pin is refused" fails fetch_with
write_pins "$(sum256 rust.msi)" "$(sum512 asset | tr 0-9a-f 1-9a-f0)" "$fingerprint"
expect "mutant: an altered SHA-512 asset pin is refused" fails fetch_with
write_pins "$(sum256 rust.msi)" "$(sum512 asset)" "$(printf '%040d' 0)"
expect "mutant: an altered signer fingerprint is refused" fails fetch_with
mkdir -p "$work/fakebin"
real_curl="$(command -v curl)"
cat >"$work/fakebin/curl" <<FAKE
#!/usr/bin/env bash
count="\$(cat "$work/curl-count" 2>/dev/null || echo 0)"
echo \$((count + 1)) >"$work/curl-count"
if [[ -f "$work/curl-fail-always" ]] || ((count < \$(cat "$work/curl-fail-first" 2>/dev/null || echo 0))); then exit 22; fi
exec "$real_curl" "\$@"
FAKE
chmod +x "$work/fakebin/curl"
write_pins "$(sum256 rust.msi)" "$(sum512 asset)" "$fingerprint"
fetch_flaky() {
    rm -rf "$work/out" "$work/curl-count" "$work/curl-fail-always"
    printf '%s' "$1" >"$work/curl-fail-first"
    PATH="$work/fakebin:$PATH" RD_WIN_BACKOFF_SECONDS=0 fetch_with
}
expect "R7: a transport error on the first download is retried and the fetch passes" fetch_flaky 1
expect "R7: transport errors on every attempt fail closed" fails fetch_flaky 1000
expect "R7: the failure names the transport error" grep -q "transport error" "$work/fetch.err"

write_pins "$(sum256 rust.msi)" "$(sum512 asset)" "$fingerprint"
printf 'tampered' >"$work/files/rust.msi"
write_pins "$(sum256 rust.msi)" "$(sum512 asset)" "$fingerprint"
expect "mutant: a Rust MSI that the signature does not cover is refused" fails fetch_with

setup_script="$LAB_DIR/profiles/rd-build-win.setup.sh"
expect "every ssh and scp of the setup script runs under timeout" test "$(grep -cE '(^|[^a-z_])(ssh|scp) ' "$setup_script")" -eq "$(grep -cE 'timeout "\$[A-Z_]+" +(ssh|scp) ' "$setup_script")"
expect "the VM script calls no program by a bare name" fails grep -nE '(&|^) *(curl|icacls|net|tar|cmd)(\.exe)? ' "$LAB_DIR/rd-build-win-vm.ps1"
expect "no password reaches a command line or a file" fails grep -nE 'Out-File.*\$secret|-ArgumentList.*\$secret|/passwordreq:yes [^|]' "$LAB_DIR/rd-build-win-register.ps1"

proof_script="$LAB_DIR/rd-build-win-proof.ps1"
vm_script="$LAB_DIR/rd-build-win-vm.ps1"
for target in 'C:\rdb' 'C:\assetcache' 'C:\rdctl' 'C:\rdb\rd-build-win-start.ps1' 'C:\rdb\rd-build-win-vm.ps1' 'C:\rdctl\run.ps1'; do
    expect "the proof tests a write to $target" grep -qF "'$target'" "$proof_script"
    expect "the VM script requires 'write refused $target'" grep -qF "'write refused $target'" "$vm_script"
done
expect "the setup protects C:\rdb and C:\assetcache before the first copy" test "$(grep -n 'inheritance:r' "$setup_script" | head -1 | cut -d: -f1)" -lt "$(grep -n 'push "\$cache' "$setup_script" | head -1 | cut -d: -f1)"
expect "the acls stage protects the root and the asset cache" grep -qF 'foreach ($directory in $Root, $AssetCache) { Protect-Directory $directory' "$vm_script"
expect "mutant: a proof without the rdb write test fails the check" fails grep -qF "'C:\rdb\rd-build-win-start.ps1'" <(sed 's/rd-build-win-start.ps1//' "$proof_script")
expect "every stage but proof sets the machine-wide proxy and acls clears it" test "$(grep -c 'Set-MachineProxy \$' "$vm_script")" -eq 2
expect "the machine proxy also sets the .NET defaultProxy (WebClient engine ignores the registry proxy; WinINet needs the Connections blob)" grep -qF DefaultConnectionSettings "$vm_script"
expect "mutant: a script without the machine-wide proxy fails the check" fails grep -qF 'ProxySettingsPerUser' <(sed 's/ProxySettingsPerUser//' "$vm_script")

proxy_after_marker() {
    test "$(grep -n 'Set-MachineProxy \$true' "$1" | head -1 | cut -d: -f1)" -gt "$(grep -n 'already done' "$1" | head -1 | cut -d: -f1)"
}
printf 'if ($Stage -ne "proof") { Set-MachineProxy $true }\nif ($done) { "stage $Stage already done" }\n' >"$work/old-order.ps1"
expect "R8: the machine proxy is set only after the done-marker check" proxy_after_marker "$vm_script"
expect "R8 mutant: the old order (set before the marker check) fails the pin" fails proxy_after_marker "$work/old-order.ps1"

if ((failures > 0)); then cat "$work/fetch.err" >&2; fi
((failures == 0)) || die "$failures check(s) failed"
log "all rd-build-win checks passed"
