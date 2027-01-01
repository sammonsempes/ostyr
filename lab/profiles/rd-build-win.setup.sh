#!/usr/bin/env bash
# Usage: lab/profiles/rd-build-win.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once the Windows VM `build` answers SSH: fetches every pinned file on the host (lab/rd-build-win-fetch.sh), copies them with
# lab/rd-build-win-vm.ps1 and the pins into the VM, runs the VM stages one remote call each (disk, verify, vs, rust, llvm, mingit, vcpkg-clone, source,
# vcpkg-install, user, acls), proves the lab proxy answers, stops the proxy on the host (the build has no egress) and proves it refuses, then runs the
# proof as the unprivileged build user. RD_WIN_KEEP_PROXY=1 keeps the proxy up (debugging), RD_WIN_TAMPER=<file> appends a byte to a pushed file and
# RD_WIN_THUMBPRINT replaces the pinned signer thumbprint (both for tests of the VM checks only).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly USAGE="usage: rd-build-win.setup.sh <lab-state-dir> <lab-prefix>"
readonly SSH_QUICK_TIMEOUT_SECONDS=300
readonly COPY_TIMEOUT_SECONDS=1800
readonly FETCH_TIMEOUT_SECONDS=3600
readonly STAGE_TIMEOUT_SECONDS=6000
readonly REMOTE_DIR="C:/rdb"
readonly REMOTE_CACHE="C:/assetcache"
readonly STAGES=(disk verify vs rust llvm mingit vcpkg-clone source vcpkg-install user acls)

lab_state="${1:?$USAGE}"
: "${2:?$USAGE}"
read -r _ user address < <(awk '$1 == "build"' "$lab_state/vms.txt")
[[ -n "${address:-}" ]] || die "vms.txt lacks the build VM"
bridge_address="${address%.*}.1"
here="$(dirname "${BASH_SOURCE[0]}")"
pins="${RD_WIN_PINS:-$here/../rd-build-win-pins.env}"
source_pins="${RD_BUILD_PINS:-$here/../rd-build-pins.env}"
# shellcheck source=../rd-build-win-pins.env
source "$pins"
# shellcheck source=../rd-build-pins.env
source "$source_pins"
report="$lab_state/rd-build-win-setup.txt"
: >"$report"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=40
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

note() {
    printf '%s\n' "$*" | tee -a "$report"
}

vm_stage() {
    local stage="$1" started
    started="$(date +%s)"
    note "stage $stage start $(date +%H:%M:%S)"
    timeout "$STAGE_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" \
        "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\rdb\\rd-build-win-vm.ps1 -Stage $stage" | tr -d '\r' | sed '/^<Objs/d' | tee -a "$report"
    note "stage $stage done in $(($(date +%s) - started)) s"
}

vm_powershell() {
    timeout "$SSH_QUICK_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" \
        "powershell -NoProfile -NonInteractive -EncodedCommand $(printf '%s' "$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" | tr -d '\r'
}

push() {
    timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$@"
}

control_exit() {
    vm_powershell "& 'C:\\Windows\\System32\\curl.exe' --silent --head --max-time 20 --proxy 'http://$bridge_address:$PROXY_PORT' --output NUL https://github.com/; \$LASTEXITCODE" | tail -n 1
}

fetch_started="$(date +%s)"
cache="$lab_state/rd-build-win-cache"
timeout "$FETCH_TIMEOUT_SECONDS" "$here/../rd-build-win-fetch.sh" "$cache" >/dev/null
note "host fetch done in $(($(date +%s) - fetch_started)) s"
if [[ -n "${RD_WIN_TAMPER:-}" ]]; then printf 'x' >>"$cache/$RD_WIN_TAMPER"; fi

thumbprint="${RD_WIN_THUMBPRINT:-$RDW_VS_BOOTSTRAPPER_THUMBPRINT}"
files_json="$(jq -n \
    --arg bootstrapper "$RDW_VS_BOOTSTRAPPER_SHA256" --arg channel "$RDW_VS_CHANNEL_SHA256" --arg mingit "$RDW_MINGIT_SHA256" \
    --arg llvm "$RDW_LLVM_SHA256" --arg rust "$RDW_RUST_SHA256" --arg source "$RD_ARCHIVE_SHA256" \
    '[{name: "vs_BuildTools.exe", algorithm: "SHA256", digest: $bootstrapper}, {name: "VisualStudio.17.Release.chman", algorithm: "SHA256", digest: $channel},
      {name: "MinGit.zip", algorithm: "SHA256", digest: $mingit}, {name: "LLVM.exe", algorithm: "SHA256", digest: $llvm},
      {name: "rust.msi", algorithm: "SHA256", digest: $rust}, {name: "src.tgz", algorithm: "SHA256", digest: $source}]')"
assets_json="$(printf '%s\n' "${RDW_VCPKG_ASSETS[@]}" | cut -d' ' -f1 | jq -R . | jq -s .)"
components_json="$(printf '%s\n' "${RDW_VS_COMPONENTS[@]}" | jq -R . | jq -s .)"
jq -n --arg proxy "$bridge_address:$PROXY_PORT" --argjson files "$files_json" --argjson assets "$assets_json" --argjson components "$components_json" \
    --arg thumbprint "$thumbprint" --arg signer "$RDW_VS_BOOTSTRAPPER_SIGNER" --arg msvc "$RDW_MSVC_VERSION" --arg clVersion "$RDW_CL_FILE_VERSION" \
    --arg sdk "$RDW_SDK_VERSION" --arg mingit "$RDW_MINGIT_VERSION" --arg gitVersion "$RDW_MINGIT_GIT_VERSION" --arg llvm "$RDW_LLVM_VERSION" --arg rust "$RDW_RUST_VERSION" \
    --arg vcpkgUrl "$RDW_VCPKG_URL" --arg vcpkgCommit "$RDW_VCPKG_COMMIT" --arg triplet "$RDW_VCPKG_TRIPLET" \
    '$ARGS.named' >"$lab_state/rd-build-win-pins.json"

copy_started="$(date +%s)"
vm_powershell "New-Item -ItemType Directory -Force C:\\rdb, C:\\assetcache | Out-Null; foreach (\$directory in 'C:\\rdb', 'C:\\assetcache') { & 'C:\\Windows\\System32\\icacls.exe' \$directory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }" >/dev/null
for name in vs_BuildTools.exe VisualStudio.17.Release.chman MinGit.zip LLVM.exe rust.msi src.tgz; do
    push "$cache/$name" "$user@$address:$REMOTE_DIR/$name"
done
push "$here/../rd-build-win-vm.ps1" "$here/../rd-build-win-register.ps1" "$here/../rd-build-win-proof.ps1" "$here/../rd-build-win-start.ps1" "$user@$address:$REMOTE_DIR/"
push "$lab_state/rd-build-win-pins.json" "$user@$address:$REMOTE_DIR/pins.json"
push -r "$cache/assetcache/." "$user@$address:$REMOTE_CACHE/"
note "copy to the VM done in $(($(date +%s) - copy_started)) s"

for stage in "${STAGES[@]}"; do
    vm_stage "$stage"
done

task_id="${lab_state##*/}"
if [[ -z "${RD_WIN_KEEP_PROXY:-}" ]]; then
    before="$(control_exit)"
    note "control through the proxy before the stop: curl exit $before"
    [[ "$before" == "0" ]] || die "the positive control through the lab proxy failed (curl exit $before)"
    proxy_stop "$task_id"
    note "proxy unit after the stop: $(systemctl is-active "$(proxy_unit "$task_id")" || true)"
    after="$(control_exit)"
    note "control through the proxy after the stop: curl exit $after"
    [[ "$after" != "0" ]] || die "the VM still reaches the Internet after the proxy stop"
fi
vm_stage proof
free_bytes="$(vm_powershell "(Get-Volume -DriveLetter C).SizeRemaining")"
note "C: free bytes $free_bytes"
note "rd-build-win: ready"
log "rd-build-win ready on $address: VS Build Tools, Rust $RDW_RUST_VERSION, LLVM, MinGit, vcpkg (offline installed), user rdbuild"
