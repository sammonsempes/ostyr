#!/usr/bin/env bash
# Usage: live.sh <lab-state-dir> <prepared-dir> <case> [out-dir]      (host side, on a finished `LAB_PROFILE=rd-build-win lab/up.sh <task>` whose proxy is stopped)
# <prepared-dir> holds tree.tar, vendor.tar, cargo-config.toml, epoch and tree/ as build.sh makes them (RD_WIN_PREPARED); vendor.tar must already sit on the VM.
# Cases: measure (two builds, digests printed, nothing delivered) | good <out-dir> (deliver) | sciter (a planted sciter.dll must stop the build before cargo)
# | untracked (an extra file in tree.tar must stop it) | swap <out-dir> (a delivered exe swapped afterwards must fail verify-output.sh) | strings <out-dir>
set -euo pipefail

readonly USAGE="usage: live.sh <lab-state-dir> <prepared-dir> <measure|good|sciter|untracked|swap|strings> [out-dir]"
readonly SWAP_BYTE_OFFSET=64
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly HERE

lab_state="$(realpath "${1:?$USAGE}")"
prepared="$(realpath "${2:?$USAGE}")"
case_name="${3:?$USAGE}"
out_dir="${4:-}"
read -r _ user address <"$lab_state/vms.txt"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

vm() {
    timeout 600 ssh -n "${ssh_options[@]}" "$user@$address" \
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $(printf '%s' "$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" |
        tr -d '\r' | LC_ALL=C tr -d '\000-\010\013-\037\177' | head -c 4000
}

expect_refusal() {
    local label="$1" needle="$2" log status=0
    shift 2
    log="$("$@" 2>&1)" || status=$?
    printf '%s\n' "$log" | tail -n 6
    [[ "$status" -ne 0 ]] || { echo "FAIL $label: the build was not refused"; exit 1; }
    grep -q "$needle" <<<"$log" || { echo "FAIL $label: the refusal does not name '$needle'"; exit 1; }
    echo "ok   $label refused: $needle"
}

run_build() {
    RD_WIN_PREPARED="$1" RD_WIN_SKIP_BIG=1 RD_WIN_RUNS=1 "$HERE/build.sh" "$lab_state" "${2:-$prepared/out}" measure
}

case "$case_name" in
measure) RD_WIN_PREPARED="$prepared" RD_WIN_SKIP_BIG=1 "$HERE/build.sh" "$lab_state" "$prepared/out" measure ;;
good) RD_WIN_PREPARED="$prepared" RD_WIN_SKIP_BIG=1 "$HERE/build.sh" "$lab_state" "${out_dir:?$USAGE}" ;;
sciter)
    trap 'vm "Remove-Item -Force C:\\rdinput\\sciter.dll -ErrorAction SilentlyContinue" >/dev/null' EXIT
    vm "New-Item -ItemType Directory -Force C:\\rdinput | Out-Null; Set-Content -Path C:\\rdinput\\sciter.dll -Value x" >/dev/null
    expect_refusal "planted sciter.dll" "sciter library present" run_build "$prepared"
    ;;
untracked)
    scratch="$(mktemp -d "$prepared/untracked.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    cp "$prepared/tree.tar" "$prepared/cargo-config.toml" "$prepared/epoch" "$scratch/"
    ln -s "$prepared/vendor.tar" "$scratch/vendor.tar"
    ln -s "$prepared/tree" "$scratch/tree"
    ln -s "$prepared/vendor" "$scratch/vendor"
    ln -s "$prepared/vendor-config.toml" "$scratch/vendor-config.toml"
    printf 'planted\n' >"$scratch/planted.txt"
    tar -C "$scratch" -rf "$scratch/tree.tar" planted.txt
    expect_refusal "untracked file in the tree" "the tree is not clean" run_build "$scratch" "$scratch/out"
    ;;
swap)
    exe="${out_dir:?$USAGE}/rustdesk.exe"
    "$HERE/verify-output.sh" "$out_dir"
    original="$(head -c "$SWAP_BYTE_OFFSET" "$exe" | tail -c 1 | od -An -tx1)"
    printf '\377' | dd of="$exe" bs=1 seek="$SWAP_BYTE_OFFSET" conv=notrunc status=none
    expect_refusal "swapped output (byte $SWAP_BYTE_OFFSET was $original)" "differs from the pin" "$HERE/verify-output.sh" "$out_dir"
    ;;
strings) "$HERE/verify-output.sh" "${out_dir:?$USAGE}" ;;
*) echo "$USAGE" >&2; exit 1 ;;
esac
