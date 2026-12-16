#!/usr/bin/env bash
# Usage: build.sh <lab-state-dir> <out-dir> [measure]      (on the host; the lab is `LAB_PROFILE=rd-build-win lab/up.sh <task>`, finished, its proxy stopped)
# Windows twin of deploy/rd-endpoint/build.sh. The host checks the series and every patch against SHA256SUMS, clones the pinned commit and hbb_common at
# its gitlink, vendors the crates (the VM has no egress), copies named files to C:\rdinput on the VM, and runs unit-build.ps1 twice (run1, run2: two
# different fixed paths). The VM asserts the toolchain, applies the series in a copy and builds as rdbuild. The exe of run 1 is copied back under a size
# cap, hashed on the host, and delivered only when both builds and the pin in SHA256SUMS are equal. `measure` builds and prints the digests but
# delivers nothing. RD_WIN_PREPARED=<dir of earlier work files> reuses them and RD_WIN_SKIP_BIG=1 skips the three big files already on the VM (time saving only). The first pin is made from a measure run. <out-dir> then holds rustdesk.exe, licences.tsv and source.tar.
set -euo pipefail

readonly USAGE="usage: build.sh <lab-state-dir> <out-dir> [measure]"
readonly COMMAND_TIMEOUT_SECONDS=1800
readonly COPY_TIMEOUT_SECONDS=3600
readonly RUN_TIMEOUT_SECONDS=7200
readonly RUN_DEADLINE_SECONDS=6600
readonly MAX_EXE_BYTES=134217728
readonly MAX_LOG_BYTES=4000
read -r -a RUNS <<<"${RD_WIN_RUNS:-1 2}"
readonly RUNS
readonly INPUT_DIR='C:\rdinput'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly LINUX="$HERE/../rd-endpoint"
readonly PATCH_SERIES="$HERE/patches/series-windows"
readonly SUMS="$HERE/SHA256SUMS"
readonly FEATURES_NOTE="inline"

lab_state="$(realpath "${1:?$USAGE}")"
out_dir="$(realpath -m "${2:?$USAGE}")"
mode="${3:-deliver}"
[[ "$mode" == deliver || "$mode" == measure ]] || { echo "$USAGE" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/../../lab/rd-build-pins.env"

die() {
    echo "rd-endpoint-windows-build: $*" >&2
    exit 1
}

read -r _ user address <"$lab_state/vms.txt" || die "no vms.txt in $lab_state"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=40
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

vm() {
    timeout "$RUN_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" \
        "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $(printf '%s' "$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" |
        tr -d '\r' | LC_ALL=C tr -d '\000-\010\013-\037\177' | head -c "$MAX_LOG_BYTES"
}

push() {
    local source="$1" name="$2"
    timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$source" "$user@$address:C:/rdinput/$name"
}

pinned() {
    awk -v name="$1" '$2 == name {print $1}' "$SUMS"
}

check_pins() {
    local digest name
    while read -r digest name; do
        [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS line refused: $name"
        [[ "$name" == rustdesk.exe ]] && continue
        [[ -f "$HERE/$name" && ! -L "$HERE/$name" ]] || [[ -f "$LINUX/$name" && ! -L "$LINUX/$name" ]] || die "$name is not a regular file"
        if [[ -f "$HERE/$name" ]]; then
            [[ "$(sha256sum "$HERE/$name" | cut -d' ' -f1)" == "$digest" ]] || die "$name differs from its pin"
        else
            [[ "$(sha256sum "$LINUX/$name" | cut -d' ' -f1)" == "$digest" ]] || die "$name (Linux file) differs from its pin"
        fi
    done <"$SUMS"
    "$HERE/tests/static-test.sh" >/dev/null || die "static-test.sh fails"
    echo "ok   series and patch pins"
}

prepare_tree() {
    local tree="$work/tree"
    git init -q "$tree"
    git -C "$tree" remote add origin "$RD_REPOSITORY_URL"
    timeout "$COMMAND_TIMEOUT_SECONDS" git -C "$tree" fetch -q --depth 1 origin "$RD_COMMIT" || die "commit $RD_COMMIT cannot be fetched"
    git -C "$tree" checkout -q --detach FETCH_HEAD
    [[ "$(git -C "$tree" rev-parse HEAD)" == "$RD_COMMIT" ]] || die "checked out another commit than $RD_COMMIT"
    timeout "$COMMAND_TIMEOUT_SECONDS" git -C "$tree" submodule update --init --depth 1 libs/hbb_common || die "hbb_common cannot be fetched"
    [[ -z "$(git -C "$tree" status --porcelain --ignored --untracked-files=all)" ]] || die "the tree is not clean"
    epoch="$(git -C "$tree" log -1 --format=%ct HEAD)"
    tar -C "$tree" -cf "$work/tree.tar" .
    (cd "$tree" && timeout "$COMMAND_TIMEOUT_SECONDS" cargo vendor --locked "$work/vendor" >"$work/vendor-config.toml" 2>/dev/null) || die "cargo vendor failed"
    tar -C "$work" -cf "$work/vendor.tar" vendor
    sed 's#^\(directory = \).*#\1"@VENDOR@"#' "$work/vendor-config.toml" >"$work/cargo-config.toml"
    echo "$epoch" >"$work/epoch"
    echo "ok   tree at $RD_COMMIT, epoch $epoch"
}

stage_inputs() {
    local name
    vm "New-Item -ItemType Directory -Force '$INPUT_DIR','$INPUT_DIR\\patches' | Out-Null; icacls.exe '$INPUT_DIR' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null" >/dev/null
    cut -d' ' -f1 "$PATCH_SERIES" | grep -v '^excluded$' >/dev/null
    grep -v '^excluded' "$PATCH_SERIES" >"$work/series-windows.txt"
    awk '{print $1"  "$2}' "$SUMS" >"$work/patch-digests.txt"
    for name in $(cut -d' ' -f1 "$work/series-windows.txt"); do push "$LINUX/patches/$name" "patches/$name"; done
    for name in tree.tar vendor.tar cargo-config.toml; do
        if [[ -z "${RD_WIN_SKIP_BIG:-}" ]]; then push "$work/$name" "$name"; fi
    done
    for name in series-windows.txt patch-digests.txt; do push "$work/$name" "$name"; done
    push "$HERE/toolchain.json" toolchain.json
    push "$HERE/run-build.ps1" run-build.ps1
    push "$HERE/unit-build.ps1" unit-build.ps1
    echo "ok   inputs on the VM"
}

run_one() {
    local run="$1" out
    out="$(vm "& 'C:\\rdinput\\unit-build.ps1' -Run $run -Epoch $epoch -DeadlineSeconds $RUN_DEADLINE_SECONDS")" || die "run $run failed: $out"
    printf '%s\n' "$out" >&2
    result="$(grep -o 'result ok [0-9a-f]\{64\} [0-9]*' <<<"$out" || true)"
    [[ -n "$result" ]] || die "run $run printed no result"
    digests+=("$(cut -d' ' -f3 <<<"$result")")
    echo "ok   run $run digest ${digests[-1]} in $(cut -d' ' -f4 <<<"$result") s"
}

fetch_exe() {
    local size copy="$out_dir/rustdesk.exe"
    size="$(vm "(Get-Item 'C:\\rdwork\\run1\\target\\release\\rustdesk.exe').Length" | tr -dc 0-9)"
    [[ -n "$size" && "$size" -le "$MAX_EXE_BYTES" ]] || die "rustdesk.exe size '$size' is over the cap $MAX_EXE_BYTES"
    timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$user@$address:C:/rdwork/run1/target/release/rustdesk.exe" "$copy"
    [[ "$(stat -c %s "$copy")" == "$size" ]] || { rm -f "$copy"; die "copied size differs"; }
    [[ "$(sha256sum "$copy" | cut -d' ' -f1)" == "${digests[0]}" ]] || { rm -f "$copy"; die "the copy differs from the digest the VM reported"; }
}

write_licences() {
    (cd "$work/tree" && timeout "$COMMAND_TIMEOUT_SECONDS" cargo metadata --offline --locked --format-version 1 --features "$FEATURES_NOTE" \
        --filter-platform x86_64-pc-windows-msvc >"$work/metadata.json") || die "cargo metadata failed"
    python3 -I - "$work/metadata.json" >"$out_dir/licences.tsv" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
used = {node["id"] for node in meta["resolve"]["nodes"]}
rows = sorted((p["name"], p["version"], p["license"] or "NONE:" + str(p["license_file"]), p["source"] or "path") for p in meta["packages"] if p["id"] in used)
print("name\tversion\tlicence\tsource")
for row in rows:
    print("\t".join(row))
PY
    tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -cf "$out_dir/source.tar" tree.tar vendor vendor-config.toml
    echo "ok   licences.tsv and source.tar $(sha256sum "$out_dir/source.tar" | cut -d' ' -f1)"
}

mkdir -p "$out_dir"
rm -f "$out_dir/rustdesk.exe"
digests=()
check_pins
if [[ -n "${RD_WIN_PREPARED:-}" ]]; then
    work="$(realpath "$RD_WIN_PREPARED")"
    epoch="$(cat "$work/epoch")"
else
    work="$(mktemp -d "$out_dir/.work.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    prepare_tree
fi
if [[ -z "${RD_WIN_SKIP_UNUSED:-}" ]]; then stage_inputs; fi
for run in "${RUNS[@]}"; do run_one "$run"; done
[[ "${#digests[@]}" -eq 2 || "$mode" == measure ]] || die "deliver needs both runs"
[[ "${#digests[@]}" -lt 2 || "${digests[0]}" == "${digests[1]}" ]] || die "the two builds differ: ${digests[0]} and ${digests[1]}"
if [[ "$mode" == measure ]]; then
    echo "rd-endpoint-windows-build: measure only, ${#digests[@]} run(s), digest ${digests[0]}, nothing delivered"
else
    pin="$(pinned rustdesk.exe)"
    [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS holds no pin for rustdesk.exe"
    [[ "${digests[0]}" == "$pin" ]] || die "build digest ${digests[0]} differs from the pin $pin"
    fetch_exe
    write_licences
    [[ "$(sha256sum "$out_dir/rustdesk.exe" | cut -d' ' -f1)" == "$pin" ]] || { rm -f "$out_dir/rustdesk.exe"; die "final file differs from the pin"; }
    echo "rd-endpoint-windows-build: ok, delivered rustdesk.exe sha256 $pin, equal to both builds and the pin"
fi
