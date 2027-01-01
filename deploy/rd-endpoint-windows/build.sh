#!/usr/bin/env bash
# Usage: build.sh <lab-state-dir> <out-dir> [measure]      (on the host; the lab is `LAB_PROFILE=rd-build-win lab/up.sh <task>`, finished, its proxy stopped)
# Windows twin of deploy/rd-endpoint/build.sh. The host checks the series and every patch against SHA256SUMS, clones the pinned commit and hbb_common at
# its gitlink, vendors the crates (the VM has no egress), copies named files to C:\rdinput on the VM, and runs unit-build.ps1 twice (run1, run2: two
# different fixed paths). The VM asserts the toolchain, applies the series in a copy and builds as rdbuild. The exe of run 1 is copied back under a size
# cap, hashed on the host, and delivered only when both builds and the pin in SHA256SUMS are equal. `measure` builds and prints the digests but
# delivers nothing. RD_WIN_REUSE=1 hashes the exes the VM already holds from a measure run instead of building again. RD_WIN_PREPARED=<dir of earlier work files> reuses them and RD_WIN_SKIP_BIG=1 skips vendor.tar when already on the VM (time saving only). The first pin is made from a measure run. <out-dir> then holds rustdesk.exe, licences.tsv and source.tar.
set -euo pipefail

readonly USAGE="usage: build.sh <lab-state-dir> <out-dir> [measure|licences|mutant]  (mutant: RD_WIN_DROP=<NNNN> builds the series without that patch once and fetches rustdesk-drop-<NNNN>.exe)"
readonly COMMAND_TIMEOUT_SECONDS=1800
readonly COPY_TIMEOUT_SECONDS=3600
readonly RUN_TIMEOUT_SECONDS=7200
readonly RUN_DEADLINE_SECONDS=6600
readonly MAX_EXE_BYTES=134217728
readonly MAX_LOG_BYTES=4000
readonly MAX_GIT_SOURCE_BYTES=67108864
read -r -a RUNS <<<"${RD_WIN_RUNS:-1 2}"
readonly INPUT_DIR='C:\rdinput'
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly LINUX="$HERE/../rd-endpoint"
readonly PATCH_SERIES="$HERE/patches/series-windows"
readonly SUMS="$HERE/SHA256SUMS"
readonly ALLOWLIST="$HERE/licence-allowlist.tsv"
readonly GIT_SOURCES="$HERE/vcpkg-git-sources.tsv"

lab_state="$(realpath "${1:?$USAGE}")"
out_dir="$(realpath -m "${2:?$USAGE}")"
mode="${3:-deliver}"
[[ "$mode" == deliver || "$mode" == measure || "$mode" == licences || "$mode" == mutant ]] || { echo "$USAGE" >&2; exit 1; }
# shellcheck source=/dev/null
source "$HERE/../../lab/rd-build-pins.env"
# shellcheck source=/dev/null
source "$HERE/../../lab/rd-build-win-pins.env"
readonly DUMPBIN="C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\$RDW_MSVC_VERSION\\bin\\Hostx64\\x64\\dumpbin.exe"

die() {
    echo "rd-endpoint-windows-build: $*" >&2
    exit 1
}

read -r _ user address <"$lab_state/vms.txt" || die "no vms.txt in $lab_state"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=40
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

vm() {
    local max_bytes="${VM_MAX_BYTES:-$MAX_LOG_BYTES}"
    timeout "$RUN_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" \
        "$POWERSHELL -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $(printf '%s' "$1" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" |
        tr -d '\r' | LC_ALL=C tr -d '\000-\010\013-\037\177' | head -c "$max_bytes"
}

push() {
    local source="$1" name="$2"
    timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$source" "$user@$address:C:/rdinput/$name"
}

patch_path() {
    if [[ "$1" == 1* ]]; then echo "$HERE/patches/$1"; else echo "$LINUX/patches/$1"; fi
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
    grep -v '^excluded' "$PATCH_SERIES" | grep -v -e "^${RD_WIN_DROP:-no-such-patch}-" >"$work/series-windows.txt"
    awk '{print $1"  "$2}' "$SUMS" >"$work/patch-digests.txt"
    for name in $(cut -d' ' -f1 "$work/series-windows.txt"); do push "$(patch_path "$name")" "patches/$name"; done
    for name in tree.tar cargo-config.toml; do push "$work/$name" "$name"; done
    if [[ -z "${RD_WIN_SKIP_BIG:-}" ]]; then push "$work/vendor.tar" vendor.tar; fi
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

reuse_one() {
    local run="$1" digest
    digest="$(vm "(Get-FileHash -Algorithm SHA256 'C:\\rdwork\\out$run\\rustdesk.exe').Hash.ToLowerInvariant()" | tr -dc 0-9a-f)"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "run $run left no rustdesk.exe on the VM"
    digests+=("$digest")
    echo "ok   run $run digest $digest (rehashed on the VM, no rebuild)"
}

fetch_exe() {
    local size copy="${1:-$out_dir/rustdesk.exe}"
    size="$(vm "(Get-Item 'C:\\rdwork\\out1\\rustdesk.exe').Length" | tr -dc 0-9)"
    [[ -n "$size" && "$size" -le "$MAX_EXE_BYTES" ]] || die "rustdesk.exe size '$size' is over the cap $MAX_EXE_BYTES"
    timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$user@$address:C:/rdwork/out1/rustdesk.exe" "$copy"
    [[ "$(stat -c %s "$copy")" == "$size" ]] || { rm -f "$copy"; die "copied size differs"; }
    [[ "$(sha256sum "$copy" | cut -d' ' -f1)" == "${digests[0]}" ]] || { rm -f "$copy"; die "the copy differs from the digest the VM reported"; }
}

check_dependents() {
    local listing
    listing="$(vm "& '$DUMPBIN' /dependents 'C:\\rdwork\\out1\\rustdesk.exe'")"
    printf '%s\n' "$listing" >&2
    grep -qi '\.dll' <<<"$listing" || die "dumpbin printed no dependents"
    ! grep -qi 'sciter' <<<"$listing" || die "rustdesk.exe imports a Sciter library"
    echo "ok   dumpbin /dependents lists no Sciter import"
}

compare_headers() {
    local script report
    script="\$dumpbin = '$DUMPBIN'
"'$keep = "time date stamp|GUID|Age|coffgrp|repro|Debug Directories|Time"
$one = (& $dumpbin /headers "C:\\rdwork\\out1\\rustdesk.exe") | Select-String -Pattern $keep | ForEach-Object { $_.Line.Trim() }
$two = (& $dumpbin /headers "C:\\rdwork\\out2\\rustdesk.exe") | Select-String -Pattern $keep | ForEach-Object { $_.Line.Trim() }
"headers lines run1 $($one.Count) run2 $($two.Count)"
$one | Select-Object -First 12
if (($one -join "|") -ne ($two -join "|")) { "headers DIFFER"; Compare-Object $one $two | Select-Object -First 10 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" } } else { "headers equal" }'
    report="$(vm "$script")"
    printf '%s\n' "$report" >&2
    grep -q 'time date stamp' <<<"$report" || die "dumpbin /headers printed no time date stamp"
    grep -q '^headers equal$' <<<"$report" || die "the PE time stamp or debug GUID of the two builds differ"
    echo "ok   dumpbin /headers: time date stamp and debug GUID equal in both builds"
}

write_vcpkg_licences() {
    local script
    script='$share = "C:\\vcpkg\\installed\\x64-windows-static\\share"
$versions = @{}
foreach ($line in (& "C:\\vcpkg\\vcpkg.exe" list "--x-install-root=C:\\vcpkg\\installed")) { $f = $line -split "\s+"; if ($f[0] -notmatch "\[") { $versions[($f[0] -split ":")[0]] = $f[1] } }
"port`tversion`tfirst licence line`tcopyright sha256"
foreach ($dir in Get-ChildItem $share -Directory | Sort-Object Name) {
    $file = Join-Path $dir.FullName "copyright"
    if (Test-Path $file) {
        $first = (Get-Content $file | Where-Object { $_.Trim() -ne "" } | Select-Object -First 1).Trim()
        "$($dir.Name)`t$($versions[$dir.Name])`t$first`t$((Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant())"
    }
}
"ffmpeg configuration`t" + ((Select-String -Path "C:\\vcpkg\\buildtrees\\ffmpeg\\x64-windows-static-rel\\config.h" -Pattern "define FFMPEG_CONFIGURATION").Line)
"ffmpeg licence`t" + ((Select-String -Path "C:\\vcpkg\\buildtrees\\ffmpeg\\x64-windows-static-rel\\config.h" -Pattern "define FFMPEG_LICENSE").Line)'
    VM_MAX_BYTES=60000 vm "$script" >"$out_dir/vcpkg-licences.tsv"
    [[ "$(wc -l <"$out_dir/vcpkg-licences.tsv")" -ge 10 ]] || die "vcpkg-licences.tsv holds too few lines"
    grep -q '^ffmpeg	' "$out_dir/vcpkg-licences.tsv" || die "vcpkg-licences.tsv has no ffmpeg line"
    grep -q '^ffmpeg configuration	' "$out_dir/vcpkg-licences.tsv" || die "vcpkg-licences.tsv has no ffmpeg configuration"
}

stage_vcpkg_sources() {
    local digest url count=0
    mkdir -p "$work/vcpkg-assets"
    : >"$work/vcpkg-assets.tsv"
    for entry in "${RDW_VCPKG_ASSETS[@]}"; do
        read -r digest url <<<"$entry"
        [[ -f "$lab_state/rd-build-win-cache/assetcache/$digest" ]] || die "vcpkg asset $digest is missing from the lab cache"
        [[ "$(sha512sum "$lab_state/rd-build-win-cache/assetcache/$digest" | cut -d' ' -f1)" == "$digest" ]] || die "vcpkg asset $digest differs from its SHA-512"
        cp "$lab_state/rd-build-win-cache/assetcache/$digest" "$work/vcpkg-assets/$digest"
        printf '%s\t%s\n' "$digest" "$url" >>"$work/vcpkg-assets.tsv"
        count=$((count + 1))
    done
    echo "ok   $count vcpkg source archives staged, each equal to its SHA-512"
}

stage_git_sources() {
    local port file digest repository ref size copy count=0
    while IFS=$'\t' read -r port file digest repository ref; do
        [[ "$port" != port ]] || continue
        [[ "$port" =~ ^[a-z0-9-]+$ && "$file" =~ ^[a-z0-9.-]+\.tar\.gz$ && "$digest" =~ ^[0-9a-f]{128}$ && "$ref" =~ ^[0-9a-f]{40}$ ]] || die "vcpkg-git-sources.tsv line refused: $port"
        size="$(vm "(Get-Item -LiteralPath 'C:\\vcpkg\\downloads\\$file').Length" | tr -dc 0-9)"
        [[ -n "$size" && "$size" -le "$MAX_GIT_SOURCE_BYTES" ]] || die "vcpkg source $file has size '$size', over the cap $MAX_GIT_SOURCE_BYTES"
        copy="$work/vcpkg-assets/$digest"
        timeout "$COPY_TIMEOUT_SECONDS" scp -q "${ssh_options[@]}" "$user@$address:C:/vcpkg/downloads/$file" "$copy"
        [[ "$(stat -c %s "$copy")" == "$size" ]] || { rm -f "$copy"; die "copied size of $file differs"; }
        [[ "$(sha512sum "$copy" | cut -d' ' -f1)" == "$digest" ]] || { rm -f "$copy"; die "vcpkg source $file differs from its pinned SHA-512"; }
        printf '%s\tgit:%s#%s\n' "$digest" "$repository" "$ref" >>"$work/vcpkg-assets.tsv"
        count=$((count + 1))
    done <"$GIT_SOURCES"
    [[ "$count" -ge 2 ]] || die "vcpkg-git-sources.tsv names fewer than aom and libyuv"
    echo "ok   $count vcpkg git source archives (aom, libyuv) staged, each equal to its pinned SHA-512"
}

patch_listing_path() {
    if [[ "$1" == 1* ]]; then echo "rd-endpoint-windows/patches/$1"; else echo "rd-endpoint/patches/$1"; fi
}

check_source_listing() {
    local tarball="$1" listing entry name
    listing="$(tar -tf "$tarball")" || die "cannot list $tarball"
    for entry in tree.tar vendor-config.toml vcpkg-assets.tsv rd-endpoint-windows/build.sh rd-endpoint-windows/run-build.ps1 \
        rd-endpoint-windows/unit-build.ps1 rd-endpoint-windows/verify-output.sh rd-endpoint-windows/toolchain.json rd-endpoint-windows/SHA256SUMS \
        rd-endpoint-windows/licence-allowlist.tsv rd-endpoint-windows/vcpkg-git-sources.tsv rd-endpoint-windows/patches/series-windows \
        rd-endpoint/patches/series; do
        grep -qxF "$entry" <<<"$listing" || die "source.tar lacks $entry"
    done
    for name in $(grep -v '^excluded' "$PATCH_SERIES" | cut -d' ' -f1); do
        grep -qxF "$(patch_listing_path "$name")" <<<"$listing" || die "source.tar lacks the patch $name"
    done
    for name in $(awk -F'\t' 'NR > 1 {print $3}' "$GIT_SOURCES"); do
        grep -qxF "vcpkg-assets/$name" <<<"$listing" || die "source.tar lacks the vcpkg git source $name"
    done
}

write_source_tar() {
    local dir="$work/source-root" name
    rm -rf "$dir"
    mkdir -p "$dir/rd-endpoint-windows/patches" "$dir/rd-endpoint/patches"
    for name in build.sh run-build.ps1 unit-build.ps1 verify-output.sh toolchain.json SHA256SUMS README.md licence-allowlist.tsv vcpkg-git-sources.tsv; do
        cp "$HERE/$name" "$dir/rd-endpoint-windows/$name"
    done
    cp "$PATCH_SERIES" "$dir/rd-endpoint-windows/patches/series-windows"
    cp "$LINUX/patches/series" "$dir/rd-endpoint/patches/series"
    for name in $(grep -v '^excluded' "$PATCH_SERIES" | cut -d' ' -f1); do cp "$(patch_path "$name")" "$dir/$(patch_listing_path "$name")"; done
    tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -cf "$out_dir/source.tar" tree.tar vendor vendor-config.toml \
        vcpkg-assets vcpkg-assets.tsv -C "$dir" rd-endpoint-windows rd-endpoint
    check_source_listing "$out_dir/source.tar"
}

write_licences() {
    (cd "$work/tree" && timeout "$COMMAND_TIMEOUT_SECONDS" cargo metadata --offline --locked --format-version 1 \
        --filter-platform x86_64-pc-windows-msvc >"$work/metadata.json") || die "cargo metadata failed"
    python3 -I - "$work/metadata.json" "$ALLOWLIST" >"$out_dir/licences.tsv" <<'PY' || die "a crate has an unknown licence and no allowlist entry with evidence"
import json, sys
meta = json.load(open(sys.argv[1]))
allowed = {}
for line in open(sys.argv[2]):
    fields = line.rstrip("\n").split("\t")
    if len(fields) == 3 and fields[2].strip() and not line.startswith("name\t"):
        allowed[(fields[0], fields[1])] = fields[2]
used = {node["id"] for node in meta["resolve"]["nodes"]}
rows = sorted((p["name"], p["version"], p["license"] or "NONE:" + str(p["license_file"]), p["source"] or "path") for p in meta["packages"] if p["id"] in used)
unknown = [row for row in rows if row[2].startswith("NONE:") and (row[0], row[1]) not in allowed]
if unknown:
    sys.exit("unknown licence, no allowlist entry with evidence: " + ", ".join(row[0] + " " + row[1] for row in unknown))
print("name\tversion\tlicence\tsource")
for row in rows:
    print("\t".join(row))
PY
    write_vcpkg_licences
    stage_vcpkg_sources
    stage_git_sources
    write_source_tar
    echo "ok   licences.tsv and source.tar $(sha256sum "$out_dir/source.tar" | cut -d' ' -f1)"
}

drop="${RD_WIN_DROP:-}"
if [[ "$mode" == mutant ]]; then
    [[ "$drop" =~ ^(00|10)[0-9]{2}$ ]] || die "mutant mode needs RD_WIN_DROP=<NNNN>"
    ! grep -q -e "^excluded $drop-" "$PATCH_SERIES" || die "RD_WIN_DROP $drop is an excluded patch"
    grep -q -e "^$drop-" "$PATCH_SERIES" || die "RD_WIN_DROP $drop is not a patch of series-windows"
    [[ -z "${RD_WIN_SKIP_UNUSED:-}" && -z "${RD_WIN_REUSE:-}" ]] || die "mutant mode stages its own inputs and builds: RD_WIN_SKIP_UNUSED and RD_WIN_REUSE are refused"
    RUNS=(1)
elif [[ -n "$drop" ]]; then
    die "RD_WIN_DROP is only for the mutant mode"
fi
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
if [[ "$mode" == licences ]]; then
    write_licences
    echo "rd-endpoint-windows-build: licences only, no build, nothing else delivered"
    exit 0
fi
if [[ -z "${RD_WIN_SKIP_UNUSED:-}" ]]; then stage_inputs; fi
for run in "${RUNS[@]}"; do
    if [[ -n "${RD_WIN_REUSE:-}" ]]; then reuse_one "$run"; else run_one "$run"; fi
done
[[ "${#digests[@]}" -eq 2 || "$mode" == measure || "$mode" == mutant ]] || die "deliver needs both runs"
if [[ "${#digests[@]}" -eq 2 ]]; then compare_headers; fi
[[ "${#digests[@]}" -lt 2 || "${digests[0]}" == "${digests[1]}" ]] || die "the two builds differ: ${digests[0]} and ${digests[1]}"
if [[ "$mode" == mutant ]]; then
    [[ "${digests[0]}" != "$(pinned rustdesk.exe)" ]] || die "the build without $drop equals the pinned good build: the patch changes nothing"
    fetch_exe "$out_dir/rustdesk-drop-$drop.exe"
    echo "rd-endpoint-windows-build: mutant drop-$drop, digest ${digests[0]}, fetched to $out_dir/rustdesk-drop-$drop.exe, never pinned, never delivered as rustdesk.exe"
elif [[ "$mode" == measure ]]; then
    echo "rd-endpoint-windows-build: measure only, ${#digests[@]} run(s), digest ${digests[0]}, nothing delivered"
else
    pin="$(pinned rustdesk.exe)"
    [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS holds no pin for rustdesk.exe"
    [[ "${digests[0]}" == "$pin" ]] || die "build digest ${digests[0]} differs from the pin $pin"
    check_dependents
    fetch_exe
    write_licences
    [[ "$(sha256sum "$out_dir/rustdesk.exe" | cut -d' ' -f1)" == "$pin" ]] || { rm -f "$out_dir/rustdesk.exe"; die "final file differs from the pin"; }
    "$HERE/verify-output.sh" "$out_dir" || { rm -f "$out_dir/rustdesk.exe"; die "verify-output.sh refused the delivered file"; }
    echo "rd-endpoint-windows-build: ok, delivered rustdesk.exe sha256 $pin, equal to both builds and the pin"
fi
