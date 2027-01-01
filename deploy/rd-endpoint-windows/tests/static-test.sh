#!/usr/bin/env bash
# Usage: static-test.sh      (no VM; run from anywhere)
# Checks the Windows series file against the Linux one, the pins, and the build scripts, each check with a mutant that must fail it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly HERE
readonly LINUX="$HERE/../rd-endpoint"
readonly SHARED_PATTERN='^00[0-9]{2}-[a-z0-9-]+\.patch (\.|libs/hbb_common)$'
readonly EXCLUDED_PATTERN='^excluded 00[0-9]{2}-[a-z0-9-]+\.patch [a-z0-9-]+$'
readonly WINDOWS_PATTERN='^1[0-9]{3}-[a-z0-9-]+\.patch (\.|libs/hbb_common)$'
work="$(mktemp -d "$HERE/../../target/rd-win-static.XXXXXX")"
trap 'rm -rf "$work"' EXIT
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        echo "ok   $description"
    else
        echo "FAIL $description"
        failures=$((failures + 1))
    fi
}

fails() {
    ! "$@"
}

series_is_sound() {
    local windows="$1" linux_dir="$2" patches_dir="$3" name dir linux_line
    [[ -s "$windows" && "$(tail -c 1 "$windows" | od -An -tx1 | tr -d ' \n')" == 0a ]] || return 1
    LC_ALL=C grep -a -q -v -E "$SHARED_PATTERN|$EXCLUDED_PATTERN|$WINDOWS_PATTERN" "$windows" && return 1
    [[ -z "$(awk '{ if ($1 == "excluded") print $2; else print $1 }' "$windows" | sort | uniq -d)" ]] || return 1
    while read -r name dir; do
        [[ "$name" != excluded ]] || continue
        [[ "$name" != 1* ]] || continue
        linux_line="$(grep -F "$name " "$linux_dir/patches/series" || true)"
        [[ "$linux_line" == "$name $dir" ]] || return 1
        [[ -f "$linux_dir/patches/$name" && ! -L "$linux_dir/patches/$name" ]] || return 1
    done < <(grep -v '^1[0-9][0-9][0-9]-\|^excluded' "$windows")
    while read -r name dir; do
        grep -q -E "^(excluded )?$name( |$)" "$windows" || return 1
    done <"$linux_dir/patches/series"
    while read -r name dir; do
        grep -q -F "$name " "$linux_dir/patches/series" || return 1
    done < <(grep '^excluded' "$windows" | cut -d' ' -f2- )
    for name in $(grep -E "^1[0-9]{3}-" "$windows" | cut -d' ' -f1); do
        [[ -f "$patches_dir/$name" && ! -L "$patches_dir/$name" ]] || return 1
    done
    [[ -z "$(find "$patches_dir" -mindepth 1 -maxdepth 1 -not -name series-windows -printf '%f\n' | grep -vxFf <(cut -d' ' -f1 "$windows"))" ]]
}

sums_are_sound() {
    local sums="$1" windows="$2" linux_dir="$3" patches_dir="$4" name digest
    for name in $(grep -v '^excluded' "$windows" | cut -d' ' -f1); do
        digest="$(awk -v n="patches/$name" '$2 == n {print $1}' "$sums")"
        [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
        if [[ "$name" != 1* ]]; then
            [[ "$digest" == "$(awk -v n="patches/$name" '$2 == n {print $1}' "$linux_dir/SHA256SUMS")" ]] || return 1
            [[ "$digest" == "$(sha256sum "$linux_dir/patches/$name" | cut -d' ' -f1)" ]] || return 1
        else
            [[ "$digest" == "$(sha256sum "$patches_dir/$name" | cut -d' ' -f1)" ]] || return 1
        fi
    done
    [[ "$(awk '$2 == "patches/series-windows" {print $1}' "$sums")" == "$(sha256sum "$windows" | cut -d' ' -f1)" ]]
}

expect "the real series file is sound" series_is_sound "$HERE/patches/series-windows" "$LINUX" "$HERE/patches"
expect "the real SHA256SUMS equals the Linux digests and the series" sums_are_sound "$HERE/SHA256SUMS" "$HERE/patches/series-windows" "$LINUX" "$HERE/patches"

mkdir -p "$work/linux/patches" "$work/win/patches"
cp "$LINUX/SHA256SUMS" "$work/linux/"
cp "$LINUX"/patches/* "$work/linux/patches/"
cp "$HERE/patches/series-windows" "$work/win/patches/"
printf '0025-new-linux-patch.patch .\n' >>"$work/linux/patches/series"
printf 'x\n' >"$work/linux/patches/0025-new-linux-patch.patch"
expect "mutant: a new Linux patch that is neither listed nor excluded fails" fails series_is_sound "$work/win/patches/series-windows" "$work/linux" "$work/win/patches"
cp "$LINUX/patches/series" "$work/linux/patches/series"

sed 's/^0002-no-lan-listener.patch \./0002-no-lan-listener.patch libs\/hbb_common/' "$HERE/patches/series-windows" >"$work/win/patches/series-windows"
expect "mutant: a wrong directory field fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
{ cat "$HERE/patches/series-windows"; echo "0002-no-lan-listener.patch ."; } >"$work/win/patches/series-windows"
expect "mutant: a Linux patch listed twice fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
{ cat "$HERE/patches/series-windows"; echo "../x.patch ."; } >"$work/win/patches/series-windows"
expect "mutant: a path outside the directory fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
grep -v '^0010-' "$HERE/patches/series-windows" >"$work/win/patches/series-windows"
expect "mutant: a Linux patch dropped from the series fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
sed 's/^excluded 0017-handoff-reader.patch .*/excluded 0017-handoff-reader.patch Bad_Reason/' "$HERE/patches/series-windows" >"$work/win/patches/series-windows"
expect "mutant: an excluded line with a bad reason fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
sed 's/^excluded 0017-handoff-reader.patch .*/excluded 0099-unknown.patch linux-only/' "$HERE/patches/series-windows" >"$work/win/patches/series-windows"
expect "mutant: an excluded name absent from the Linux series fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
cp "$HERE/patches/series-windows" "$work/win/patches/series-windows"
printf 'stray' >"$work/win/patches/stray.patch"
expect "mutant: an unlisted file in patches/ fails" fails series_is_sound "$work/win/patches/series-windows" "$LINUX" "$work/win/patches"
rm "$work/win/patches/stray.patch"

sed 's/^[0-9a-f]\{4\}/0000/' "$HERE/SHA256SUMS" >"$work/sums"
expect "mutant: an edited patch digest fails" fails sums_are_sound "$work/sums" "$HERE/patches/series-windows" "$LINUX" "$HERE/patches"
grep -v 'patches/0005-' "$HERE/SHA256SUMS" >"$work/sums"
expect "mutant: a missing patch pin fails" fails sums_are_sound "$work/sums" "$HERE/patches/series-windows" "$LINUX" "$HERE/patches"

expect "shellcheck -x -S warning build.sh" shellcheck -x -S warning "$HERE/build.sh"
expect "shellcheck -x -S warning this test" shellcheck -x -S warning "${BASH_SOURCE[0]}"
for token in SOURCE_DATE_EPOCH /Brepro remap-path-prefix crt-static; do
    expect "run-build.ps1 sets $token" grep -q -F -e "$token" "$HERE/run-build.ps1"
done
expect "mutant: a run-build.ps1 without /Brepro fails the check" fails grep -q -F -e '/Brepro' <(sed 's#/Brepro##' "$HERE/run-build.ps1")
expect "unit-build.ps1 asserts cl, link, libclang, rustc, vcpkg and the port list" test "$(grep -c '^Assert-Equal\|^if (-not \$rustc' "$HERE/unit-build.ps1")" -ge 6
expect "the unit script never calls a program by a bare name" fails grep -nE '(&|^) *(curl|icacls|net|tar|cmd|git|cargo|powershell)(\.exe)? ' "$HERE/unit-build.ps1" "$HERE/run-build.ps1"
expect "build.sh copies named files only, never scp -r" fails grep -nE 'scp +(-[a-zA-Z]*r|-r)' "$HERE/build.sh"
expect "every ssh and scp of build.sh runs under timeout" test "$(grep -cE '(^|[^a-z_])(ssh|scp) ' "$HERE/build.sh")" -eq "$(grep -cE 'timeout "\$[A-Z_]+" +(ssh|scp) ' "$HERE/build.sh")"
expect "mutant: a recursive scp is caught by the check" grep -qE 'scp +(-[a-zA-Z]*r|-r)' <(echo 'scp -r a b')

expect "unit-build.ps1 starts rdbuild-run through a SYSTEM starter task" grep -q -F -e 'rdbuild-starter' "$HERE/unit-build.ps1"
expect "unit-build.ps1 never starts rdbuild-run directly" fails grep -qE '^Start-ScheduledTask -TaskName rdbuild-run' "$HERE/unit-build.ps1"
expect "mutant: a direct start of rdbuild-run is caught" grep -qE '^Start-ScheduledTask -TaskName rdbuild-run' <(echo 'Start-ScheduledTask -TaskName rdbuild-run')
expect "shellcheck -x -S warning verify-output.sh and live.sh" shellcheck -x -S warning "$HERE/verify-output.sh" "$HERE/tests/live.sh"
verify_dir="$work/verify"
mkdir -p "$verify_dir"
printf 'MZ-test sciter.dll sciter64.dll end' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
expect "verify-output.sh accepts the pinned exe holding exactly the two loader names" env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
expect "mutant: the repository pin does not match a test exe" fails "$HERE/verify-output.sh" "$verify_dir"
printf 'MZ-test sciter.dll sciter64.dll sciter-evil.dll' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
expect "mutant: an extra Sciter string fails verify-output.sh" fails env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
printf 'MZ-test no loader at all' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
expect "mutant: a missing loader string fails verify-output.sh" fails env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
printf 'MZ-test sciter.dll sciter64.dll' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
printf 'x' >>"$verify_dir/rustdesk.exe"
expect "mutant: an exe changed after the pin fails verify-output.sh" fails env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
printf 'MZ-test sciter.dll sciter64.dll h264_nvenc' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
expect "mutant: a hardware codec string (hwcodec linked) fails verify-output.sh" fails env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
printf 'MZ-test sciter.dll sciter64.dll' >"$verify_dir/rustdesk.exe"
echo "$(sha256sum "$verify_dir/rustdesk.exe" | cut -d' ' -f1)  rustdesk.exe" >"$work/verify.sums"
expect "verify-output.sh still accepts a clean test exe after the hardware codec check" env RD_WIN_VERIFY_SUMS="$work/verify.sums" "$HERE/verify-output.sh" "$verify_dir"
expect "verify-output.sh script has the pin comparison" grep -q -F -e 'differs from the pin' "$HERE/verify-output.sh"
expect "verify-output.sh checks the Sciter loader strings" grep -q -F -e 'sciter' "$HERE/verify-output.sh"

expect "run-build.ps1 never waits with Start-Process -Wait (vctip.exe outlives cl.exe and hangs it)" fails grep -qE 'Start-Process.*-Wait' "$HERE/run-build.ps1"
expect "run-build.ps1 waits for the build process only" grep -q -F -e 'Wait-Process -Id' "$HERE/run-build.ps1"
expect "mutant: Start-Process -Wait is caught" grep -qE 'Start-Process.*-Wait' <(echo 'Start-Process cmd -Wait -PassThru')
expect "run-build.ps1 switches the VS telemetry off" grep -q -F -e 'VSCMD_SKIP_SENDTELEMETRY=1' "$HERE/run-build.ps1"
expect "the cargo build line names no feature (Linux equivalent: default features, no hwcodec, no vram, no inline)" fails grep -E 'cargo build.*--features' "$HERE/run-build.ps1"
expect "mutant: a feature on the cargo line is caught" grep -qE 'cargo build.*--features' <(echo 'cargo build --features inline')

expect "build.sh writes the vcpkg licence table and checks every vcpkg source archive by SHA-512" grep -q -F -e 'sha512sum' "$HERE/build.sh"
expect "build.sh refuses a licence table without the ffmpeg configuration" grep -q -F -e 'has no ffmpeg configuration' "$HERE/build.sh"

expect "unit-build.ps1 refuses a sciter library in the work or input tree" grep -q -F -e 'sciter library present' "$HERE/unit-build.ps1"
expect "mutant: a unit-build.ps1 without the sciter check is caught" fails grep -q -F -e 'sciter library present' <(grep -v 'sciter library present' "$HERE/unit-build.ps1")
expect "unit-build.ps1 refuses a dirty tree" grep -q -F -e 'the tree is not clean' "$HERE/unit-build.ps1"
expect "mutant: a unit-build.ps1 without the clean-tree check is caught" fails grep -q -F -e 'the tree is not clean' <(grep -v 'the tree is not clean' "$HERE/unit-build.ps1")

for token in '/d1trimfile:$Work' 'remap-path-prefix=$Work\vendor' 'remap-path-prefix=$Work\target'; do
    expect "run-build.ps1 trims or remaps $token" grep -q -F -e "$token" "$HERE/run-build.ps1"
done

expect "both builds of a pair compile under the one fixed work path C:\\rdwork\\build" grep -q -F -e "\$Work = 'C:\\rdwork\\build'" "$HERE/run-build.ps1" "$HERE/unit-build.ps1"
expect "mutant: a per-run work path is caught" fails grep -q -F -e "\$Work = 'C:\\rdwork\\build'" <(sed "s#'C:.rdwork.build'#\"C:\\\\rdwork\\\\run\$Run\"#" "$HERE/run-build.ps1")
expect "unit-build.ps1 empties the work path itself before each run" grep -q -F -e 'Remove-Item -Recurse -Force $Work' "$HERE/unit-build.ps1"
expect "unit-build.ps1 keeps each exe outside the work path" grep -q -F -e 'Copy-Item -LiteralPath (Join-Path $Work' "$HERE/unit-build.ps1"
expect "run-build.ps1 passes /Brepro to the Rust link" grep -q -F -e '-Clink-arg=/Brepro' "$HERE/run-build.ps1"
expect "build.sh compares the PE time stamp and debug GUID of both builds" grep -q -F -e 'the PE time stamp or debug GUID of the two builds differ' "$HERE/build.sh"
expect "mutant: a build.sh without the header comparison is caught" fails grep -q -F -e 'the PE time stamp or debug GUID of the two builds differ' <(grep -v 'the PE time stamp or debug GUID' "$HERE/build.sh")


extract_function() {
    sed -n "/^$1() {/,/^}/p" "$HERE/build.sh"
}

source_listing_case() {
    local entries="$1" drop="$2" list="$work/source-entries.txt"
    local name
    {
        printf '%s\n' tree.tar vendor-config.toml vcpkg-assets.tsv
        for name in build.sh run-build.ps1 unit-build.ps1 verify-output.sh toolchain.json SHA256SUMS licence-allowlist.tsv vcpkg-git-sources.tsv patches/series-windows; do
            echo "rd-endpoint-windows/$name"
        done
        echo rd-endpoint/patches/series
        for name in $(grep -v '^excluded' "$HERE/patches/series-windows" | cut -d' ' -f1); do if [[ "$name" == 1* ]]; then echo "rd-endpoint-windows/patches/$name"; else echo "rd-endpoint/patches/$name"; fi; done
        for name in $(awk -F'\t' 'NR > 1 {print $3}' "$HERE/vcpkg-git-sources.tsv"); do echo "vcpkg-assets/$name"; done
    } | grep -vxF -e "$drop" >"$list"
    (
        export PATCH_SERIES="$HERE/patches/series-windows" GIT_SOURCES="$HERE/vcpkg-git-sources.tsv"
        die() { echo "$*" >&2; exit 1; }
        tar() { cat "$list"; }
        eval "$(extract_function patch_listing_path)"
        eval "$(extract_function check_source_listing)"
        check_source_listing "$entries"
    ) >/dev/null 2>"$work/source-listing.err"
}

licence_script() {
    sed -n "/^    python3 -I - .*<<'PY'/,/^PY\$/p" "$HERE/build.sh" | sed '1d;$d'
}

licence_case() {
    local allowlist="$1" metadata="$work/metadata.json"
    cat >"$metadata" <<'JSON'
{"packages":[{"id":"a","name":"alpha","version":"1.0.0","license":"MIT","license_file":null,"source":"registry"},
{"id":"b","name":"beta","version":"2.0.0","license":null,"license_file":null,"source":null}],
"resolve":{"nodes":[{"id":"a"},{"id":"b"}]}}
JSON
    licence_script | python3 -I - "$metadata" "$allowlist" >/dev/null 2>&1
}

expect "source.tar listing: the full list passes" source_listing_case x none-dropped
expect "mutant: a source.tar without the Windows-only patch fails" fails source_listing_case x rd-endpoint-windows/patches/1001-handoff-reader-windows.patch
expect "mutant: a source.tar without an applied patch fails" fails source_listing_case x rd-endpoint/patches/0010-punch-always-relays.patch
expect "mutant: a source.tar without series-windows fails" fails source_listing_case x rd-endpoint-windows/patches/series-windows
expect "mutant: a source.tar without the build script fails" fails source_listing_case x rd-endpoint-windows/unit-build.ps1
aom_digest="$(awk -F'\t' '$1 == "aom" {print $3}' "$HERE/vcpkg-git-sources.tsv")"
expect "mutant: a source.tar without the aom source archive fails" fails source_listing_case x "vcpkg-assets/$aom_digest"
libyuv_digest="$(awk -F'\t' '$1 == "libyuv" {print $3}' "$HERE/vcpkg-git-sources.tsv")"
expect "mutant: a source.tar without the libyuv source archive fails" fails source_listing_case x "vcpkg-assets/$libyuv_digest"
expect "vcpkg-git-sources.tsv pins aom and libyuv by SHA-512 and a 40-hex ref" test "$(grep -c -E '^(aom|libyuv)	[a-z0-9.-]+\.tar\.gz	[0-9a-f]{128}	https://[a-z.]+/[a-z/]+	[0-9a-f]{40}$' "$HERE/vcpkg-git-sources.tsv")" -eq 2
expect "build.sh stages the git sources through stage_git_sources in write_licences" grep -q -F -e 'stage_git_sources' "$HERE/build.sh"
expect "mutant: a source.tar without the vcpkg source table fails" fails source_listing_case x vcpkg-assets.tsv
expect "build.sh builds the source tar through write_source_tar and checks it" grep -q -F -e 'check_source_listing "$out_dir/source.tar"' "$HERE/build.sh"

printf 'name\tversion\tevidence\nbeta\t2.0.0\tpath crate, tree root LICENCE is AGPL-3.0\n' >"$work/allow-good.tsv"
printf 'name\tversion\tevidence\n' >"$work/allow-none.tsv"
printf 'name\tversion\tevidence\nbeta\t2.0.0\t\n' >"$work/allow-empty.tsv"
printf 'name\tversion\tevidence\nbeta\t9.9.9\tother version\n' >"$work/allow-version.tsv"
expect "an unknown licence with an allowlist entry and evidence passes" licence_case "$work/allow-good.tsv"
expect "mutant: an unknown licence with no allowlist entry fails" fails licence_case "$work/allow-none.tsv"
expect "mutant: an allowlist entry without evidence fails" fails licence_case "$work/allow-empty.tsv"
expect "mutant: an allowlist entry for another version fails" fails licence_case "$work/allow-version.tsv"
expect "the real allowlist has a name, a version and evidence on every line" test -z "$(awk -F'\t' 'NR > 1 && (NF != 3 || $3 == "")' "$HERE/licence-allowlist.tsv")"
expect "the real allowlist names the two git crates and marks them unresolved" test "$(grep -c -E '^(default_net|impersonate_system)	.*UNRESOLVED' "$HERE/licence-allowlist.tsv")" -eq 2
expect "shellcheck -x -S warning the static test and live tests" shellcheck -x -S warning "$HERE/tests/static-test.sh"


mutant_refusal() {
    local needle="$1" status=0 log
    shift
    mkdir -p "$work/fake-lab"
    echo "build labadmin 127.0.0.1" >"$work/fake-lab/vms.txt"
    log="$(env "$@" "$HERE/build.sh" "$work/fake-lab" "$work/fake-out" "$MUTANT_MODE" 2>&1)" || status=$?
    [[ "$status" -ne 0 ]] && grep -q -F -e "$needle" <<<"$log"
}

MUTANT_MODE=mutant
expect "mutant mode needs RD_WIN_DROP" mutant_refusal "mutant mode needs RD_WIN_DROP" RD_WIN_DROP=
expect "mutant mode refuses a drop name that is not four digits" mutant_refusal "mutant mode needs RD_WIN_DROP" RD_WIN_DROP=../0010
expect "mutant mode refuses a patch absent from the series" mutant_refusal "is not a patch of series-windows" RD_WIN_DROP=0099
expect "mutant mode refuses an excluded patch" mutant_refusal "is an excluded patch" RD_WIN_DROP=0017
expect "mutant mode refuses to skip staging" mutant_refusal "stages its own inputs" RD_WIN_DROP=0010 RD_WIN_SKIP_UNUSED=1
expect "mutant mode refuses a reused build" mutant_refusal "stages its own inputs" RD_WIN_DROP=0010 RD_WIN_REUSE=1
MUTANT_MODE=deliver
expect "deliver mode refuses RD_WIN_DROP" mutant_refusal "RD_WIN_DROP is only for the mutant mode" RD_WIN_DROP=0010
expect "build.sh refuses a mutant digest equal to the pinned good build" grep -q -F -e 'the patch changes nothing' "$HERE/build.sh"
expect "build.sh drops the named patch from the pushed series" grep -q -F -e 'grep -v -e "^${RD_WIN_DROP:-no-such-patch}-"' "$HERE/build.sh"
expect "mutant: a build.sh that does not filter the drop is caught" fails grep -q -F -e 'RD_WIN_DROP:-no-such-patch' <(sed 's/RD_WIN_DROP:-no-such-patch//' "$HERE/build.sh")


expect "shellcheck -x -S warning net-surface.sh" shellcheck -x -S warning "$HERE/tests/net-surface.sh"
for mutant_label in drop-0005 drop-0010 drop-0016; do
    expect "net-surface.sh names the live check that catches $mutant_label" grep -q -F -e "[$mutant_label]=" "$HERE/tests/net-surface.sh"
done
expect "mutant: a net-surface.sh without the drop-0010 mapping is caught" fails grep -q -F -e '[drop-0010]=' <(grep -v 'drop-0010' "$HERE/tests/net-surface.sh")
expect "net-surface.sh puts no password in an ssh argument (it travels in a file)" fails grep -n -E '\$\(cat "?\$work/devpw|\$\{?devpw\}?[^_]' "$HERE/tests/net-surface.sh"
expect "mutant: a host-side password expansion in an argument is caught" grep -q -E '\$\(cat "?\$work/devpw' <(echo 'ssh x "--password $(cat $work/devpw)"')
expect "device.ps1 calls no program by a bare name" fails grep -nE '(&|^) *(curl|icacls|net|tar|cmd|git|schtasks|sc|netsh|query|shutdown)(\.exe)? ' "$HERE/tests/device.ps1"
expect "net-surface.sh starts powershell by its absolute path" fails grep -nE "(^|[^\\\\a-zA-Z])powershell(\.exe)? -" "$HERE/tests/net-surface.sh"
expect "mutant: a bare powershell call is caught" grep -qE "(^|[^\\\\a-zA-Z])powershell(\.exe)? -" <(echo 'ssh x "powershell -NoProfile -File y"')


expect "build.sh names dumpbin.exe by its versioned absolute path, never a glob" grep -q -F -e 'MSVC\\$RDW_MSVC_VERSION\\bin\\Hostx64\\x64\\dumpbin.exe' "$HERE/build.sh"
expect "mutant: a globbed dumpbin path is caught" fails grep -q -F -e 'MSVC\\$RDW_MSVC_VERSION' <(sed 's/\$RDW_MSVC_VERSION/*/' "$HERE/build.sh")
expect "build.sh starts powershell on the VM by its absolute path" fails grep -n -E "\"powershell( |\\.exe )" "$HERE/build.sh" "$HERE/tests/live.sh"

password_free() {
    ! grep -n -e '--password' "$@"
}

readonly HANDOFF_PATCH="$HERE/patches/1001-handoff-reader-windows.patch"

handoff_patch_is_sound() {
    local patch="$1"
    grep -q -F 'FLAG_OPEN_REPARSE_POINT' "$patch" || return 1
    grep -q -F 'nNumberOfLinks == 1' "$patch" || return 1
    grep -q -F 'is_trusted_sid(&descriptor.owner)' "$patch" || return 1
    grep -q -F 'mark_deleted(&file)' "$patch" || return 1
    grep -q -F 'GENERIC_READ | ACCESS_DELETE | ACCESS_READ_CONTROL, 0,' "$patch" || return 1
    grep -q -F 'crate::platform::is_root()' "$patch" || return 1
    ! grep -q -E '^\+.*(DELETE_ON_CLOSE|log::|tracing::|println!|eprintln!|dbg!|format!)' "$patch"
}

expect "no build script, unit script or patch carries --password on a command line" password_free "$HERE/build.sh" "$HERE/run-build.ps1" "$HERE/unit-build.ps1" "$HERE/verify-output.sh" "$HERE"/patches/*.patch "$LINUX"/patches/*.patch
cp "$HERE/build.sh" "$work/build-with-password.sh"
echo 'ssh x "rustdesk --password hunter2"' >>"$work/build-with-password.sh"
expect "mutant: --password added to a product script is caught" fails password_free "$work/build-with-password.sh"
cp "$HERE/unit-build.ps1" "$work/unit-with-password.ps1"
echo '& $Exe --password $value' >>"$work/unit-with-password.ps1"
expect "mutant: --password added to a PowerShell script is caught" fails password_free "$work/unit-with-password.ps1"
expect "the Windows handoff patch holds the reader's checks and no log line or delete-on-close" handoff_patch_is_sound "$HANDOFF_PATCH"
for needle in FLAG_OPEN_REPARSE_POINT 'nNumberOfLinks == 1' 'is_trusted_sid(&descriptor.owner)' 'mark_deleted(&file)' 'crate::platform::is_root()'; do
    grep -v -F "$needle" "$HANDOFF_PATCH" >"$work/handoff-mutant.patch"
    expect "mutant: the handoff patch without '$needle' fails" fails handoff_patch_is_sound "$work/handoff-mutant.patch"
done
{ cat "$HANDOFF_PATCH"; echo '+    log::info!("token {}", token);'; } >"$work/handoff-mutant.patch"
expect "mutant: a log line added to the handoff patch fails" fails handoff_patch_is_sound "$work/handoff-mutant.patch"
{ cat "$HANDOFF_PATCH"; echo '+const X: u32 = FILE_FLAG_DELETE_ON_CLOSE;'; } >"$work/handoff-mutant.patch"
expect "mutant: delete-on-close added to the handoff patch fails" fails handoff_patch_is_sound "$work/handoff-mutant.patch"

((failures == 0)) || { echo "$failures check(s) failed" >&2; exit 1; }
echo "rd-endpoint-windows static test: all checks passed"
