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

((failures == 0)) || { echo "$failures check(s) failed" >&2; exit 1; }
echo "rd-endpoint-windows static test: all checks passed"
