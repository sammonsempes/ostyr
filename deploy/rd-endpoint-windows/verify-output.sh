#!/usr/bin/env bash
# Usage: verify-output.sh <out-dir>      (the consumer's check: re-hashes the delivered rustdesk.exe against the pin and refuses any Sciter string but the two loader names of the sciter-rs binding)
# build.sh runs it last; a consumer runs it again before it reads the file, so a swap after build.sh exited is caught.
set -euo pipefail

readonly USAGE="usage: verify-output.sh <out-dir>"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly SUMS="${RD_WIN_VERIFY_SUMS:-$HERE/SHA256SUMS}"
readonly EXPECTED_LOADERS="sciter.dll sciter64.dll"
readonly PE_MAGIC="MZ"
readonly HARDWARE_CODEC_PATTERN="h264_amf|hevc_amf|h264_nvenc|hevc_nvenc|h264_qsv|hevc_qsv|amfrt64|libmfx"

die() {
    echo "rd-endpoint-windows-verify: $*" >&2
    exit 1
}

out_dir="$(realpath "${1:?$USAGE}")"
exe="$out_dir/rustdesk.exe"
[[ -f "$exe" && ! -L "$exe" ]] || die "$exe is not a regular file"
pin="$(awk '$2 == "rustdesk.exe" {print $1}' "$SUMS")"
[[ "$pin" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS holds no pin for rustdesk.exe"
[[ "$(sha256sum "$exe" | cut -d' ' -f1)" == "$pin" ]] || die "rustdesk.exe differs from the pin $pin"
[[ "$(head -c 2 "$exe")" == "$PE_MAGIC" ]] || die "rustdesk.exe is not a PE file"
[[ ! -e "$out_dir/sciter.dll" ]] || die "sciter.dll sits beside rustdesk.exe"
loaders="$(grep -a -o -i 'sciter[a-z0-9_.-]*\.dll' "$exe" | tr 'A-Z' 'a-z' | LC_ALL=C sort -u | tr '\n' ' ' || true)"
[[ "${loaders% }" == "$EXPECTED_LOADERS" ]] || die "Sciter strings '${loaders% }' differ from the expected '$EXPECTED_LOADERS'"
! grep -a -q -i -E "$HARDWARE_CODEC_PATTERN" "$exe" || die "rustdesk.exe names a hardware codec (AMF, NVENC, QSV or libmfx): the hwcodec feature is linked"
echo "ok   rustdesk.exe equals the pin $pin; Sciter loader strings: ${loaders% }; no hardware codec string"
