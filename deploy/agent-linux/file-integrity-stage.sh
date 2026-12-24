#!/bin/bash -p
# Usage: deploy/agent-linux/file-integrity-stage.sh <stage dir> [<Tetragon tarball already downloaded>]      (on the build host)
# R01FM2, R01FM3: makes the stage that file-integrity.sh installs on an endpoint: the pinned Tetragon release tarball, the watched-path list of the repository, the
# policies made from it (committed beside this script, a gated test compares them with the list) and their SHA256SUMS, nothing else.
# Version, URL, digest and size come from tetragon.pin beside this script, parsed line by line and never sourced. The tarball is downloaded, or copied from
# the second argument, under a temporary name and gets its final name only once its SHA-256 is the pinned one. An existing stage is refused.
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
unset TAR_OPTIONS GZIP POSIXLY_CORRECT
umask 022

readonly USAGE="usage: file-integrity-stage.sh <stage dir that does not exist> [<tarball already downloaded>]"
readonly CURL_PROGRAM=/usr/bin/curl
readonly DOWNLOAD_SECONDS=900
readonly DOWNLOAD_BYTES=100000000
readonly MAX_PIN_BYTES=1024
readonly PARTIAL_NAME=.download
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
readonly TABLE_SOURCE="$SCRIPT_DIR/../../crates/linux-fim/roles/linux.yaml"
readonly TABLE_NAME=fim-roles.yaml
readonly POLICY_SOURCE="$SCRIPT_DIR/file-integrity/policies"
stage=""

fail() {
    echo "file-integrity-stage: $1" >&2
    exit 1
}

cleanup() {
    if [ -n "$stage" ]; then rm -rf --one-file-system -- "$stage"; fi
}

read_pin() {
    local -a lines
    { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %s "$1")" -le "$MAX_PIN_BYTES" ]; } || fail "tetragon.pin is not a regular file of at most $MAX_PIN_BYTES bytes"
    readarray -t lines <"$1"
    [ "${#lines[@]}" -eq 5 ] || fail "tetragon.pin does not hold exactly five lines"
    [[ ${lines[0]} =~ ^version\ (v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$ ]] || fail "line 1 of tetragon.pin is not a version"
    PIN_VERSION="${BASH_REMATCH[1]}"
    PIN_TARBALL="tetragon-$PIN_VERSION-amd64.tar.gz"
    PIN_URL="https://github.com/cilium/tetragon/releases/download/$PIN_VERSION/$PIN_TARBALL"
    [ "${lines[1]}" = "url $PIN_URL" ] || fail "line 2 of tetragon.pin is not the release URL of $PIN_VERSION"
    [[ ${lines[2]} =~ ^sha256\ ([0-9a-f]{64})$ ]] || fail "line 3 of tetragon.pin is not a SHA-256"
    PIN_SHA256="${BASH_REMATCH[1]}"
    [[ ${lines[3]} =~ ^bytes\ ([1-9][0-9]{0,9})$ ]] || fail "line 4 of tetragon.pin is not a size"
    PIN_BYTES="${BASH_REMATCH[1]}"
    [[ ${lines[4]} =~ ^objects\ ([1-9][0-9]{0,3})$ ]] || fail "line 5 of tetragon.pin is not a number of objects"
}

{ [ $# -ge 1 ] && [ $# -le 2 ] && [ -n "$1" ] && [[ $1 != -* ]]; } || fail "$USAGE"
read_pin "$SCRIPT_DIR/tetragon.pin"
mkdir -m 0700 -- "$1" || fail "the stage must not exist and its parent must"
stage="$(cd "$1" && pwd -P)"
trap cleanup EXIT
{ [ -f "$TABLE_SOURCE" ] && [ -d "$POLICY_SOURCE" ]; } || fail "the watched-path list or its policies are missing: run this script from the repository"
cat "$TABLE_SOURCE" >"$stage/$TABLE_NAME"
mkdir -m 0755 "$stage/policies"
for policy in "$POLICY_SOURCE"/*.yaml; do cat "$policy" >"$stage/policies/${policy##*/}"; done

if [ $# -eq 2 ]; then
    { [ -f "$2" ] && [ "$(stat -L -c %s -- "$2")" -eq "$PIN_BYTES" ]; } || fail "the given tarball is not a file of $PIN_BYTES bytes"
    cat <"$2" >"$stage/$PARTIAL_NAME"
else
    "$CURL_PROGRAM" -q --proto =https --proto-redir =https --fail --location --silent --show-error --max-time "$DOWNLOAD_SECONDS" \
        --max-filesize "$DOWNLOAD_BYTES" --output "$stage/$PARTIAL_NAME" "$PIN_URL" || fail "the download of $PIN_URL failed"
fi
[ "$(sha256sum <"$stage/$PARTIAL_NAME")" = "$PIN_SHA256  -" ] || fail "the tarball does not have the pinned SHA-256"
[ "$(stat -c %s "$stage/$PARTIAL_NAME")" -eq "$PIN_BYTES" ] || fail "the tarball does not have the pinned size"
chmod 0644 "$stage/$PARTIAL_NAME"
mv -T "$stage/$PARTIAL_NAME" "$stage/$PIN_TARBALL"
{
    printf '%s  %s\n' "$PIN_SHA256" "$PIN_TARBALL"
    (cd "$stage" && sha256sum "$TABLE_NAME" policies/*.yaml)
} >"$stage/SHA256SUMS"
trap - EXIT
echo "file-integrity-stage: Tetragon $PIN_VERSION and the policies of the watched-path list are in $stage"
