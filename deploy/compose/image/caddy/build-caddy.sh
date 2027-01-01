#!/usr/bin/env bash
# Usage: build-caddy.sh <go root> <work dir> <output binary> [<go.mod and go.sum directory>]
# Builds Caddy with the CrowdSec bouncer and AppSec modules at the versions of modules.env. The pinned xcaddy only prepares the module directory
# (main.go); the build then runs with the committed go.mod and go.sum copied over the generated ones, GOFLAGS=-mod=readonly and the public checksum
# database: every module is verified against go.sum and sum.golang.org, and a go.sum line that differs from the downloaded content stops the build.
# With a fourth argument the go.mod and go.sum xcaddy generated are copied there first (a reviewed update of the committed files) and nothing else runs.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
go_root="${1:?usage: build-caddy.sh <go root> <work dir> <output binary> [<update dir>]}"
work_dir="${2:?work dir}"
output="${3:?output binary}"
update_dir="${4:-}"
source "$here/modules.env"

export CGO_ENABLED=0
export PATH="$go_root/bin:$work_dir/gopath/bin:$PATH"
export GOPATH="$work_dir/gopath" GOCACHE="$work_dir/gocache" GOTOOLCHAIN=local
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GONOSUMDB='' GONOSUMCHECK='' GOPRIVATE='' GOINSECURE='' GONOPROXY='' GOFLAGS=''
export TMPDIR="$work_dir/xcaddy-tmp"

rm -rf "$TMPDIR"
mkdir -p "$TMPDIR"
go install "$XCADDY_MODULE/cmd/xcaddy@$XCADDY_VERSION"
XCADDY_SKIP_BUILD=1 XCADDY_SKIP_CLEANUP=1 xcaddy build "$CADDY_VERSION" --with "$BOUNCER_MODULE@$BOUNCER_VERSION" --output "$work_dir/unused"
build_dirs=("$TMPDIR"/buildenv_*)
[[ ${#build_dirs[@]} -eq 1 && -f "${build_dirs[0]}/main.go" ]] || { echo "build-caddy: expected one xcaddy build directory" >&2; exit 1; }
build_dir="${build_dirs[0]}"

if [[ -n "$update_dir" ]]; then
    cp "$build_dir/go.mod" "$build_dir/go.sum" "$update_dir/"
    exit 0
fi

cp "$here/go.mod" "$here/go.sum" "$build_dir/"
cd "$build_dir"
GOFLAGS=-mod=readonly go build -trimpath -ldflags '-w -s' -o "$output" .
"$output" list-modules --versions | grep -E 'crowdsec|appsec'
