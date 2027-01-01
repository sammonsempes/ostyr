#!/bin/bash -p
# Usage: deploy/ntp/tests/static-test.sh      (by hand, as any user; it is not part of the gate)
# Checks of deploy/ntp/setup.sh (R03T) by behaviour: the script is sourced from a scratch copy (its main does not run), so the CIDR grammar, the
# rendering and the distribution check run for real without touching the host. SETUP_DIR points the checks at a mutated copy of deploy/ntp.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SETUP_DIR="${SETUP_DIR:-$(dirname "$TESTS_DIR")}"
readonly EXPECTED_RENDER=$'allow 192.168.1.0/24\nlocal stratum 10 orphan'
failures=0

pass() { printf 'ok   %s\n' "$1"; }
fail() {
    printf 'FAIL %s\n' "$1"
    failures=$((failures + 1))
}

expect() {
    local description="$1"
    shift
    if "$@" >/dev/null 2>&1; then pass "$description"; else fail "$description"; fi
}

refuse() {
    local description="$1"
    shift
    if "$@" >/dev/null 2>&1; then fail "$description"; else pass "$description"; fi
}

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ntp-static.XXXXXX")"
readonly SCRATCH
trap 'rm -rf "$SCRATCH"' EXIT

main_cli() {
    ( # a subshell: setup.sh calls exit through die
        # shellcheck source=/dev/null
        source "$SETUP_DIR/setup.sh"
        "$@"
    )
}

cidr_ok() { main_cli validate_cidr "$1"; }

for good in 192.168.1.0/24 10.0.0.0/8 fd00::/8 172.16.0.0/12 169.254.0.0/16 fe80::/10 fd12:3456::/32; do
    expect "accepted $good" cidr_ok "$good"
done
for bad in 8.8.8.0/24 0.0.0.0/0 -x '' 192.168.1.0 '192.168.1.0/24 10.0.0.0/8' 172.32.0.0/16 192.168.0.0/15 2001:db8::/32 ::/0 fd00::/6 \
    '192.168.1.0/24
10.0.0.0/8' '１９２.168.1.0/24' '192.168.１.0/24' 192.168.1.0/033 192.168.1.0/024 fd00::/008 -10.0.0.0/8 192.168.01.0/24 192.168.1.0/33 fd00:::1/64 "192.168.1.0/24;id"; do
    refuse "refused '$bad'" cidr_ok "$bad"
done

STAGE="$SCRATCH/stage"
mkdir -p "$STAGE/bin" "$STAGE/conf"
cp "$SETUP_DIR/chrony.conf" "$STAGE/chrony.conf"
printf 'ID=ubuntu\n' >"$STAGE/os-release"
for stub in apt-get systemctl chronyc; do
    printf '#!/bin/bash\nprintf "%%s %%s\\n" "%s" "$*" >>"%s/calls"\ncase "%s $*" in\n  "chronyc -n tracking") printf "Leap status     : Normal\\n";;\n  "chronyc -n sources") printf "^* 10.0.0.1  2 6 377 1 +1ms[+1ms] +/- 1ms\\n";;\nesac\n' \
        "$stub" "$STAGE" "$stub" >"$STAGE/bin/$stub"
    chmod +x "$STAGE/bin/$stub"
done
sed -e "s|^readonly APT_GET=.*|readonly APT_GET=$STAGE/bin/apt-get|" -e "s|^readonly SYSTEMCTL=.*|readonly SYSTEMCTL=$STAGE/bin/systemctl|" \
    -e "s|^readonly CHRONYC=.*|readonly CHRONYC=$STAGE/bin/chronyc|" -e "s|^readonly OS_RELEASE=.*|readonly OS_RELEASE=$STAGE/os-release|" \
    -e "s|^readonly CONF_DIR=.*|readonly CONF_DIR=$STAGE/conf|" "$SETUP_DIR/setup.sh" >"$STAGE/setup.sh"

stage_run() {
    rm -f "$STAGE/calls"
    rm -f "$STAGE/conf/ostyr.conf"
    bash "$STAGE/setup.sh" "$@"
}
untouched() {
    [ ! -e "$STAGE/calls" ] && [ -z "$(ls -A "$STAGE/conf")" ]
}
refused_untouched() {
    local description="$1"
    shift
    if stage_run "$@" >/dev/null 2>&1; then fail "$description"; elif untouched; then pass "$description"; else fail "$description (something ran or was written)"; fi
}
refused_untouched "two arguments refused by main, nothing run" 192.168.1.0/24 10.0.0.0/8
refused_untouched "no argument refused by main, nothing run"
refused_untouched "an empty argument refused by main, nothing run" ''
refused_untouched "a public range refused by main, nothing run" 8.8.8.0/24

full_run() {
    stage_run 192.168.1.0/24 >/dev/null 2>&1 \
        && [ "$(cat "$STAGE/conf/ostyr.conf")" = "$EXPECTED_RENDER" ] \
        && [ "$(grep -c . "$STAGE/calls")" -ge 4 ] && [ "$(head -n 1 "$STAGE/calls")" = "apt-get install -y chrony" ]
}
expect "a good range installs, writes the file, restarts and reads back" full_run
idempotent_run() {
    local before after
    before="$(sha256sum "$STAGE/conf/ostyr.conf")"
    bash "$STAGE/setup.sh" 192.168.1.0/24 >/dev/null 2>&1
    after="$(sha256sum "$STAGE/conf/ostyr.conf")"
    [ "$before" = "$after" ]
}
expect "a rerun leaves the file unchanged" idempotent_run

render_matches() {
    [ "$(main_cli render_conf 192.168.1.0/24)" = "$EXPECTED_RENDER" ]
}
expect "the rendered file matches the fixed text" render_matches

os_case() {
    printf '%s\n' "$2" >"$SCRATCH/os-release-$1"
    main_cli check_os "$SCRATCH/os-release-$1"
}
expect "ID=debian accepted" os_case debian 'ID=debian'
expect "ID=ubuntu quoted accepted" os_case ubuntu 'ID="ubuntu"'
refuse "ID=fedora refused" os_case fedora 'ID=fedora'
refuse "ID=rocky refused" os_case rocky 'ID="rocky"'
refuse "a missing ID refused" os_case none 'NAME=x'

absolute_paths_only() {
    grep -qE '^readonly APT_GET=/usr/bin/apt-get$' "$SETUP_DIR/setup.sh" && grep -qE '^readonly SYSTEMCTL=/usr/bin/systemctl$' "$SETUP_DIR/setup.sh" \
        && grep -qE '^readonly CHRONYC=/usr/bin/chronyc$' "$SETUP_DIR/setup.sh"
}
expect "every program is an absolute path constant" absolute_paths_only

bare_program_call() {
    grep -nE '(^|[|(;&]|[$][(])[[:space:]]*(sudo +)?(apt-get|apt|systemctl|chronyc)[[:space:]]' "$SETUP_DIR/setup.sh"
}
refuse "no bare program call in the script" bare_program_call
if command -v shellcheck >/dev/null; then
    expect "the shell checker is clean" shellcheck "$SETUP_DIR/setup.sh"
else
    printf 'skip the shell checker is clean (shellcheck not installed)\n'
fi
expect "wait loop is capped" grep -qF "seq \"\$SYNC_ATTEMPTS\"" "$SETUP_DIR/setup.sh"

no_source_warns() {
    local output
    cp "$STAGE/bin/chronyc" "$STAGE/bin/chronyc.keep"
    sed -i 's/\^\* 10.0.0.1[^"]*/=============/' "$STAGE/bin/chronyc"
    output="$(bash "$STAGE/setup.sh" 192.168.1.0/24 2>&1)"
    mv "$STAGE/bin/chronyc.keep" "$STAGE/bin/chronyc"
    [[ "$output" == *"lists no source"* ]]
}
expect "a header-only sources list warns" no_source_warns
good_source_is_silent() {
    ! bash "$STAGE/setup.sh" 192.168.1.0/24 2>&1 | grep -q "lists no source"
}
expect "a real source line does not warn" good_source_is_silent

if [ "$failures" -ne 0 ]; then
    printf '%s check(s) failed\n' "$failures"
    exit 1
fi
printf 'all checks passed\n'
