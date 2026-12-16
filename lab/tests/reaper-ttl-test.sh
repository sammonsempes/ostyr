#!/usr/bin/env bash
# Usage: lab/tests/reaper-ttl-test.sh
# Checks the per-domain ttl of the reaper (fake virsh metadata, fake down.sh) and the profile ttl_minutes validation of lib.sh. No VM, no libvirt.
set -euo pipefail

SOURCE_LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly SOURCE_LAB_DIR
readonly MINUTE=60

failures=0
check() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description" >&2
    else
        printf 'FAIL %s\n' "$description" >&2
        failures=$((failures + 1))
    fi
}

work_dir="$(mktemp -d "$SOURCE_LAB_DIR/../target/reaper-ttl.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT
fake_lab="$work_dir/lab"
mkdir -p "$fake_lab" "$work_dir/home/.local/bin" "$work_dir/domains"
cp "$SOURCE_LAB_DIR/lib.sh" "$SOURCE_LAB_DIR/reaper.sh" "$fake_lab/"
cat >"$fake_lab/down.sh" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$1" >>"$work_dir/reaped"
EOF
cat >"$work_dir/home/.local/bin/virsh" <<EOF
#!/usr/bin/env bash
case "\$3" in
    list) ls "$work_dir/domains" ;;
    metadata) cat "$work_dir/domains/\$4" ;;
esac
EOF
chmod +x "$fake_lab/down.sh" "$work_dir/home/.local/bin/virsh"

add_domain() {
    local task="$1" vm="$2" age_minutes="$3" ttl_element="$4"
    printf '<ostyr:lab xmlns:ostyr="urn:ostyr:lab">\n<ostyr:task>%s</ostyr:task>\n<ostyr:created>%s</ostyr:created>\n%s\n</ostyr:lab>\n' \
        "$task" "$(($(date +%s) - age_minutes * MINUTE))" "$ttl_element" >"$work_dir/domains/ostyr-$task-$vm"
}

run_reaper() {
    rm -f "$work_dir/reaped"
    touch "$work_dir/reaped"
    HOME="$work_dir/home" LAB_LOCK_DIR="$work_dir/locks" LAB_REAPER_ACTIVE=1 "$@" "$fake_lab/reaper.sh" 2>/dev/null
}

reaped() { grep -qx "$1" "$work_dir/reaped"; }
not_reaped() { ! grep -qx "$1" "$work_dir/reaped"; }

add_domain TVALID vm 200 '<ostyr:ttl>300</ostyr:ttl>'
add_domain TVALIDOLD vm 301 '<ostyr:ttl>300</ostyr:ttl>'
add_domain TSHORT vm 20 '<ostyr:ttl>10</ostyr:ttl>'
add_domain TCAP vm 361 '<ostyr:ttl>361</ostyr:ttl>'
add_domain TCAPYOUNG vm 400 '<ostyr:ttl>99999</ostyr:ttl>'
add_domain TZERO vm 121 '<ostyr:ttl>0</ostyr:ttl>'
add_domain TNEG vm 121 '<ostyr:ttl>-5</ostyr:ttl>'
add_domain TTEXT vm 121 '<ostyr:ttl>abc</ostyr:ttl>'
add_domain TCDATA vm 121 '<ostyr:ttl><![CDATA[300]]></ostyr:ttl>'
add_domain TNEWLINE vm 121 '<ostyr:ttl>3
00</ostyr:ttl>'
add_domain TMISSING vm 121 ''
add_domain TMISSINGYOUNG vm 100 ''
add_domain TMIX a 200 '<ostyr:ttl>300</ostyr:ttl>'
add_domain TMIX b 200 '<ostyr:ttl>150</ostyr:ttl>'
run_reaper env

check "valid ttl 300 keeps a 200 minute lab" not_reaped TVALID
check "valid ttl 300 reaps a 301 minute lab" reaped TVALIDOLD
check "a short ttl reaps before the default" reaped TSHORT
check "ttl 361 falls back to the default and reaps at 361" reaped TCAP
check "ttl 99999 never extends a lab past the cap" reaped TCAPYOUNG
check "ttl 0 falls back to the default" reaped TZERO
check "negative ttl falls back to the default" reaped TNEG
check "text ttl falls back to the default" reaped TTEXT
check "CDATA ttl falls back to the default" reaped TCDATA
check "ttl split by a newline is read as 300 (whitespace stripped)" not_reaped TNEWLINE
check "missing ttl uses the default and reaps" reaped TMISSING
check "missing ttl keeps a young lab" not_reaped TMISSINGYOUNG
check "a task is reaped when its shortest ttl expires" reaped TMIX

run_reaper env LAB_VM_TTL_MINUTES=30
check "LAB_VM_TTL_MINUTES is the default for a missing ttl" reaped TMISSINGYOUNG
check "LAB_VM_TTL_MINUTES does not override a valid ttl" not_reaped TVALID

profile_value() {
    local text="$1" profile="$work_dir/profile.yaml"
    printf '%b' "$text" >"$profile"
    (
        export HOME="$work_dir/home"
        source "$fake_lab/lib.sh"
        profile_ttl_minutes "$profile"
    ) 2>/dev/null
}
check "profile without ttl_minutes gives 0" test "$(profile_value 'egress: proxy\n')" = 0
check "profile ttl 300 is read" test "$(profile_value 'ttl_minutes: 300\n')" = 300
check "profile ttl 1 is read" test "$(profile_value 'ttl_minutes: 1\n')" = 1
check "profile ttl 360 is read" test "$(profile_value 'ttl_minutes: 360\n')" = 360
profile_refused() { ! profile_value "$1" >/dev/null; }
for bad in 0 361 1e3 '"300"' '{a: 1}' -5 '' 3600 0300x; do
    check "profile ttl '$bad' is refused" profile_refused "ttl_minutes: $bad\n"
done
check "profile with ttl_minutes twice is refused" profile_refused 'ttl_minutes: 5\nttl_minutes: 6\n'

if ((failures > 0)); then
    printf '%s checks failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n' >&2
