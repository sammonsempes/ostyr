#!/usr/bin/env bash
# Usage: lab/tests/host-units-test.sh
# Checks the unit files of lab/host and lab/systemd, and that check-units.sh refuses the orderings that hang a boot. Never runs install.sh. No VM, no root.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly LAB_ROOT
readonly CHECK_UNITS="$LAB_ROOT/host/check-units.sh"
readonly INSTALL="$LAB_ROOT/host/install.sh"

failures=0
report() {
    if [[ "$2" == "$3" ]]; then
        printf 'ok   %s\n' "$1" >&2
    else
        printf 'FAIL %s: expected %s, got %s\n' "$1" "$2" "$3" >&2
        failures=$((failures + 1))
    fi
}

mkdir -p "$LAB_ROOT/../target"
work_dir="$(mktemp -d "$LAB_ROOT/../target/host-units.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

verdict() {
    if "$CHECK_UNITS" "$@" 2>"$work_dir/errors"; then printf accepted; elif grep -q '^refused: ' "$work_dir/errors"; then printf refused; else printf failed; fi
}

unit_case() {
    printf '%b' "$3" >"$work_dir/case.service"
    report "$1" "$2" "$(verdict "$work_dir/case.service")"
}

unit_case "former firewall unit" refused '[Unit]\nBefore=network-pre.target\nWants=network-pre.target\n\n[Service]\nType=oneshot\n'
unit_case "opted out" accepted '[Unit]\nDefaultDependencies=no\nBefore=network-pre.target shutdown.target\n'
unit_case "opt-out after the ordering" accepted '[Unit]\nBefore=network-pre.target\nDefaultDependencies = false\n'
unit_case "opt-out taken back" refused '[Unit]\nDefaultDependencies=no\nDefaultDependencies=yes\nBefore=network-pre.target\n'
unit_case "opt-out in a comment" refused '[Unit]\n#DefaultDependencies=no\nBefore=network-pre.target\n'
unit_case "opt-out in the wrong section" refused '[Unit]\nBefore=network-pre.target\n[Service]\nDefaultDependencies=no\n'
for target in network-pre sysinit basic local-fs; do
    unit_case "before $target.target" refused "[Unit]\nBefore=$target.target\n"
done
unit_case "second name of the list" refused '[Unit]\nBefore=ssh.service sysinit.target\n'
unit_case "second Before line" refused '[Unit]\nBefore=ssh.service\nBefore = basic.target\n'
unit_case "continued line" refused '[Unit]\nBefore=ssh.service \\\\\n  local-fs.target\n'
unit_case "no line feed at the end" refused '[Unit]\nBefore=sysinit.target'
unit_case "late targets only" accepted '[Unit]\nBefore=multi-user.target\n'
unit_case "after, not before" accepted '[Unit]\nAfter=network-pre.target sysinit.target\n'
report "one bad unit among good ones" refused "$(verdict "$LAB_ROOT/host/ostyr-lab-firewall.service" "$work_dir/case.service" <(printf '[Unit]\nBefore=sysinit.target\n'))"
report "missing unit file" failed "$(verdict "$work_dir/absent.service")"
report "no unit file" failed "$(verdict)"

report "units of this tree" accepted "$(verdict "$LAB_ROOT"/host/*.service "$LAB_ROOT"/systemd/*)"
report "bounded start of the firewall" 1 "$(grep -c '^TimeoutStartSec=[1-9][0-9]*$' "$LAB_ROOT/host/ostyr-lab-firewall.service")"
report "restart after a panic" "kernel.panic = 30,kernel.panic_on_oops = 0," "$(tr '\n' ',' <"$LAB_ROOT/host/60-ostyr-lab-panic.conf")"
# shellcheck disable=SC2016
report "install.sh refuses before its first write" '"$HOST_DIR/check-units.sh" "$HOST_DIR"/*.service "$LAB_ROOT"/systemd/*' \
    "$(grep -m 1 -E '^("\$HOST_DIR/check-units|.*apt-get|install |sed |sysctl |systemctl |chmod )' "$INSTALL")"

if ((failures > 0)); then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n' >&2
