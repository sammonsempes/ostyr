#!/usr/bin/env bash
# Usage: lab/tests/rd-probe-static.sh [<directory holding rd-client-probe.sh and rd-frame-fields.py>]
# Static checks of the RustDesk client probe (T1182B), no VM: every scp runs under timeout, and the pcap reader answers each crafted bad capture with
# its one fixed line and a non-zero exit instead of a traceback. Run first by rd-client-probe.sh.
set -euo pipefail

readonly FIXED_LINE="rd-frame-fields: malformed pcap"

here="${1:-$(dirname "${BASH_SOURCE[0]}")}"
repo_dir="$(cd "$here/../.." && pwd)"
mkdir -p "$repo_dir/target"
scratch="$(mktemp -d "$repo_dir/target/rd-probe-static.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
failures=0

fail() {
    echo "rd-probe-static: FAIL $*" >&2
    failures=$((failures + 1))
}

untimed="$(grep -n -E '(^|[^a-z_./-])scp( |$)' "$here/rd-client-probe.sh" "$here/rd-win-endpoint-probe.sh" "$repo_dir/lab/rustdesk-client-fetch.sh" | grep -v -E '^[^:]*:[0-9]+:[[:space:]]*#' |
    grep -v 'timeout' || true)"
if [[ -n "$untimed" ]]; then
    fail "scp without timeout: $untimed"
fi

python3 -I - "$scratch" <<'EOF'
import struct
import sys

directory = sys.argv[1]
header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def record(frame, captured=None):
    size = len(frame) if captured is None else captured
    return struct.pack("<IIII", 0, 0, size, len(frame)) + frame


def frame(ip_first, total_length, tcp_offset_byte=0x50, padding=20, protocol=6):
    ethernet = b"\0" * 12 + b"\x08\x00"
    ip = bytes([ip_first, 0]) + struct.pack(">H", total_length) + b"\0" * 5 + bytes([protocol]) + b"\0" * 10
    tcp = b"\0" * 12 + bytes([tcp_offset_byte]) + b"\0" * 7
    return ethernet + ip + tcp[:padding]


fake_ip = bytearray(20)
fake_ip[0], fake_ip[9], fake_ip[16] = 0x41, 6, 0x50
fake_ip[2:4] = struct.pack(">H", 40)
under_minimum = b"\0" * 12 + b"\x08\x00" + bytes(fake_ip) + b"\0" * 20

cases = {
    "ihl-under-minimum-valid-looking-tcp": header + record(under_minimum),
    "empty": b"",
    "under-header": b"\xd4\xc3\xb2\xa1" + b"\0" * 6,
    "partial-record-header": header + b"\0" * 5,
    "short-record": header + struct.pack("<IIII", 0, 0, 100, 100) + b"\0" * 10,
    "ihl-past-frame": header + record(frame(0x4F, 40)),
    "ihl-past-frame-udp": header + record(frame(0x4F, 100, protocol=17)),
    "ihl-under-minimum": header + record(frame(0x41, 40)),
    "length-under-ihl": header + record(frame(0x45, 10)),
    "tcp-offset-past-frame": header + record(frame(0x45, 40, tcp_offset_byte=0xF0)),
    "tcp-too-short": header + record(frame(0x45, 40, padding=8)),
    "valid-empty": header,
}
for name, content in cases.items():
    with open(f"{directory}/{name}.pcap", "wb") as handle:
        handle.write(content)
EOF

for pcap in "$scratch"/*.pcap; do
    name="$(basename "$pcap" .pcap)"
    status=0
    out="$(python3 -I "$here/rd-frame-fields.py" "$pcap" 2>&1)" || status=$?
    if [[ "$name" == valid-empty ]]; then
        [[ "$status" == 0 ]] || fail "$name: exit $status: $out"
    elif [[ "$status" == 0 || "$out" != "$FIXED_LINE" ]]; then
        fail "$name: exit $status, output: $out"
    else
        echo "ok   $name: $out (exit $status)"
    fi
done

((failures == 0)) || exit 1
echo "rd-probe-static: all checks passed"
