#!/usr/bin/env python3
"""Usage: site-send.py <syslog|syslog-big|syslog-flood|flow|snmp|snmp-big> <host> <port> [<count or fixture file>]
Lab-only datagram sender for the site collector proof (V5S1A)."""
import socket
import sys
import time

MARKER = "v5s1a"
BIG_BYTES = 5000
TRAP_VARBINDS_BIG = 40
SHORT_LENGTH_LIMIT = 128
SETTLE_SECONDS = 0.2


def tlv(tag, body):
    length = len(body)
    if length < SHORT_LENGTH_LIMIT:
        return bytes([tag, length]) + body
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def integer(value):
    return tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))


def oid(text):
    arcs = [int(part) for part in text.split(".")]
    out = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        rest = arc >> 7
        for _ in range(8):
            if rest:
                chunk.append(0x80 | (rest & 0x7F))
                rest >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, out)


def varbind(name, value):
    return tlv(0x30, oid(name) + value)


def trap(extra):
    binds = varbind("1.3.6.1.2.1.1.3.0", tlv(0x43, b"\x03\xe8"))
    binds += varbind("1.3.6.1.6.3.1.1.4.1.0", oid("1.3.6.1.6.3.1.1.5.1"))
    for index in range(extra):
        binds += varbind("1.3.6.1.4.1.99999.%d" % index, tlv(0x04, (MARKER + "-value").encode()))
    pdu = tlv(0xA7, integer(4242) + integer(0) + integer(0) + tlv(0x30, binds))
    return tlv(0x30, integer(1) + tlv(0x04, b"public") + pdu)


def syslog_line(kind, index):
    return ("<14>1 2026-12-11T10:00:00Z lab-sender app - - - %s %s %d" % (MARKER, kind, index)).encode()


def main():
    mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    argument = sys.argv[4] if len(sys.argv) > 4 else "1"
    target = (host, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if mode in ("syslog", "syslog-flood"):
        for index in range(int(argument)):
            sock.sendto(syslog_line(mode, index), target)
    elif mode == "syslog-big":
        sock.sendto(syslog_line("big", 0) + b"A" * BIG_BYTES, target)
    elif mode == "flow":
        with open(argument, "rb") as handle:
            sock.sendto(handle.read(), target)
    elif mode == "snmp":
        sock.sendto(trap(0), target)
    elif mode == "snmp-big":
        sock.sendto(trap(TRAP_VARBINDS_BIG), target)
    else:
        sys.exit("unknown mode")
    time.sleep(SETTLE_SECONDS)


main()
