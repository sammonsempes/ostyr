"""Usage: python3 -I rd-pcap-oneof.py <pcap> <peer ip> <port>

Prints, per packet from <peer ip>:<port> to this host (UDP payloads read as a bare RendezvousMessage, TCP payloads as a BytesCodec frame),
the RendezvousMessage oneof field number and the field numbers and wire types inside it, never values. A message over 1024 bytes is not described.
"""
import struct
import sys

PCAP_HEADER = 24
RECORD_HEADER = 16
ETHERNET = 14
MAX_BYTES = 1024
MAX_FIELDS = 32
NAMES = {
    6: "RegisterPeer", 7: "RegisterPeerResponse", 8: "PunchHoleRequest", 9: "PunchHole", 10: "PunchHoleSent", 11: "PunchHoleResponse",
    12: "FetchLocalAddr", 13: "LocalAddr", 14: "ConfigureUpdate", 15: "RegisterPk", 16: "RegisterPkResponse", 17: "SoftwareUpdate",
    18: "RequestRelay", 19: "RelayResponse", 20: "TestNatRequest", 21: "TestNatResponse", 22: "PeerDiscovery", 23: "OnlineRequest",
    24: "OnlineResponse", 25: "KeyExchange", 26: "HealthCheck",
}


def varint(data, at):
    value = 0
    shift = 0
    while at < len(data) and shift < 64:
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at
    return None, at


def fields(data):
    found = []
    at = 0
    while at < len(data) and len(found) < MAX_FIELDS:
        tag, at = varint(data, at)
        if tag is None:
            return found, False
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            value, at = varint(data, at)
            found.append((number, "v", value))
        elif wire == 2:
            length, at = varint(data, at)
            if length is None or at + length > len(data):
                return found, False
            found.append((number, "len", length))
            at += length
        else:
            return found, False
    return found, at == len(data)


def describe(data):
    outer, ok = fields(data)
    if not ok or len(outer) != 1:
        return "not a single-field RendezvousMessage (%d bytes)" % len(data)
    number, _, length = outer[0]
    inner_start = len(data) - length
    inner, _ = fields(data[inner_start:])
    return "%s(%d) inner fields %s" % (NAMES.get(number, "?"), number, " ".join("%d:%s=%d" % field for field in inner))


def main():
    path, peer, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    data = open(path, "rb").read()
    at = PCAP_HEADER
    first = None
    while at + RECORD_HEADER <= len(data):
        seconds, micro, caplen, _ = struct.unpack("<IIII", data[at:at + RECORD_HEADER])
        packet = data[at + RECORD_HEADER:at + RECORD_HEADER + caplen]
        at += RECORD_HEADER + caplen
        ip = packet[ETHERNET:]
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        header = (ip[0] & 15) * 4
        protocol = ip[9]
        source = ".".join(str(byte) for byte in ip[12:16])
        source_port = struct.unpack(">H", ip[header:header + 2])[0]
        if source != peer or source_port != port:
            continue
        if protocol == 17:
            payload = ip[header + 8:]
            kind = "udp"
        else:
            offset = (ip[header + 12] >> 4) * 4
            payload = ip[header + offset:]
            kind = "tcp"
        if not payload or len(payload) > MAX_BYTES:
            continue
        if first is None:
            first = seconds + micro / 1e6
        text = describe(payload) if kind == "udp" else describe(payload[(payload[0] & 3) + 1:])
        print("+%.2fs %s %dB %s" % (seconds + micro / 1e6 - first, kind, len(payload), text))


main()
