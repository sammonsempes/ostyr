#!/usr/bin/env python3
"""Reads a classic pcap of the relay port and prints, per TCP stream, the shape of the first frame of each direction (T1182).

Usage: python3 -I rd-frame-fields.py <pcap file> [port]
Prints field numbers, wire types and lengths only, never a value. A frame over MAX_FRAME bytes or with more than MAX_FIELDS fields is refused.
Then prints the time offset (seconds) and the payload size of the next packets of each stream, up to MAX_PACKETS, which gives the heartbeat period."""
import struct
import sys

DEFAULT_PORT = 21117
MAX_FRAME = 1024
MAX_FIELDS = 32
MAX_PACKETS = 40
MAX_PCAP_BYTES = 64 * 1024 * 1024
ETHERNET = 1
PCAP_MAGIC = 0xA1B2C3D4
ETHERNET_HEADER = 14
IPV4_ETHERTYPE = 0x0800
TCP_PROTOCOL = 6
SYN_FLAG = 0x02
ACK_FLAG = 0x10
WIRE_NAMES = {0: "varint", 1: "i64", 2: "len", 5: "i32"}
MAX_NESTING = 1


def read_varint(data, position):
    value = 0
    shift = 0
    for index in range(position, min(len(data), position + 10)):
        byte = data[index]
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, index + 1
    return None, position


def describe_fields(data, nesting):
    """Returns a list of text items for the protobuf fields of data, or None when it does not parse as a message."""
    items = []
    position = 0
    while position < len(data) and len(items) <= MAX_FIELDS:
        key, position = read_varint(data, position)
        if key is None or key >> 3 == 0 or key & 7 not in WIRE_NAMES:
            return None
        number = key >> 3
        wire = key & 7
        if wire == 0:
            value, position = read_varint(data, position)
            if value is None:
                return None
            items.append(f"{number}:varint")
        elif wire == 2:
            length, position = read_varint(data, position)
            if length is None or position + length > len(data):
                return None
            inner = None
            if nesting < MAX_NESTING and length:
                inner = describe_fields(data[position:position + length], nesting + 1)
            items.append(f"{number}:len={length}" + (" {" + " ".join(inner) + "}" if inner else ""))
            position += length
        elif wire == 1:
            position += 8
            items.append(f"{number}:i64")
        else:
            position += 4
            items.append(f"{number}:i32")
    return items if len(items) <= MAX_FIELDS and position == len(data) else None


def describe_frame(payload):
    if not payload:
        return "empty"
    header_length = (payload[0] & 3) + 1
    if len(payload) < header_length:
        return "short header"
    length = int.from_bytes(payload[:header_length], "little") >> 2
    if length > MAX_FRAME:
        return f"refused: frame length {length} over {MAX_FRAME}"
    body = payload[header_length:header_length + length]
    if len(body) < length:
        return f"incomplete: frame length {length}, {len(body)} bytes in the first segment"
    fields = describe_fields(body, 0)
    return f"frame length {length} " + ("fields " + " ".join(fields) if fields is not None else "not a protobuf message (or over the field cap)")


def packets(path, port):
    with open(path, "rb") as handle:
        data = handle.read(MAX_PCAP_BYTES)
    magic, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", data[:24])
    if magic != PCAP_MAGIC or linktype != ETHERNET:
        raise SystemExit("only classic little-endian ethernet pcap is read")
    position = 24
    while position + 16 <= len(data):
        seconds, micros, captured, _ = struct.unpack("<IIII", data[position:position + 16])
        frame = data[position + 16:position + 16 + captured]
        position += 16 + captured
        if len(frame) < ETHERNET_HEADER + 20 or struct.unpack(">H", frame[12:14])[0] != IPV4_ETHERTYPE:
            continue
        ip = frame[ETHERNET_HEADER:]
        ip_length = (ip[0] & 15) * 4
        if ip[9] != TCP_PROTOCOL:
            continue
        tcp = ip[ip_length:]
        source_port, destination_port, sequence = struct.unpack(">HHI", tcp[:8])
        flags = tcp[13]
        payload = tcp[(tcp[12] >> 4) * 4:struct.unpack(">H", ip[2:4])[0] - ip_length]
        if port in (source_port, destination_port):
            source = ".".join(map(str, ip[12:16]))
            destination = ".".join(map(str, ip[16:20]))
            yield seconds + micros / 1e6, source, source_port, destination, destination_port, sequence, flags, payload


def main():
    path = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    streams = {}
    order = []
    for when, source, source_port, destination, destination_port, sequence, flags, payload in packets(path, port):
        client = (source, source_port) if destination_port == port else (destination, destination_port)
        if client not in streams:
            streams[client] = {"start": when, "syn": None, "first": {}, "packets": []}
            order.append(client)
        stream = streams[client]
        direction = "to-relay" if destination_port == port else "from-relay"
        if flags & SYN_FLAG and not flags & ACK_FLAG:
            stream["syn"] = when
        if payload:
            stream["first"].setdefault(direction, describe_frame(payload))
            stream["packets"].append((when, direction, len(payload)))
    origin = streams[order[0]]["start"] if order else 0
    for index, client in enumerate(order):
        stream = streams[client]
        print(f"stream {index} client {client[0]} opened at +{stream['start'] - origin:.3f}s")
        for direction in ("to-relay", "from-relay"):
            print(f"  first {direction}: {stream['first'].get(direction, 'no payload')}")
        shown = stream["packets"][:MAX_PACKETS]
        print("  packets: " + " ".join(f"+{when - stream['start']:.2f}s:{direction[0]}{size}" for when, direction, size in shown))


main()
