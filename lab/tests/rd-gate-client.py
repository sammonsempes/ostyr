#!/usr/bin/env python3
"""Client side of lab/tests/rd-gate-live.sh: scripted RustDesk viewer and device halves for ostyr-rd-gate (T995C).

Usage: rd-gate-client.py <relay-host> <scenario> [arguments]; tokens are read from the lines of stdin where the scenario says so.
Every scenario prints one line `RESULT <scenario> <ok|fail> <detail>`; the peer id of the frames is the first argument after the scenario name."""
import select
import socket
import sys
import time

PORT = 21117
PEER_FIELD = 1
UUID_FIELD = 2
LICENCE_FIELD = 6
TOKEN_FIELD = 8
CLIENT_KEY = "lab-client-key"
FIRST_FRAME_WAIT = 7
PAIR_WAIT = 40
STALL_WAIT = 120
CHUNK = b"x" * 65536
MAX_CHUNKS = 8192


def varint(value):
    out = b""
    for _ in range(10):
        low = value & 0x7F
        value >>= 7
        out += bytes([low | (0x80 if value else 0)])
        if not value:
            break
    return out


def field(number, data):
    return varint(number << 3 | 2) + varint(len(data)) + data


def frame(peer, uuid, token):
    inner = field(PEER_FIELD, peer.encode()) + field(UUID_FIELD, uuid.encode()) + field(LICENCE_FIELD, CLIENT_KEY.encode())
    if token is not None:
        inner += field(TOKEN_FIELD, token.encode())
    body = field(18, inner)
    length = len(body)
    tagged = length << 2 | (0 if length < 0x40 else 1 if length < 0x4000 else 2)
    header_length = 1 if length < 0x40 else 2 if length < 0x4000 else 3
    return tagged.to_bytes(header_length, "little") + body


def connect(host):
    return socket.create_connection((host, PORT), timeout=5)


def closed_within(sock, seconds):
    sock.settimeout(seconds)
    try:
        return sock.recv(1) == b""
    except socket.timeout:
        return False
    except OSError:
        return True


def result(name, ok, detail=""):
    print("RESULT %s %s %s" % (name, "ok" if ok else "fail", detail), flush=True)


def start_pair(host, peer, uuid, viewer_token, device_token, device_first=False):
    first_token, second_token = (device_token, viewer_token) if device_first else (viewer_token, device_token)
    first = connect(host)
    first.sendall(frame(peer, uuid, first_token))
    time.sleep(0.7)
    second = connect(host)
    second.sendall(frame(peer, uuid, second_token))
    time.sleep(1.5)
    return (second, first) if device_first else (first, second)


def cross(name, viewer, device):
    viewer.sendall(b"V2D-hello")
    device.settimeout(5)
    seen = device.recv(64)
    device.sendall(b"D2V-hello")
    viewer.settimeout(5)
    back = viewer.recv(64)
    result(name, seen == b"V2D-hello" and back == b"D2V-hello", "viewer to device %r, device to viewer %r" % (seen, back))


def pair(host, peer, uuid, viewer_token, device_token):
    viewer, device = start_pair(host, peer, uuid, viewer_token, device_token)
    cross("pair", viewer, device)
    viewer.close()
    device.close()


def devicefirst(host, peer, uuid, viewer_token, device_token):
    viewer, device = start_pair(host, peer, uuid, viewer_token, device_token, device_first=True)
    cross("devicefirst", viewer, device)
    viewer.close()
    device.close()


def squat(host, peer, uuid, attacker_token, viewer_token, device_token):
    attacker = connect(host)
    attacker.sendall(frame(peer, uuid, attacker_token))
    time.sleep(0.7)
    viewer, device = start_pair(host, peer, uuid, viewer_token, device_token)
    cross("squat", viewer, device)
    viewer.close()
    device.close()
    attacker.close()


def third(host, peer, uuid, viewer_token, device_token, third_token):
    viewer, device = start_pair(host, peer, uuid, viewer_token, device_token)
    extra = connect(host)
    extra.sendall(frame(peer, uuid, third_token))
    closed = closed_within(extra, 5)
    cross("third", viewer, device)
    result("third_closed", closed, "the third half of a paired session is closed while the pair still carries bytes")
    viewer.close()
    device.close()


def refused(host, peer, uuid, token):
    sock = connect(host)
    sock.sendall(frame(peer, uuid, token))
    result("refused", closed_within(sock, 5))


def replay(host, peer, uuid, token):
    attacker = connect(host)
    attacker.sendall(frame(peer, uuid, token))
    time.sleep(0.7)
    legitimate = connect(host)
    legitimate.sendall(frame(peer, uuid, token))
    result("replay", closed_within(legitimate, 5), "the legitimate viewer is refused, the attacker holds the pending slot")
    attacker.close()


def slow(host):
    sock = connect(host)
    sock.sendall(b"\x40")
    started = time.time()
    closed = closed_within(sock, FIRST_FRAME_WAIT + 3)
    result("slow", closed and time.time() - started < FIRST_FRAME_WAIT + 2, "closed after %.1f s" % (time.time() - started))


def silent(host, count):
    socks = [connect(host) for _ in range(count)]
    time.sleep(1)
    closed = sum(1 for sock in socks if closed_within(sock, 0.2))
    result("silent", closed == count - 8, "%d of %d silent sockets closed at once" % (closed, count))


def viewers(host, peer, count):
    lines = [line.strip() for line in sys.stdin if line.strip()]
    socks = []
    for index, token in enumerate(lines[:count]):
        sock = connect(host)
        sock.sendall(frame(peer, "flood-%d" % index, token))
        socks.append(sock)
    time.sleep(2)
    closed = sum(1 for sock in socks if closed_within(sock, 0.2))
    result("viewers", closed == count - 16, "%d of %d viewers closed at once" % (closed, count))


def nopair(host, peer, uuid, token):
    sock = connect(host)
    sock.sendall(frame(peer, uuid, token))
    started = time.time()
    closed = closed_within(sock, PAIR_WAIT)
    elapsed = time.time() - started
    result("nopair", closed and 28 < elapsed < 36, "closed after %.1f s" % elapsed)


def stall(host, peer, uuid, viewer_token, device_token):
    viewer, device = start_pair(host, peer, uuid, viewer_token, device_token)
    started = time.time()
    viewer.settimeout(STALL_WAIT)
    sent = 0
    ended = False
    try:
        for _ in range(MAX_CHUNKS):
            viewer.sendall(CHUNK)
            sent += len(CHUNK)
            if time.time() - started > STALL_WAIT:
                break
    except OSError:
        ended = True
    result("stall", ended or closed_within(viewer, 1), "sent %d bytes while the device never read, ended after %.1f s" % (sent, time.time() - started))
    device.close()


def tokenless_viewer(host, peer, uuid):
    sock = connect(host)
    sock.sendall(frame(peer, uuid, None))
    return sock


def tokenpair(host, peer, uuid, device_token, delay):
    viewer = tokenless_viewer(host, peer, uuid)
    time.sleep(float(delay))
    device = connect(host)
    device.sendall(frame(peer, uuid, device_token))
    time.sleep(1.5)
    cross("tokenpair", viewer, device)
    second = tokenless_viewer(host, peer, uuid)
    result("tokenpair_second_closed", closed_within(second, 5), "a second tokenless viewer of the paired uuid is closed")
    viewer.close()
    device.close()


def tokendevicefirst(host, peer, uuid, device_token):
    device = connect(host)
    device.sendall(frame(peer, uuid, device_token))
    time.sleep(0.7)
    viewer = tokenless_viewer(host, peer, uuid)
    time.sleep(1.5)
    cross("tokendevicefirst", viewer, device)
    viewer.close()
    device.close()


def tokenlate(host, peer, uuid, device_token, delay):
    viewer = tokenless_viewer(host, peer, uuid)
    time.sleep(float(delay))
    closed = closed_within(viewer, 1)
    device = connect(host)
    device.sendall(frame(peer, uuid, device_token))
    result("tokenlate", closed, "the viewer that waited %s s is closed before the device arrives" % delay)
    device.close()


def tokenwrongpeer(host, peer, uuid, device_token, wrong):
    device = connect(host)
    device.sendall(frame(peer, uuid, device_token))
    time.sleep(0.7)
    other = tokenless_viewer(host, wrong, uuid)
    time.sleep(1)
    real = tokenless_viewer(host, peer, uuid)
    time.sleep(1.5)
    cross("tokenwrongpeer", real, device)
    other.close()
    real.close()
    device.close()


def tokenrefused(host, peer, uuid):
    viewer = tokenless_viewer(host, peer, uuid)
    result("tokenrefused", closed_within(viewer, 3), "a tokenless viewer is closed at once")


def tokennodevice(host, peer, uuid):
    viewer = tokenless_viewer(host, peer, uuid)
    started = time.time()
    closed = closed_within(viewer, 10)
    elapsed = time.time() - started
    result("tokennodevice", closed and 3 < elapsed < 8, "closed after %.1f s" % elapsed)


def devicehalf(host, peer, uuid, token, hold):
    device = connect(host)
    device.sendall(frame(peer, uuid, token))
    time.sleep(float(hold))
    result("devicehalf", True, "the signed device half was sent and held %s s" % hold)
    device.close()


def tokenheld(host, peer, uuid, device_token, limit):
    viewer = tokenless_viewer(host, peer, uuid)
    time.sleep(0.05)
    device = connect(host)
    device.sendall(frame(peer, uuid, device_token))
    started = time.time()
    open_legs = [viewer, device]
    closed_at = []
    for _tick in range(int(limit)):
        if not open_legs:
            break
        time.sleep(1.0)
        ready, _, _ = select.select(open_legs, [], [], 0)
        for leg in ready:
            if leg.recv(4096) == b"":
                closed_at.append(round(time.time() - started, 1))
                open_legs.remove(leg)
        for leg in open_legs:
            try:
                leg.sendall(b"k")
            except OSError:
                pass
    result("tokenheld", not open_legs, "legs closed after %s s, still open %d" % (closed_at, len(open_legs)))
    viewer.close()
    device.close()


def main():
    host, scenario, *rest = sys.argv[1:]
    table = {
        "pair": pair,
        "devicefirst": devicefirst,
        "squat": squat,
        "third": third,
        "refused": refused,
        "replay": replay,
        "slow": lambda host_name: slow(host_name),
        "silent": lambda host_name, count: silent(host_name, int(count)),
        "viewers": lambda host_name, peer, count: viewers(host_name, peer, int(count)),
        "nopair": nopair,
        "stall": stall,
        "tokenpair": tokenpair,
        "tokendevicefirst": tokendevicefirst,
        "tokenlate": tokenlate,
        "tokenwrongpeer": tokenwrongpeer,
        "tokennodevice": tokennodevice,
        "tokenrefused": tokenrefused,
        "devicehalf": devicehalf,
        "tokenheld": tokenheld,
    }
    table[scenario](host, *rest)


main()
