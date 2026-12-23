"""Raw WebSocket client of live-terminal-socket.sh: <port> <bearer token> <server pid> <table|memory|slow|silence|flood|headers>."""

import base64
import os
import socket
import struct
import sys
import threading
import time

PORT, TOKEN, SERVER, PART = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
CAP = 65537
DATA = b"\0" + b"x" * 65536
MARKER = b"peer-bytes-marker"
TEN_MINUTES = 600
PRINTING = threading.Lock()


def say(text):
    with PRINTING:
        print(text, flush=True)


def connect(mode="echo", extra="", window=None):
    link = socket.socket()
    if window:
        link.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
    link.connect(("127.0.0.1", PORT))
    link.settimeout(40)
    key = base64.b64encode(os.urandom(16)).decode()
    link.sendall(
        f"GET /terminal/ws?{mode} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\nAuthorization: Bearer {TOKEN}\r\n{extra}\r\n".encode()
    )
    head = b""
    for _ in range(4096):
        if head.endswith(b"\r\n\r\n"):
            break
        head += link.recv(1)
    return link, head.decode()


def frame(opcode, payload=b"", final=True, mask=True, declare=None):
    length = len(payload) if declare is None else declare
    bit = 0x80 if mask else 0
    head = bytes([(0x80 if final else 0) | opcode])
    if length < 126:
        head += bytes([bit | length])
    elif length < 65536:
        head += bytes([bit | 126]) + struct.pack(">H", length)
    else:
        head += bytes([bit | 127]) + struct.pack(">Q", length)
    return head + (b"\0\0\0\0" if mask else b"") + payload


def rest(link):
    began, got = time.time(), b""
    try:
        for _ in range(100000):
            piece = link.recv(65536)
            if not piece:
                return got, f"EOF after {1000 * (time.time() - began):.0f} ms"
            got += piece
    except socket.timeout:
        return got, "still open after 40 s"
    except OSError as error:
        return got, f"{error} after {1000 * (time.time() - began):.0f} ms"
    return got, "too much"


def case(name, *frames, mode="echo"):
    link, _ = connect(mode)
    try:
        for one in frames:
            link.sendall(one)
    except OSError as error:
        say(f"   ({name}: send stopped, {error})")
    got, how = rest(link)
    say(f"== {name}: client got {len(got)} bytes {got[:12]!r}.. tail {got[-6:]!r}, {how}")
    link.close()


def memory():
    with open(f"/proc/{SERVER}/status") as status:
        return " ".join(line.split(":")[0] + "=" + line.split()[1] for line in status if line.startswith(("VmRSS", "VmHWM")))


def cpu():
    with open(f"/proc/{SERVER}/stat") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def table():
    close = frame(8)
    case("65 537 bytes, exactly the cap, then close", frame(2, DATA), close)
    case("header declares 65 538, no payload", frame(2, declare=CAP + 1))
    case("header declares 2^62, no payload", frame(2, declare=1 << 62))
    case("two fragments of 40 000", frame(2, b"\0" * 40000, final=False), frame(0, b"\0" * 40000))
    case("20 000 empty continuations, one item", frame(2, b"", final=False), frame(0, b"", final=False) * 20000, frame(0, b"\0x"), close)
    case("unmasked", frame(2, b"\0abc", mask=False))
    case("text", frame(1, b"\0abc"), close)
    case("empty message", frame(2), close)
    case("resize 0x0", frame(2, b"\1\0\0\0\0"), close)
    case("resize 80x24 then 0x02", frame(2, b"\1\0\x50\0\x18"), frame(2, b"\2"), close)
    case("half a frame, then silence", frame(2, DATA[:1000], declare=CAP))
    case("1 001 pings at once", frame(9) * 1001, close)
    case("session ends with a full queue", close * 0, mode="end")
    link, _ = connect("flood")
    time.sleep(12)
    say(f"== flood, client reads nothing: server {memory()}")
    link.close()
    link, _ = connect("echo")
    link.close()
    time.sleep(1)


def headers():
    offered = "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\nSec-WebSocket-Protocol: " + MARKER.decode() + ", xterm\r\n"
    link, head = connect("echo", offered + "X-Marker: " + MARKER.decode() + "\r\n")
    low = head.lower()
    say(f"== offered extension and protocol: {head.splitlines()[0]}, extension echoed {'extensions' in low}, protocol echoed {'protocol:' in low}")
    link.sendall(frame(1, MARKER))
    link.close()
    link, _ = connect()
    link.sendall(frame(8, b"\x03\xe8" + MARKER))
    say(f"== close with a marker reason: {rest(link)}")
    link, _ = connect()
    link.sendall(frame(2, b"\x07" + MARKER) + frame(9, MARKER))
    link.close()
    time.sleep(1)


def full():
    link, _ = connect("hold")
    link.settimeout(3)
    try:
        for _ in range(33):
            link.sendall(frame(2, DATA))
        link.sendall(frame(2, DATA[:65536], declare=CAP))
    except OSError:
        pass
    return link


def memory_attack():
    say(f"== before: {memory()}")
    idle = [connect("hold")[0] for _ in range(64)]
    time.sleep(1)
    say(f"== 64 idle sockets: {memory()}")
    for link in idle:
        link.close()
    unfinished = [connect("hold")[0] for _ in range(64)]
    for link in unfinished:
        link.sendall(frame(2, DATA[:65536], declare=CAP))
    time.sleep(1)
    say(f"== 64 sockets with 65 536 bytes of an unfinished message: {memory()}")
    for link in unfinished:
        link.close()
    links = []
    threads = [threading.Thread(target=lambda: links.append(full())) for _ in range(64)]
    for one in threads:
        one.start()
    for one in threads:
        one.join()
    say(f"== 64 sockets with a full input queue, one waiting item and an unfinished message: {memory()}")
    time.sleep(12)
    say(f"== after the stall: {memory()}")
    for link in links:
        link.close()


def slow():
    link, _ = connect("flood", window=4096)
    began, count, how = time.time(), 0, "still open after 60 s"
    for _ in range(60):
        try:
            piece = link.recv(1)
        except OSError as error:
            how = str(error)
            break
        if not piece:
            how = "EOF"
            break
        count += 1
        time.sleep(1)
    say(f"== one byte a second under output: {count} bytes read, {how} at {time.time() - began:.0f} s (buffered bytes are still read after the cut)")


def drip(name, piece, gap, seconds):
    link, _ = connect()
    reader = threading.Thread(target=lambda: rest(link))
    link.settimeout(seconds)
    reader.start()
    began, how = time.time(), "alive to the end"
    for index in range(int(seconds / gap)):
        try:
            link.sendall(piece(index))
        except OSError as error:
            how = f"cut, seen at {time.time() - began:.0f} s ({error})"
            break
        time.sleep(gap)
    say(f"== {name}: {how}")
    try:
        link.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    reader.join()


def silence():
    half = frame(2, DATA)
    jobs = [
        ("one byte of a frame per 19 s for ten minutes", lambda index: half[index : index + 1], 19, TEN_MINUTES),
        ("one ping per 19 s for ten minutes", lambda _: frame(9), 19, TEN_MINUTES),
        ("ten pings every 20 ms for ten minutes", lambda _: frame(9) * 10, 0.02, TEN_MINUTES),
    ]
    threads = [threading.Thread(target=drip, args=job) for job in jobs]
    for one in threads:
        one.start()
    for one in threads:
        one.join()


def flood():
    for name, pongs, seconds in [("alone", False, 60), ("with a pong every 5 s", True, 60)]:
        link, _ = connect()
        link.sendall(frame(2, b"", final=False))
        block = frame(0, b"", final=False) * 20000
        used, began, sent, next_pong, how = cpu(), time.time(), 0, 5, "alive to the end"
        try:
            for _ in range(10**7):
                passed = time.time() - began
                if passed > seconds:
                    break
                if pongs and passed > next_pong:
                    link.sendall(frame(10))
                    next_pong += 5
                link.sendall(block)
                sent += len(block)
        except OSError as error:
            how = str(error)
        passed = time.time() - began
        busy = 100 * (cpu() - used) / passed
        say(f"== empty continuations {name}: {how} at {passed:.0f} s, {sent / passed / 1e6:.0f} MB/s, server CPU {busy:.0f} % of one core, {memory()}")
        link.close()


{"table": table, "memory": memory_attack, "slow": slow, "silence": silence, "flood": flood, "headers": headers}[PART]()
