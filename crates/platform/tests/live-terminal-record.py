"""WebSocket client of live-terminal-record.sh and live-terminal.sh: <port> <bearer token> <session id> <scenario>; with TICKET set, through the real route."""

import base64
import hashlib
import os
import re
import socket
import struct
import sys
import threading
import time

PORT, TOKEN, SESSION, SCENARIO = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
SHOWN = 700
SEEN = bytearray()
ENDS = []
STARTED = time.time()


def say(text):
    print(f"[{time.time() - STARTED:6.2f}] {text}", flush=True)


def door():
    ticket = os.environ.get("TICKET", "")
    return ("/terminal/ws", f"X-Ostyr-Terminal-Ticket: {ticket}\r\n") if ticket else (f"/terminal/probe?{SESSION}", "")


def connect():
    path, header = door()
    link = socket.create_connection(("127.0.0.1", PORT))
    key = base64.b64encode(os.urandom(16)).decode()
    link.sendall(
        f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\nAuthorization: Bearer {TOKEN}\r\n{header}\r\n".encode()
    )
    head = b""
    for _ in range(4096):
        if head.endswith(b"\r\n\r\n"):
            break
        head += link.recv(1)
    if b" 101 " not in head:
        say("refused: " + head.decode().splitlines()[0] + " " + link.recv(200).decode(errors="replace"))
        sys.exit(1)
    return link


def frame(opcode, payload=b""):
    head = bytes([0x80 | opcode])
    if len(payload) < 126:
        head += bytes([0x80 | len(payload)])
    elif len(payload) < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", len(payload))
    return head + b"\0\0\0\0" + payload


def exact(link, count):
    data = b""
    while len(data) < count:
        piece = link.recv(count - len(data))
        if not piece:
            raise EOFError
        data += piece
    return data


def reader(link, lock):
    try:
        while True:
            first, second = exact(link, 2)
            length = second & 127
            if length == 126:
                length = struct.unpack(">H", exact(link, 2))[0]
            elif length == 127:
                length = struct.unpack(">Q", exact(link, 8))[0]
            body = exact(link, length)
            if first & 15 == 9:
                with lock:
                    link.sendall(frame(10, body))
            elif first & 15 == 8:
                with lock:
                    link.sendall(frame(8))
                raise EOFError
            elif body[:1] == b"\0":
                SEEN.extend(body[1:])
            elif body[:1] == b"\3":
                ENDS.append(body[1])
                say(f"end frame, reason byte {body[1]}")
    except (EOFError, OSError) as error:
        ENDS.append(None)
        say(f"socket closed {type(error).__name__}")


class Client:
    def __init__(self):
        self.link, self.lock = connect(), threading.Lock()
        self.thread = threading.Thread(target=reader, args=(self.link, self.lock), daemon=True)
        self.thread.start()

    def send(self, opcode, payload):
        try:
            with self.lock:
                self.link.sendall(frame(opcode, payload))
            return True
        except OSError:
            return False

    def type(self, data):
        return self.send(2, b"\0" + data)

    def resize(self, cols, rows):
        return self.send(2, b"\1" + struct.pack(">HH", cols, rows))

    def wait(self, pattern, seconds=20):
        limit = time.time() + seconds
        while time.time() < limit and not re.search(pattern, bytes(SEEN)) and not ENDS:
            time.sleep(0.02)
        return bool(re.search(pattern, bytes(SEEN)))

    def finish(self, seconds=60):
        self.thread.join(seconds)
        say(f"over: {bool(ENDS)}, output {len(SEEN)} bytes")


def ready():
    client = Client()
    client.resize(100, 40)
    say(f"prompt seen: {client.wait(rb'[$#] ')}")
    return client


def shell():
    client = ready()
    client.type(b"id\n")
    client.wait(rb"uid=\d+")
    client.type(b"stty size\n")
    say(f"size read back: {client.wait(rb'40 100')}")
    client.resize(120, 50)
    time.sleep(0.5)
    client.type(b"stty size\n")
    say(f"new size read back: {client.wait(rb'50 120')}")
    client.type(b"exit\n")
    client.finish()
    say(repr(bytes(SEEN[-SHOWN:])))


def idle():
    client = ready()
    for _ in range(60):
        if ENDS or not client.send(10, b""):
            break
        time.sleep(1)
    client.finish()


def typing():
    client = ready()
    for _ in range(90):
        if ENDS or not client.type(b"#"):
            break
        time.sleep(1)
    client.finish()


def slow_typing():
    client = ready()
    for number in range(300):
        if ENDS or not client.type(b"echo n%d\n" % number):
            break
        time.sleep(0.2)
    client.finish()


def typeblind():
    """Types without waiting for a prompt that a frozen disk never lets through."""
    client = Client()
    for _ in range(12):
        client.type(b"touch /tmp/blind-ran\n")
        time.sleep(0.5)
    client.finish(30)


def paste(message, count, pause=0):
    """Random bytes to a program that writes them down; sent.bin is what was pasted, and the setup line is the input before it."""
    client = ready()
    total, block = message * count, min(message, 64)
    content = os.urandom(total)
    with open(os.environ.get("SENT", "/dev/null"), "wb") as kept:
        kept.write(content)
    setup = b"cd; stty raw -echo; dd bs=%d count=%d iflag=fullblock of=paste.bin 2>/dev/null; stty sane; echo got-$(stat -c %%s paste.bin)\n"
    client.type(setup % (block, total // block))
    time.sleep(float(os.environ.get("HOLD", "1.5")))
    began = time.time()
    open(os.environ.get("PASTING", "/dev/null"), "w").close()
    sent = 0
    for place in range(0, total, message):
        sent += client.type(content[place : place + message])
        time.sleep(pause)
    say(f"pasted {sent} of {count} messages of {message} bytes in {time.time() - began:.2f} s")
    say(f"whole paste read: {client.wait(rb'got-%d' % total, 120)} after {time.time() - began:.2f} s")
    say(f"sha256 pasted {hashlib.sha256(content).hexdigest()}")
    if not ENDS:
        client.send(2, b"\2")
    client.finish()


def keys():
    client = ready()
    client.type(b"stty -echo; exec cat\n")
    time.sleep(1)
    times = []
    for number in range(int(os.environ.get("KEYS", "200"))):
        mark = b"k%03d" % number
        began = time.time()
        client.type(mark + b"\n")
        client.wait(mark, 5)
        times.append((time.time() - began) * 1000)
        time.sleep(float(os.environ.get("KEY_PAUSE", "0")))
    times.sort()
    say(f"echo of a key in ms: median {times[len(times) // 2]:.1f} p95 {times[len(times) * 95 // 100]:.1f} max {times[-1]:.1f}")
    client.send(2, b"\2")
    client.finish()


def sleeping():
    """A program that reads nothing."""
    client = ready()
    client.type(b"stty raw -echo; sleep 100\n")
    time.sleep(1)
    began = time.time()
    sent = sum(client.type(b"p" * 65536) for _ in range(int(os.environ.get("COUNT", "16"))))
    client.finish(90)
    say(f"{sent} messages, ended {time.time() - began:.1f} s after the first")


def echoing():
    client = ready()
    client.type(b"stty raw -echo; cat\n")
    time.sleep(1)
    base, count = len(SEEN), int(os.environ.get("COUNT", "16"))
    content = os.urandom(65536 * count)
    began = time.time()
    typist = threading.Thread(target=lambda: [client.type(content[place : place + 65536]) for place in range(0, len(content), 65536)], daemon=True)
    typist.start()
    limit = time.time() + 180
    told = 0
    while time.time() < limit and len(SEEN) - base < len(content) and not ENDS:
        time.sleep(0.05)
        if time.time() - began > told:
            say(f"{len(SEEN) - base} bytes back")
            told += 1
    same = bytes(SEEN[base : base + len(content)]) == content
    say(f"echoed {len(SEEN) - base} of {len(content)} in {time.time() - began:.1f} s, the same bytes: {same}, ends {ENDS}")
    client.send(2, b"\2")
    client.finish()


def digesting():
    """20 MiB read by a program that answers with their digest."""
    client = ready()
    content = os.urandom(65536 * int(os.environ.get("COUNT", "320")))
    client.type(b"stty raw -echo; head -c %d | sha256sum; stty sane\n" % len(content))
    time.sleep(1.5)
    for _ in range(1200):
        if not os.environ.get("BARRIER") or os.path.exists(os.environ["BARRIER"]):
            break
        time.sleep(0.1)
    began = time.time()
    say(f"started at {began:.2f}")
    for place in range(0, len(content), 65536):
        client.type(content[place : place + 65536])
    whole = client.wait(hashlib.sha256(content).hexdigest().encode(), 300)
    say(f"digest of {len(content)} bytes the same: {whole} after {time.time() - began:.1f} s")
    client.send(2, b"\2")
    client.finish()


def resizing():
    """A paste with a thousand resizes a second beside it, or RATE of them."""
    client, rate = ready(), int(os.environ.get("RATE", "1000"))
    client.type(b"cd; stty raw -echo; dd bs=64 count=16384 iflag=fullblock of=paste.bin 2>/dev/null; stty sane; echo got-$(stat -c %s paste.bin)\n")
    time.sleep(1.5)
    began = time.time()
    for turn in range(5000):
        if turn % 300 == 0 and turn < 4800:
            client.type(b"p" * 65536)
        if ENDS or not client.resize(80 + turn % 2, 24):
            break
        time.sleep(max(0.0, began + turn / rate - time.time()))
    say(f"{turn + 1} resizes in {time.time() - began:.1f} s, whole paste read: {client.wait(rb'got-1048576', 60)}")
    client.send(2, b"\2")
    client.finish()


def flood_output():
    client = ready()
    client.type(b"for i in $(seq 1 600); do head -c 65536 /dev/zero | tr '\\0' 'z'; sleep 0.05; done\n")
    client.finish(120)


def closing():
    client = ready()
    client.send(2, b"\2")
    client.finish()


def yes():
    client = ready()
    client.type(b"yes | head -c 1000000; echo; echo do''ne\n")
    say(f"a million bytes read back: {client.wait(rb'done', 60)}")
    client.type(b"exit\n")
    client.finish()


def markers():
    client = ready()
    client.type(b"true typed-marker-7731; printf 'printed-%s\\n' marker-7731\n")
    say(f"printed: {client.wait(rb'printed-marker-7731')}")
    client.type(b"exit\n")
    client.finish()


def leave(step):
    pauses = {"at-join": 0.0, "at-reserve": 0.005, "at-header": 0.03, "early": 1.0, "mid": 2.0, "close": 0.0, "paste": 0.2}
    client = Client()
    if step == "paste":
        client.wait(rb"[$#] ")
        client.type(b"cd; stty raw -echo; cat | (sleep 3; cat >paste.bin)\n")
        time.sleep(1)
        threading.Thread(target=lambda: [client.type(b"p" * 65536) for _ in range(320)], daemon=True).start()
    if step == "close":
        client.wait(rb"[$#] ")
        client.type(b"exit\n")
        client.wait(rb"exit")
    time.sleep(pauses[step])
    try:
        client.link.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.link.shutdown(socket.SHUT_RDWR)
        client.link.close()
    except OSError:
        say("the server had closed already")


PASTES = {"paste-large": (65536, 16), "paste-huge": (65536, 320), "paste-small": (8, 500), "paste-paced": (65536, 320, 0.02)}
PLAIN = [closing, yes, typeblind, keys, sleeping, echoing, digesting, resizing, shell, idle, typing, slow_typing, flood_output, markers]


if SCENARIO.startswith("leave-"):
    leave(SCENARIO.removeprefix("leave-"))
elif SCENARIO in PASTES:
    paste(*PASTES[SCENARIO])
else:
    {play.__name__.replace("_", "-"): play for play in PLAIN}[SCENARIO]()
