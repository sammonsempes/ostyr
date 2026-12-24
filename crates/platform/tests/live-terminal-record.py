"""WebSocket client of live-terminal-record.sh: <port> <bearer token> <session id> <scenario>."""

import base64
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


def connect():
    link = socket.create_connection(("127.0.0.1", PORT))
    key = base64.b64encode(os.urandom(16)).decode()
    link.sendall(
        f"GET /terminal/ws?{SESSION} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n".encode()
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


def paste(message, count):
    client = ready()
    total = message * count
    client.type(b"cd; stty raw -echo; dd bs=%d count=%d iflag=fullblock of=paste.bin 2>/dev/null; stty sane; echo got-$(stat -c %%s paste.bin)\n" % (min(message, 64), total // min(message, 64)))
    time.sleep(1.5)
    began = time.time()
    sent = sum(client.type(b"p" * message) for _ in range(count))
    say(f"pasted {sent} of {count} messages of {message} bytes in {time.time() - began:.2f} s")
    say(f"whole paste echoed back: {client.wait(rb'got-%d' % total, 25)}")
    if not ENDS:
        client.send(2, b"\2")
    client.finish()
    say(repr(bytes(SEEN[-120:])))


def flood_output():
    client = ready()
    client.type(b"for i in $(seq 1 600); do head -c 65536 /dev/zero | tr '\\0' 'z'; sleep 0.05; done\n")
    client.finish(120)


def markers():
    client = ready()
    client.type(b"true typed-marker-7731; printf 'printed-%s\\n' marker-7731\n")
    say(f"printed: {client.wait(rb'printed-marker-7731')}")
    client.type(b"exit\n")
    client.finish()


def leave(step):
    pauses = {"at-join": 0.0, "at-reserve": 0.005, "at-header": 0.03, "mid": 2.0, "close": 0.0}
    client = Client()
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


if SCENARIO.startswith("leave-"):
    leave(SCENARIO.removeprefix("leave-"))
elif SCENARIO == "paste-large":
    paste(65536, 16)
elif SCENARIO == "paste-small":
    paste(8, 500)
else:
    {"shell": shell, "idle": idle, "typing": typing, "slow-typing": slow_typing, "flood-output": flood_output, "markers": markers}[SCENARIO]()
