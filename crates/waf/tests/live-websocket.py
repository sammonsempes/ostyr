"""Stand-in of live-websocket.sh: a WebSocket upstream, its client and a sniffer of the AppSec request headers.

upstream <port> <log> [<cert> <key>] [--drop-after S]
client <host> <port> <cafile|-> <path> <action> [argument...] [--header 'Name: value']... [--bind-port N]
sniff <port> <seconds>
cap <server>
edit <stream_timeout|stream_close_delay|nofilter> <value>
"""

import base64
import json
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time

TEXT, BINARY, CLOSE, PING, PONG = 1, 2, 8, 9, 10
CHUNK = 65536
PING_SECONDS = 15
NAME = os.environ.get("WS_HOST", "lab.example")
PARALLEL_PAGES = 6
CAP = 8
STEPS = 100_000_000
PRINTING = threading.Lock()
START = time.monotonic()


def say(text):
    with PRINTING:
        print(f"t={time.monotonic() - START:8.2f} {text}", flush=True)


def frame(opcode, payload=b"", mask=False):
    bit = 0x80 if mask else 0
    head = bytes([0x80 | opcode])
    if len(payload) < 126:
        head += bytes([bit | len(payload)])
    elif len(payload) < 65536:
        head += bytes([bit | 126]) + struct.pack(">H", len(payload))
    else:
        head += bytes([bit | 127]) + struct.pack(">Q", len(payload))
    return head + (b"\0\0\0\0" if mask else b"") + payload


def unmask(data, key):
    size = len(data)
    pad = (key * (size // 4 + 1))[:size]
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(size, "big") if size else b""


def split(buffered):
    """The first whole frame of the buffer as (opcode, payload, used), or None."""
    found = None
    if len(buffered) >= 2:
        opcode, length, masked = buffered[0] & 0x0F, buffered[1] & 0x7F, buffered[1] & 0x80
        at = 2
        if length == 126 and len(buffered) >= 4:
            length, at = struct.unpack(">H", buffered[2:4])[0], 4
        elif length == 127 and len(buffered) >= 10:
            length, at = struct.unpack(">Q", buffered[2:10])[0], 10
        key = buffered[at : at + 4] if masked else b""
        at += 4 if masked else 0
        if len(buffered) >= at + length:
            payload = bytes(buffered[at : at + length])
            found = (opcode, unmask(payload, bytes(key)) if masked else payload, at + length)
    return found


def read_head(link):
    head = b""
    for _ in range(70000):
        if head.endswith(b"\r\n\r\n"):
            break
        piece = link.recv(1)
        if not piece:
            break
        head += piece
    return head.decode("latin-1")


class Served:
    """One accepted connection of the upstream."""

    def __init__(self, number, link):
        self.number, self.link = number, link
        self.sending = threading.Lock()
        self.ended = threading.Event()
        self.started = time.monotonic()

    def note(self, text):
        say(f"conn={self.number} age={time.monotonic() - self.started:.2f} {text}")

    def send(self, opcode, payload=b""):
        sent = False
        if not self.ended.is_set():
            try:
                with self.sending:
                    self.link.sendall(frame(opcode, payload))
                sent = True
            except OSError as error:
                self.note(f"send_failed {type(error).__name__}: {error}")
                self.end()
        return sent

    def end(self):
        self.ended.set()
        try:
            self.link.shutdown(socket.SHUT_RDWR)
        except OSError as error:
            say(f"conn={self.number} shutdown: {error}")


def pinger(served):
    for _ in range(STEPS):
        if served.ended.wait(PING_SECONDS) or not served.send(PING):
            break


def flow(served, seconds, rate):
    until = time.monotonic() + seconds
    sent = 0
    for step in range(STEPS):
        if time.monotonic() >= until or not served.send(BINARY, b"f" * rate):
            break
        sent += rate
        served.ended.wait(max(0.0, step + 1 - (time.monotonic() - (until - seconds))))
    served.note(f"flow_done bytes={sent}")


def burst(served, total):
    sent = 0
    for _ in range(total // CHUNK):
        if not served.send(BINARY, b"b" * CHUNK):
            break
        sent += CHUNK
    served.note(f"burst_done bytes={sent}")


def command(served, opcode, payload):
    words = payload.split() if opcode == TEXT else []
    name = words[0] if words else b""
    if name == b"flow":
        threading.Thread(target=flow, args=(served, int(words[1]), int(words[2])), daemon=True).start()
    elif name == b"burst":
        threading.Thread(target=burst, args=(served, int(words[1])), daemon=True).start()
    elif name == b"bye":
        served.note(f"we_close code={int(words[1])}")
        served.send(CLOSE, struct.pack(">H", int(words[1])))
    elif name == b"deaf":
        served.note("deaf: no further read")
        served.ended.wait()
    elif opcode in (TEXT, BINARY) and len(payload) < CHUNK:
        served.send(opcode, payload)


def listen_frames(served):
    buffered = bytearray()
    for _ in range(STEPS):
        found = split(buffered)
        if served.ended.is_set():
            break
        if found is None:
            piece = served.link.recv(CHUNK)
            if not piece:
                served.note("peer_eof")
                break
            buffered += piece
            continue
        opcode, payload, used = found
        del buffered[:used]
        if opcode == CLOSE:
            code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 0
            served.note(f"peer_close code={code}")
            served.send(CLOSE, payload)
            break
        if opcode == PING:
            served.send(PONG, payload)
        elif opcode != PONG:
            command(served, opcode, payload)


def serve_one(number, raw, context, drop_after):
    served = None
    try:
        raw.settimeout(20)
        link = context.wrap_socket(raw, server_side=True) if context else raw
        for _ in range(1000):
            head = read_head(link)
            if not head:
                break
            line = head.split("\r\n", 1)[0]
            names = {part.split(":", 1)[0].lower(): part.split(":", 1)[1].strip() for part in head.split("\r\n")[1:] if ":" in part}
            if names.get("upgrade", "").lower() != "websocket":
                link.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
                say(f"conn={number} checked {line}")
                continue
            link.settimeout(None)
            link.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: stand-in\r\n\r\n")
            served = Served(number, link)
            target = line.split(" ")[1]
            pings = "ping=0" not in target
            served.note(f"open target={target} pings={pings}")
            if pings:
                threading.Thread(target=pinger, args=(served,), daemon=True).start()
            if drop_after:
                threading.Timer(drop_after, lambda: (served.note("we_drop"), served.end())).start()
            listen_frames(served)
            break
    except OSError as error:
        if served:
            served.note(f"read_failed {type(error).__name__}: {error}")
    finally:
        if served:
            served.note("end")
            served.end()
        raw.close()


def upstream(arguments):
    drop_after = 0
    if "--drop-after" in arguments:
        at = arguments.index("--drop-after")
        drop_after = float(arguments[at + 1])
        arguments = arguments[:at] + arguments[at + 2 :]
    host, port = arguments[0].rsplit(":", 1) if ":" in arguments[0] else ("127.0.0.1", arguments[0])
    context = None
    if len(arguments) > 2:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(arguments[2], arguments[3])
    sys.stdout = open(arguments[1], "a", encoding="utf-8")
    listener = socket.create_server((host, int(port)), backlog=128)
    say(f"listening port={port}")
    for number in range(STEPS):
        raw, _ = listener.accept()
        threading.Thread(target=serve_one, args=(number, raw, context, drop_after), daemon=True).start()


class Client:
    """One upgraded connection through the firewall."""

    def __init__(self, host, port, cafile, path, headers, bind_port=0, window=0):
        raw = socket.socket()
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if window:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
        if bind_port:
            raw.bind(("0.0.0.0", bind_port))
        raw.settimeout(45)
        raw.connect((host, int(port)))
        if cafile != "-":
            context = ssl.create_default_context(cafile=None if cafile == "none" else cafile)
            if cafile == "none":
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            raw = context.wrap_socket(raw, server_hostname=NAME)
        self.link = raw
        self.started = time.monotonic()
        key = base64.b64encode(os.urandom(16)).decode()
        extra = "".join(f"{header}\r\n" for header in headers)
        self.link.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {NAME}:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n{extra}\r\n".encode()
        )
        self.head = read_head(self.link)
        self.status = self.head.split(" ")[1] if " " in self.head else "none"
        self.buffered = bytearray()
        self.pings = 0
        self.received = 0
        self.ended = None

    def age(self):
        return time.monotonic() - self.started

    def send(self, opcode, payload=b""):
        self.link.sendall(frame(opcode, payload, mask=True))

    def pump(self, seconds, wanted=None):
        """Reads for `seconds`, answering pings; stops at the wanted payload or at the end of the connection."""
        until = time.monotonic() + seconds
        got = False
        for _ in range(STEPS):
            found = split(self.buffered)
            left = until - time.monotonic()
            if got or self.ended or (found is None and left <= 0):
                break
            if found is None:
                pending = isinstance(self.link, ssl.SSLSocket) and self.link.pending()
                if pending or select.select([self.link], [], [], min(left, 1.0))[0]:
                    try:
                        piece = self.link.recv(CHUNK)
                    except OSError as error:
                        piece, self.ended = b"", f"{type(error).__name__}: {error}"
                    if not piece:
                        self.ended = self.ended or "EOF"
                    self.buffered += piece
                continue
            opcode, payload, used = found
            del self.buffered[:used]
            if opcode == PING:
                self.pings += 1
                try:
                    self.send(PONG, payload)
                except OSError as error:
                    self.ended = f"pong {type(error).__name__}: {error}"
            elif opcode == CLOSE:
                code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 0
                self.ended = f"close code={code}"
            elif opcode in (TEXT, BINARY):
                self.received += len(payload)
                got = wanted is not None and payload == wanted
        return got

    def typed(self, text=b"typed line"):
        echoed = False
        if not self.ended:
            try:
                self.send(TEXT, text)
                echoed = self.pump(20, text)
            except OSError as error:
                self.ended = f"{type(error).__name__}: {error}"
        return echoed

    def report(self, label):
        say(f"{label} age={self.age():.2f} pings={self.pings} bytes={self.received} ended={self.ended}")


def client(arguments):
    headers, bind_port, rest = [], 0, []
    values = iter(arguments)
    for one in values:
        if one == "--header":
            headers.append(next(values))
        elif one == "--bind-port":
            bind_port = int(next(values))
        else:
            rest.append(one)
    host, port, cafile, path, action = rest[:5]
    numbers = rest[5:]
    link = Client(host, port, cafile, path, headers, bind_port, window=4096 if action == "stall" else 0)
    say(f"status={link.status}")
    if link.status != "101":
        say("refused: " + link.head.split("\r\n", 1)[0])
    elif action == "status":
        say(f"result echo={link.typed()}")
    elif action == "hold":
        link.pump(float(numbers[0]))
        link.report("held")
        say(f"result alive={link.typed()} age={link.age():.0f} ended={link.ended}")
    elif action == "flow":
        link.send(TEXT, f"flow {numbers[0]} {numbers[1]}".encode())
        link.pump(float(numbers[0]) + 2)
        link.report("flowed")
        say(f"result alive={link.typed()} age={link.age():.0f} bytes={link.received} ended={link.ended}")
    elif action == "secret":
        link.typed(numbers[0].encode())
        link.send(BINARY, numbers[0].encode())
        link.pump(1)
        say(f"result echo_ok={link.received > 0} ended={link.ended}")
    elif action == "watch":
        for step in range(1, int(float(numbers[0])) + 1):
            link.pump(1)
            if link.ended:
                break
            if len(numbers) > 1 and step % int(numbers[1]) == 0:
                say(f"echo at age={link.age():.0f} ok={link.typed()}")
        say(f"result age={link.age():.1f} ended={link.ended} pings={link.pings}")
    elif action == "close":
        link.typed()
        say(f"we_close code={numbers[0]}")
        link.send(CLOSE, struct.pack(">H", int(numbers[0])))
        link.pump(20)
        say(f"result ended={link.ended}")
    elif action == "ask_close":
        link.send(TEXT, f"bye {numbers[0]}".encode())
        asked = time.monotonic()
        link.pump(20)
        say(f"result ended={link.ended} after={time.monotonic() - asked:.2f}")
    elif action == "stall":
        link.send(TEXT, f"burst {numbers[0]}".encode())
        say("stalled: no further read")
        time.sleep(float(numbers[1]))
        link.pump(30)
        link.report("drained")
        say(f"result alive={link.typed()} bytes={link.received} ended={link.ended}")
    elif action == "flood_deaf":
        link.send(TEXT, b"deaf")
        link.link.settimeout(float(numbers[1]))
        sent = 0
        try:
            for _ in range(int(numbers[0]) // CHUNK):
                link.send(BINARY, b"c" * CHUNK)
                sent += CHUNK
            say(f"result sent={sent} all_taken")
        except OSError as error:
            say(f"result sent={sent} blocked_at_age={link.age():.0f} {type(error).__name__}: {error}")


def page(host, port, opened):
    """One page request on its own connection, left open in `opened` as a browser does."""
    served = False
    try:
        context = ssl._create_unverified_context()
        link = context.wrap_socket(socket.create_connection((host, port), timeout=5), server_hostname=NAME)
        opened.append(link)
        link.sendall(f"GET /health HTTP/1.1\r\nHost: {NAME}:{port}\r\n\r\n".encode())
        served = " 200 " in read_head(link).split("\r\n", 1)[0]
    except OSError as error:
        say(f"page on {port}: {type(error).__name__}")
    return served


def cap(arguments):
    host, terminals = arguments[0], []
    for held in range(CAP + 1):
        opened, results = [], []
        workers = [threading.Thread(target=lambda: results.append(page(host, 9443, opened))) for _ in range(PARALLEL_PAGES)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        say(f"result terminals={held} parallel_pages_served={results.count(True)}/{PARALLEL_PAGES}")
        for link in opened:
            link.close()
        time.sleep(3)
        try:
            one = Client(host, 9446, "none", "/terminal/ws", [])
            say(f"terminal {held + 1}: status={one.status}")
            terminals.append(one)
        except OSError as error:
            say(f"terminal {held + 1}: refused {type(error).__name__}: {error}")
        time.sleep(1)
    say(f"result terminals_held={len(terminals)} alive={[one.typed() for one in terminals].count(True)}")


def edit(arguments):
    """Rewrites a running Caddy configuration from stdin, to try a field by hand."""
    key, value = arguments[0], arguments[1]
    config = json.load(sys.stdin)

    def walk(node):
        if isinstance(node, dict):
            if node.get("handler") == "reverse_proxy" and key != "nofilter":
                node[key] = value
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(config)
    if key == "nofilter":
        for logger in config["logging"]["logs"].values():
            logger["encoder"] = {"format": "json"}
    json.dump(config, sys.stdout)


def sniff(arguments):
    port, seconds = int(arguments[0]), float(arguments[1])
    tap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    tap.bind(("lo", 0))
    tap.settimeout(0.5)
    until, seen = time.monotonic() + seconds, set()
    for _ in range(STEPS):
        if time.monotonic() >= until:
            break
        try:
            packet = tap.recv(65535)
        except socket.timeout:
            continue
        packet = packet[14:]
        if len(packet) < 20 or packet[9] != 6:
            continue
        header = (packet[0] & 0x0F) * 4
        tcp = packet[header:]
        if len(tcp) < 20 or struct.unpack(">H", tcp[2:4])[0] != port:
            continue
        body = tcp[(tcp[12] >> 4) * 4 :].decode("latin-1")
        if "X-Crowdsec-Appsec" in body and (tcp[4:8], body) not in seen:
            seen.add((tcp[4:8], body))
            kept = [one for one in body.split("\r\n") if "-Api-Key" not in one]
            say("appsec_request " + " | ".join(one for one in kept if one))


MODES = {"upstream": upstream, "client": client, "sniff": sniff, "cap": cap, "edit": edit}


if __name__ == "__main__":
    MODES[sys.argv[1]](sys.argv[2:])
