"""Lab VM only, started by live-large-transfers.sh: the stand-in sites, the stand-in sign-in service and the probes. Every loop is bounded."""
import json
import os
import pathlib
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

MANY = 1 << 26
BLOCK = 1 << 20
MIB = 1 << 20
FORM = b'--x\r\nContent-Disposition: form-data; name="f"; filename="a.jpg"\r\nContent-Type: image/jpeg\r\n\r\n'
FORM_END = b"\r\n--x--\r\n"
TYPES = {"form": "multipart/form-data; boundary=x", "raw": "application/octet-stream"}
PHONE = 1_250_000
CRAWL = 16_384
MAX_BODY = 9_000_000_000
TWELVE_GB = 12_000_000_000
DECLARED = 8_000_000_000
SHORT_CAP = "100s"
CUT = (OSError,)
LOCK = threading.Lock()
LENGTHS = [200_000, 2 << 30, None]
RATES = [1, 260, 5000]


# ---- the stand-in servers

class Threads(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 512

    def handle_error(self, request, client_address):
        """A visitor that hangs up is no news; anything else is printed."""
        if not isinstance(sys.exc_info()[1], CUT):
            super().handle_error(request, client_address)


def note(path, value):
    with LOCK, open(path, "a", encoding="utf-8") as log:
        log.write(json.dumps(value) + "\n")


def read_head(stream):
    head = {}
    for _ in range(1000):
        line = stream.readline(BLOCK)
        if not line.strip():
            break
        name, _, value = line.decode("latin-1").partition(":")
        head[name.lower()] = value.strip()
    return head


def exactly(stream, size):
    left = size
    for _ in range(MANY):
        if not left:
            return
        piece = stream.read1(min(left, 1 << 18))
        if not piece:
            raise ValueError("the body was cut")
        left -= len(piece)
        yield len(piece)


def body_sizes(stream, head):
    """The sizes of the pieces of the body, which is never kept; ValueError when it was cut."""
    if "chunked" not in head.get("transfer-encoding", ""):
        yield from exactly(stream, int(head.get("content-length", "0")))
        return
    for _ in range(MANY):
        size = int(stream.readline().split(b";")[0], 16)
        if not size:
            stream.readline()
            return
        yield from exactly(stream, size)
        stream.readline()


def answer(connection, target, head, put):
    """/big?n= | /stall?wait=&n= | /events?every=&n= | /wait?s= | /ws | anything else: a small page."""
    options = dict(pair.split("=") for pair in target.partition("?")[2].split("&") if "=" in pair)
    if head.get("upgrade", "").lower() == "websocket":
        put(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n")
        for _ in range(MANY):
            data = connection.recv(4096)
            if not data:
                break
            connection.sendall(data)
        return False
    if target.startswith("/events"):
        put(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
        for _ in range(int(options["n"])):
            put(b"14\r\ndata: 0123456789ab\n\n\r\n")
            time.sleep(float(options["every"]))
        put(b"0\r\n\r\n")
        return True
    time.sleep(float(options.get("s", 0)))
    size = int(options.get("n", 2))
    early = min(size, 1024) if target.startswith("/stall") else 0
    put(f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode() + b"a" * early)
    time.sleep(float(options.get("wait", 0)))
    block = bytes(BLOCK)
    for at in range(early, size, BLOCK):
        put(block[: size - at])
    return True


def upstream(port, log):
    class Site(socketserver.StreamRequestHandler):
        rbufsize = 1 << 18

        def handle(self):
            try:
                for _ in range(MANY):
                    if not self.one():
                        break
            except CUT + (ValueError,):
                pass

        def one(self):
            first = self.rfile.readline(BLOCK)
            if not first.strip():
                return False
            target = first.decode("latin-1").split()[1]
            head = read_head(self.rfile)
            logged = target != "/health"
            if logged:
                note(log, {"begin": target, "user": head.get("remote-user")})
            got = 0
            whole = False
            try:
                for size in body_sizes(self.rfile, head):
                    got += size
                whole = True
            finally:
                if logged:
                    note(log, {"end": target, "got": got, "whole": whole})
            return answer(self.connection, target, head, self.wfile.write)

    Threads(("127.0.0.1", int(port)), Site).serve_forever()


def auth(port, certificate, key):
    """The sign-in service: 200 with the cookie s=1, 403 without; it reads the body of a code exchange."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)

    class SignIn(socketserver.StreamRequestHandler):
        def setup(self):
            self.request = context.wrap_socket(self.request, server_side=True)
            super().setup()

        def handle(self):
            try:
                for _ in range(MANY):
                    first = self.rfile.readline(BLOCK)
                    if not first.strip():
                        break
                    head = read_head(self.rfile)
                    for _ in body_sizes(self.rfile, head):
                        pass
                    known = b" /health " in first or "s=1" in head.get("cookie", "")
                    status = b"200 OK\r\nRemote-User: alice" if known else b"403 Forbidden"
                    self.wfile.write(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n")
            except CUT + (ValueError,):
                pass

    Threads(("127.0.0.1", int(port)), SignIn).serve_forever()


# ---- the visitor

def dial(host, buffer=None):
    raw = socket.socket()
    raw.settimeout(20)
    if buffer:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
    raw.connect(("127.0.0.1", 443))
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(raw, server_hostname=host)


def heard(connection, wait):
    """What came within `wait` seconds: bytes, b"" when the connection is closed, None when nothing came."""
    connection.settimeout(wait)
    try:
        return connection.recv(1 << 16)
    except (TimeoutError, ssl.SSLWantReadError):
        return None


def status_of(reply):
    words = reply.split(b"\r\n")[0].split()
    return int(words[1]) if len(words) > 1 and words[1].isdigit() else 0


def result(began, status, end, moved):
    return {"status": status, "end": end, "s": round(time.time() - began, 1), "bytes": moved}


def get(host, target, limit=400, rate=0, buffer=None, hurry=400):
    """One GET read as fast as it comes, or at `rate` bytes/s for `hurry` seconds, then fast; `end` is whole, cut or open.

    On one machine the buffers hold minutes of a slow reading, so a reader learns that Caddy cut it only once it hurries; and below about
    5 kB/s Caddy waits more than 120 s for the kernel to free a third of its buffer, which is a pause of the reader and cuts the long route too."""
    connection = dial(host, buffer)
    began = time.time()
    connection.sendall(f"GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    connection.settimeout(limit)
    status = 0
    moved = 0
    promised = 0
    piece = bytearray(min(rate, BLOCK) or BLOCK)
    try:
        for _ in range(MANY):
            if time.time() - began > limit:
                return result(began, status, "open", moved)
            count = connection.recv_into(piece)
            if not count:
                break
            if not status:
                head = bytes(piece[: min(count, 4096)])
                status = status_of(head)
                promised = int((re.findall(rb"(?i)\r\ncontent-length: (\d+)", head) or [b"0"])[0])
            moved += count
            if rate and time.time() - began < hurry:
                time.sleep(max(0, moved / rate - (time.time() - began)))
    except CUT:
        return result(began, status, "cut", moved)
    finally:
        connection.close()
    return result(began, status, "whole" if status and moved >= promised else "cut", moved)


def post(host, size, rate=0, cookie="", chunked=False):
    """One browser form of `size` bytes, zeros but for its frame."""
    connection = dial(host)
    connection.settimeout(400)
    began = time.time()
    length = "Transfer-Encoding: chunked" if chunked else f"Content-Length: {size}"
    connection.sendall(
        f"POST /sink HTTP/1.1\r\nHost: {host}\r\nCookie: a=1; {cookie}\r\nContent-Type: {TYPES['form']}\r\n{length}\r\nConnection: close\r\n\r\n".encode()
    )

    def framed(piece):
        return b"%x\r\n" % len(piece) + piece + b"\r\n" if chunked else piece

    block = bytes(max(1024, rate // 20) if rate else BLOCK)
    sent = 0
    end = "whole"
    reply = b""
    try:
        connection.sendall(framed(FORM))
        sent = len(FORM)
        for _ in range(MANY):
            left = size - sent
            if left <= len(FORM_END):
                break
            piece = block[: left - len(FORM_END)]
            connection.sendall(framed(piece))
            sent += len(piece)
            if rate:
                time.sleep(max(0, sent / rate - (time.time() - began)))
        connection.sendall(framed(FORM_END) + (b"0\r\n\r\n" if chunked else b""))
        sent += len(FORM_END)
    except CUT:
        end = "cut"
    try:
        reply = connection.recv(4096)
    except CUT:
        end = "cut"
    connection.close()
    return result(began, status_of(reply), end, sent)


def drip(host, target, rate, limit, kind="form", length=DECLARED, prefix=0, named=None, first=""):
    """A body sent at `rate` bytes/s after `prefix` bytes at once, until the connection is gone; `length` None is a chunked body.

    `named` is another host than the one of the handshake, `first` a whole request answered before on the same connection."""
    connection = dial(host)
    if first:
        connection.sendall(first.encode())
        heard(connection, 20)
        heard(connection, 1)
    began = time.time()
    size = "Transfer-Encoding: chunked" if length is None else f"Content-Length: {length}"
    connection.sendall(f"POST {target} HTTP/1.1\r\nHost: {named or host}\r\nContent-Type: {TYPES[kind]}\r\n{size}\r\n\r\n".encode())
    opening = (FORM if kind == "form" else b"") + b"p" * max(0, prefix - len(FORM))
    sent = 0
    reply = b""
    if prefix:
        connection.sendall(opening)
        sent = len(opening)
    end = "open"
    try:
        for _ in range(limit):
            tick = time.time()
            piece = opening[sent : sent + rate] or b"s" * rate
            if length is not None:
                piece = piece[: max(0, length - sent)]
            connection.settimeout(5)
            if piece:
                connection.sendall(piece if length is not None else b"%x\r\n" % len(piece) + piece + b"\r\n")
            sent += len(piece)
            data = heard(connection, 0.02)
            if data == b"":
                end = "gone"
                break
            reply += data or b""
            time.sleep(max(0, 1 - (time.time() - tick)))
    except CUT:
        end = "gone"
    connection.close()
    return result(began, status_of(reply), end, sent)


def quiet(host, opening, first="", limit=200):
    """How long a connection that says `opening` then nothing is kept; `first` is a whole request answered before it."""
    connection = dial(host)
    status = 0
    if first:
        connection.sendall(first.encode())
        status = status_of(heard(connection, 20) or b"")
        heard(connection, 1)
    began = time.time()
    if opening:
        connection.sendall(opening.encode())
    try:
        data = heard(connection, limit)
    except CUT:
        data = b""
    connection.close()
    return result(began, status, "open" if data is None else "gone", 0)


def silent_handshake():
    connection = socket.create_connection(("127.0.0.1", 443), 20)
    began = time.time()
    data = heard(connection, 60)
    connection.close()
    return result(began, 0, "open" if data is None else "gone", 0)


def web_socket(host, silence):
    """An upgrade, `silence` seconds of nothing, then one line echoed."""
    connection = dial(host)
    began = time.time()
    connection.sendall(
        f"GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".encode()
    )
    status = status_of(heard(connection, 20) or b"")
    time.sleep(silence)
    try:
        connection.sendall(b"line")
        echoed = heard(connection, 10) == b"line"
    except CUT:
        echoed = False
    connection.close()
    return result(began, status, "whole" if echoed else "gone", 0)


def visitor(host, seconds):
    """A page every 3 s on a new connection; `bytes` counts the pages, and the status is 200 when every one was."""
    began = time.time()
    seen = []
    for _ in range(seconds // 3):
        try:
            seen.append(get(host, "/page", 20)["status"])
        except CUT:
            seen.append(0)
        time.sleep(3)
    return result(began, 200 if set(seen) == {200} else 0, "whole", len(seen))


# ---- the running configuration

class Lab:
    def __init__(self, out, settings, control):
        self.out = pathlib.Path(out)
        self.settings = pathlib.Path(settings)
        self.control = control
        self.failures = 0

    def admin(self, method, path, body=b""):
        head = f"{method} {path} HTTP/1.0\r\nHost: \r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(120)
            connection.connect(self.control)
            connection.sendall(head.encode() + body)
            first, _, reply = connection.makefile("rb").read().partition(b"\r\n\r\n")
        return status_of(first), reply

    def main(self):
        """The server of the sites as Caddy runs it."""
        status, reply = self.admin("GET", "/config/apps/http/servers/main")
        return (json.loads(reply) or {}) if status == 200 else {}

    def load(self, change):
        """The running configuration with `change` applied to its main server."""
        config = json.loads(self.admin("GET", "/config/")[1])
        change(config["apps"]["http"]["servers"]["main"])
        status, _ = self.admin("POST", "/load", json.dumps(config).encode())
        if status != 200:
            self.say(False, f"a configuration changed by hand is loaded: {status}")

    def say(self, good, text):
        with LOCK:
            self.failures += 0 if good else 1
            print(("ok   " if good else "FAIL ") + text, flush=True)

    def requests(self, port):
        path = self.out / f"{port}.log"
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        return [json.loads(line) for line in lines]


def wait_for(what, condition, seconds=90):
    for _ in range(seconds):
        try:
            if condition():
                return
        except CUT:
            pass
        time.sleep(1)
    raise SystemExit(f"FAIL never saw {what}")


def page_of(host):
    return lambda: get(host, "/page", 20)["status"] == 200


def together(lab, probes):
    """Every probe at the same time; each is (what is expected, the test of its result, the function, its arguments)."""

    def run(text, good, function, arguments):
        try:
            outcome = function(*arguments)
            lab.say(good(outcome), f"{text}: {outcome}")
        except Exception as failure:
            lab.say(False, f"{text}: {type(failure).__name__} {failure}")

    threads = [threading.Thread(target=run, args=probe) for probe in probes]
    for thread in threads:
        thread.start()
        time.sleep(0.05)
    for thread in threads:
        thread.join()


def gone(low, high):
    return lambda seen: seen["end"] in ("gone", "cut") and low <= seen["s"] <= high


def kept(seconds):
    return lambda seen: seen["end"] == "open" and seen["s"] >= seconds


def served(size=0, low=0, high=400):
    return lambda seen: seen["status"] == 200 and seen["end"] == "whole" and seen["bytes"] >= size and low <= seen["s"] <= high


def echoed(seen):
    return seen["end"] == "whole"


def lost(seen):
    return seen["status"] == 0


# ---- the parts

def bounds(lab):
    page = "GET /page HTTP/1.1\r\nHost: site.example\r\n\r\n"
    half = "GET /page HTTP/1.1\r\nHost: site.example\r\n"
    album = 100 * MIB
    slow = ("form", DECLARED, 20_000)
    borrowed = ("site.example", "/slow", 1, 90) + slow + ("other.example", page)
    probes = [
        ("another route: 1 byte/s after 20 kB is cut at 30 s", gone(28, 36), drip, ("other.example", "/slow", 1, 90) + slow),
        ("another route: 1 byte/s is cut at 30 s", gone(28, 36), drip, ("other.example", "/slow", 1, 90)),
        ("another route: 5 kB/s is cut at 30 s", gone(28, 36), drip, ("other.example", "/slow", 5000, 90)),
        ("another route: 100 MiB at 10 Mbit/s are cut at 30 s", gone(28, 36), post, ("other.example", album, PHONE)),
        ("another route: an answer that begins after 150 s is lost", lost, get, ("other.example", "/wait?s=150", 200)),
        ("another route: a stream of events is cut near 120 s", gone(110, 150), get, ("other.example", "/events?every=15&n=20")),
        ("another route: a slow reader was cut before 150 s", gone(110, 170), get, ("other.example", f"/big?n={1 << 30}", 220, CRAWL, 4096, 150)),
        ("another route: a page every 3 s", served(1), visitor, ("other.example", 240)),
        ("unknown host: a body at 1 byte/s is cut at 30 s", gone(0, 36), drip, ("site.example", "/slow", 1, 90, "form", DECLARED, 0, "nobody.example")),
        ("another route after a page of the long route on its connection: 1 byte/s is cut at 30 s", gone(28, 36), drip, borrowed),
        ("half a header is cut at 10 s", gone(9, 13), quiet, ("site.example", half)),
        ("half a header after a page of the long route is cut at 10 s", gone(9, 13), quiet, ("site.example", half, page)),
        ("an idle connection after a page of the long route is cut at 30 s", gone(27, 33), quiet, ("site.example", "", page)),
        ("a silent TLS handshake is cut at 10 s", gone(9, 13), silent_handshake, ()),
        ("another route: a WebSocket silent for 150 s lives", echoed, web_socket, ("other.example", 150)),
        ("long route: a WebSocket silent for 150 s lives", echoed, web_socket, ("site.example", 150)),
        ("long route: 100 MiB at 10 Mbit/s arrive whole", served(album, 75, 110), post, ("site.example", album, PHONE)),
        ("long route with sign-in: the same with a session", served(album, 75, 110), post, ("signed.example", album, PHONE, "s=1")),
        ("long route: 100 MiB after a pause of 90 s arrive whole", served(album, 90, 120), get, ("site.example", f"/stall?wait=90&n={album}")),
        ("long route: 300 s of events arrive whole", served(400, 290, 320), get, ("site.example", "/events?every=15&n=20")),
        ("long route: 1 byte/s is cut at 60 s", gone(58, 70), drip, ("site.example", "/slow", 1, 120)),
        ("long route: 1 byte/s after 20 kB is cut at 65 s", gone(58, 75), drip, ("site.example", "/slow", 1, 120) + slow),
        ("long route: a page every 3 s", served(1), visitor, ("site.example", 240)),
        ("price: a slow reader of the long route is kept 300 s", served(1 << 30, 300), get, ("site.example", f"/big?n={1 << 30}", 400, CRAWL, 4096, 300)),
        ("price: 1 byte/s after 2 MiB is kept", kept(300), drip, ("site.example", "/paid", 1, 301, "form", DECLARED, 2 * MIB)),
    ]
    for length in LENGTHS:
        for rate in RATES:
            name = f"a body of {length or 'unknown'} bytes at {rate} bytes/s"
            signed = ("signed.example", "/secret", rate, 200, "form", length)
            refused = ("site.example", "/bin", rate, 200, "raw", length)
            exchange = ("signed.example", "/.ostyr/sso/exchange", rate, 90, "form", length)
            probes.append((f"long route, no session: {name} is gone within 130 s", gone(0, 130), drip, signed))
            probes.append((f"long route, refused by AppSec: {name} is gone within 130 s", gone(0, 130), drip, refused))
            probes.append((f"code exchange: {name} is gone at 30 s", gone(0, 36), drip, exchange))
    together(lab, probes)
    unsigned = [seen for seen in lab.requests(18003) if "begin" in seen and seen["user"] != "alice"]
    lab.say(not unsigned, f"the signed site saw no request without a session: {unsigned}")
    judged = [seen for seen in lab.requests(18001) if seen.get("begin") == "/bin"]
    lab.say(not judged, f"the site saw no request AppSec refused: {judged}")


def big(lab):
    whole = get("site.example", f"/big?n={TWELVE_GB}")
    lab.say(served(TWELVE_GB)(whole), f"long route: a download of 12 GB is whole: {whole}")
    other = get("other.example", f"/big?n={TWELVE_GB}")
    lab.say(served(TWELVE_GB, 0, 120)(other), f"another route: a download of 12 GB in under 120 s is whole: {other}")
    most = post("site.example", MAX_BODY)
    lab.say(served(MAX_BODY)(most), f"long route: an upload of 9 GB is whole: {most}")
    more = post("site.example", MAX_BODY + 1)
    lab.say(more["status"] == 413 and more["s"] < 5, f"long route: one byte more is a 413 at once: {more}")
    before = len(lab.requests(18001))
    unknown = post("site.example", MAX_BODY + 300_000_000, 0, "", True)
    time.sleep(2)
    ends = [seen for seen in lab.requests(18001)[before:] if "end" in seen]
    lab.say(unknown["status"] != 200, f"long route: a chunked upload of 9.3 GB is refused: {unknown}")
    cut = all(not seen["whole"] and seen["got"] <= MAX_BODY for seen in ends)
    lab.say(len(ends) == 1 and cut, f"the site got it cut, never past 9 GB: {ends}")


def cap(lab):
    server = lab.main()
    total = [server.get("read_timeout"), server.get("write_timeout")]
    lab.say(total in (["2h"] * 2, [7_200_000_000_000] * 2), f"the total cap that runs is 2 h: {total}")
    lab.load(lambda main: main.update(read_timeout=SHORT_CAP, write_timeout=SHORT_CAP))
    wait_for("the site after the load", page_of("site.example"))
    paid = ("site.example", "/paid", 1, 200, "form", DECLARED, 2 * MIB)
    probes = [
        ("cap of 100 s: 1 byte/s after 2 MiB is cut", gone(95, 110), drip, paid),
        ("cap of 100 s: an honest upload of 1 GiB at 40 Mbit/s is cut", gone(95, 110), post, ("site.example", 1 << 30, 4 * PHONE)),
        ("cap of 100 s: a reader at 40 Mbit/s is cut", gone(95, 115), get, ("site.example", f"/big?n={3 << 30}", 200, 4 * PHONE)),
    ]
    together(lab, probes)


def withdrawn(lab):
    """The settings lose `open_hosts`: the long routes close and the server gets its short bounds back, live."""
    owner = lab.settings.stat()
    text = lab.settings.read_text(encoding="utf-8")

    def replace(content):
        staged = lab.settings.with_suffix(".new")
        staged.write_text(content, encoding="utf-8")
        os.chown(staged, owner.st_uid, owner.st_gid)
        staged.rename(lab.settings)

    replace("".join(line + "\n" for line in text.splitlines() if not line.startswith("open_hosts")))
    wait_for("the short bounds", lambda: lab.main() and "read_min_rate" not in lab.main())
    server = lab.main()
    short = [server.get(name) for name in ("read_timeout", "write_timeout", "read_idle_timeout", "write_idle_timeout", "write_min_rate")]
    expected = (["30s", "120s", None, None, None], [30_000_000_000, 120_000_000_000, None, None, None])
    lab.say(short in expected, f"the server has the short bounds: {short}")
    lab.say("timeouts" not in json.dumps(server) and "site.example" not in json.dumps(server), "the long routes are not rendered")
    record = pathlib.Path("/var/lib/ostyr-waf/audit/waf-audit.log").read_text(encoding="utf-8").splitlines()[-1]
    changed = json.loads(record)["parameters"].get("changed_settings", "")
    lab.say("waf.open_hosts" in changed and "waf.refused" in changed, f"the audit says what changed: {changed}")
    log = (lab.out / "ostyr-waf.log").read_text(encoding="utf-8")
    lab.say(log.count("large transfers not allowed here") == 2, "the log gives the reason for each of the two routes")
    replace(text)
    wait_for("the long bounds again", lambda: "read_min_rate" in lab.main())
    wait_for("the site again", page_of("site.example"))
    lab.say(True, "the list put back opens the routes again")


def site_connections():
    command = ["ss", "-Htn", "state", "established", "dport", "=", ":18001"]
    return len(subprocess.run(command, capture_output=True, text=True, check=True).stdout.splitlines())


def caddy_kilobytes():
    process = subprocess.run(["pgrep", "-x", "caddy"], capture_output=True, text=True, check=True).stdout.split()[0]
    lines = pathlib.Path(f"/proc/{process}/status").read_text(encoding="utf-8").splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith("VmRSS"))


def reloads(lab):
    """Twenty changes while one transfer of the long route is held: what stays of the configurations left behind, and until when."""
    size = 200 * MIB
    slow = ("site.example", f"/big?n={size}", 400, size // 240)
    held = threading.Thread(target=together, args=(lab, [("a download of 240 s through 20 changes is whole", served(size, 200, 280), get, slow)]))
    held.start()
    time.sleep(5)
    before = (site_connections(), caddy_kilobytes())
    for turn in range(20):
        lab.load(lambda main, turn=turn: main.update(max_header_bytes=65_536 + turn + 1))
        time.sleep(1)
    most = (site_connections(), caddy_kilobytes())
    began = time.time()
    trace = []
    for _ in range(45):
        trace.append((round(time.time() - began), site_connections(), held.is_alive()))
        if not held.is_alive() and trace[-1][1] <= before[0]:
            break
        time.sleep(10)
    held.join()
    print(f"     since the last change (seconds, connections to the site, transfer held): {trace}", flush=True)
    lab.say(most[1] - before[1] < 16_384, f"connections to the site and kB of Caddy: {before} before, {most} after 20 changes")
    lab.say(trace[-1][1] <= before[0], "every connection left behind is closed in the end")


def bare(main):
    for name in ("read_idle_timeout", "write_idle_timeout", "read_min_rate", "write_min_rate"):
        main.pop(name, None)


def norate(main):
    for name in ("read_min_rate", "write_min_rate"):
        main.pop(name, None)


def prove(out, settings, control, mutant, *parts):
    known = {"bounds": bounds, "big": big, "cap": cap, "withdrawn": withdrawn, "reloads": reloads}
    changes = {"none": None, "bare": bare, "norate": norate}
    if not parts or set(parts) - set(known) or mutant not in changes:
        raise SystemExit(f"FAIL parts: {' '.join(known)}; mutants: bare norate")
    lab = Lab(out, settings, control)
    wait_for("the long route", page_of("site.example"))
    wait_for("the other route", page_of("other.example"))
    wait_for("the sign-in", lambda: get("signed.example", "/page", 20)["status"] == 403)
    if changes[mutant]:
        lab.load(changes[mutant])
        wait_for("the site under the mutant", page_of("site.example"))
    for part in parts:
        print(f"---- {part} (mutant: {mutant})", flush=True)
        known[part](lab)
    print(f"{lab.failures} failure(s)", flush=True)
    raise SystemExit(1 if lab.failures else 0)


if __name__ == "__main__":
    {"upstream": upstream, "auth": auth, "prove": prove}[sys.argv[1]](*sys.argv[2:])
