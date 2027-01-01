"""Stand-ins, clients and proofs of live-appsec-grace.sh (lab VM only).

upstream <port> <log>             an HTTP/1.1 backend: one JSON line per request that is not a health check; an upgrade becomes an echo
standin <address:port> <log> <status file>   an AppSec whose answer is the text of the status file (a number, `hang` or `reset`)
prove <work> <out> <routes file> <admin socket> <part>...   the parts of live-appsec-grace.sh; exits 1 on a result that is not the documented one
"""

import hashlib
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

WRITING = threading.Lock()
XSS = "q=%3Cscript%3Ealert(1)%3C/script%3E"
HOST = "lab.example"
APPSEC = ("172.29.75.11", 7422)
API_KEY_FILE = "/etc/ostyr-waf/crowdsec/bouncer.key"
MODE_FILE = "/etc/crowdsec/appsec-configs/ostyr-mode.yaml"
ACCESS_LOG = "/var/log/caddy/access.log"
VISITORS = 20
BANNED = "127.0.0.9"
UPGRADE = [
    ("Connection", "Upgrade"),
    ("Upgrade", "websocket"),
    ("Sec-WebSocket-Version", "13"),
    ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
]
FORM = ("Content-Type", "application/x-www-form-urlencoded")
FAILURES = []


def record(path, value):
    with WRITING, open(path, "a", encoding="utf-8") as log:
        log.write(json.dumps(value) + "\n")


def lines_of(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as log:
        return [json.loads(line) for line in log if line.endswith("\n")]


def text_of(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        return file.read()


def read_request(stream):
    """The first line, the header lines and the body of one request, or None at the end of the connection."""
    first = stream.readline(1 << 20)
    if not first.strip():
        return None
    headers = []
    line = stream.readline(1 << 20)
    while line.strip():
        name, _, value = line.decode("latin-1").rstrip("\r\n").partition(":")
        headers.append((name, value.strip()))
        line = stream.readline(1 << 20)
    lower = {name.lower(): value for name, value in headers}
    body = b""
    if "chunked" in lower.get("transfer-encoding", "").lower():
        size = int(stream.readline().split(b";")[0] or b"0", 16)
        while size:
            body += stream.read(size)
            stream.readline()
            size = int(stream.readline().split(b";")[0] or b"0", 16)
        stream.readline()
    elif "content-length" in lower:
        body = stream.read(int(lower["content-length"]))
    return first.decode("latin-1").strip(), headers, body


def answer(status, body=b""):
    return f"HTTP/1.1 {status} Stand-in\r\nContent-Length: {len(body)}\r\nContent-Type: application/json\r\n\r\n".encode() + body


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 1024


def serve(address, reply):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                found = read_request(self.rfile)
                while found:
                    if not reply(self, *found):
                        break
                    found = read_request(self.rfile)
            except (OSError, ValueError):
                pass

    host, _, port = address.rpartition(":")
    with Server((host or "127.0.0.1", int(port)), Handler) as server:
        server.serve_forever()


def seen(first, headers, body):
    return {"at": time.time(), "first": first, "headers": headers, "body": len(body), "sha": hashlib.sha256(body).hexdigest()}


def upstream(port, log):
    def reply(handler, first, headers, body):
        if not first.startswith("GET /health "):
            record(log, seen(first, headers, body))
        if any(name.lower() == "upgrade" and value.lower() == "websocket" for name, value in headers):
            handler.wfile.write(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: stand-in\r\n\r\n"
            )
            for line in handler.rfile:
                handler.wfile.write(line)
            return False
        handler.wfile.write(answer(200, b"ok"))
        return True

    serve(port, reply)


def standin(address, log, status_file):
    def reply(handler, first, headers, body):
        record(log, seen(first, headers, body))
        status = text_of(status_file).strip()
        if status == "hang":
            time.sleep(60)
        elif status == "reset":
            handler.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif status == "403":
            handler.wfile.write(answer(403, b'{"action":"ban","http_status":403}'))
        else:
            handler.wfile.write(answer(int(status)))
        return status not in ("hang", "reset")

    serve(address, reply)


def request(target="/", method="GET", headers=(), body=b"", source="127.0.0.1", port=8080, limit=130.0, hang_up=None, version="1.1", host=HOST):
    """(status or the failure, seconds) of one request; `hang_up` closes the connection after that many seconds instead."""
    start = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=limit, source_address=(source, 0)) as link:
            head = f"{method} {target} HTTP/{version}\r\nHost: {host}\r\n" + "".join(f"{name}: {value}\r\n" for name, value in headers)
            if body:
                head += f"Content-Length: {len(body)}\r\n"
            if not any(name.lower() == "connection" for name, _ in headers):
                head += "Connection: close\r\n"
            link.sendall(head.encode("latin-1") + b"\r\n" + body)
            if hang_up is not None:
                time.sleep(hang_up)
                return "hung up", time.monotonic() - start
            stream = link.makefile("rb")
            words = stream.readline().split()
            while len(words) > 1 and words[1] == b"100":
                stream.readline()
                words = stream.readline().split()
            return (int(words[1]) if len(words) > 1 else "closed"), time.monotonic() - start
    except OSError as error:
        return type(error).__name__, time.monotonic() - start


def in_parallel(jobs):
    """The results of every job (a function without argument), each in its own thread."""
    results = [None] * len(jobs)

    def run(index):
        results[index] = jobs[index]()

    threads = [threading.Thread(target=run, args=(index,)) for index in range(len(jobs))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def expect(description, held):
    say(f"{'ok  ' if held else 'FAIL'} {description}")
    if not held:
        FAILURES.append(description)


def many(count):
    return [(f"X-{number}", "a") for number in range(count)]


def unique():
    return f"/mk{time.monotonic_ns()}z"


def between(value, low, high):
    return low <= value <= high


def appsec_open():
    try:
        socket.create_connection(APPSEC, 0.5).close()
        return True
    except OSError:
        return False


def until(condition, seconds, pause=0.02):
    """Seconds until the condition holds, or None."""
    start = time.monotonic()
    for _ in range(int(seconds / pause)):
        if condition():
            return time.monotonic() - start
        time.sleep(pause)
    return None


def crowdsec(*words):
    subprocess.run(["systemctl", *words, "crowdsec"], check=True)


def start_crowdsec():
    crowdsec("start")
    until(appsec_open, 90)
    until(lambda: request("/ready")[0] == 200, 60, 0.5)


class Lab:
    """The files and the admin socket of the firewall under proof."""

    def __init__(self, work, out, routes, admin_socket):
        self.work, self.out, self.routes, self.admin_socket = work, out, routes, admin_socket
        self.upstream_log = f"{out}/upstream.log"
        self.caddy_log = f"{out}/caddy.log"

    def hits(self, mark):
        return sum(1 for line in lines_of(self.upstream_log) if mark in json.dumps(line))

    def admin(self, method, path, body=b""):
        """(status, body) of one call to Caddy's admin socket."""
        with socket.socket(socket.AF_UNIX) as link:
            link.settimeout(120)
            link.connect(self.admin_socket)
            head = f"{method} {path} HTTP/1.0\r\nHost: \r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
            link.sendall(head.encode() + body)
            reply = link.makefile("rb").read()
        head, _, rest = reply.partition(b"\r\n\r\n")
        return int(head.split()[1]), rest

    def running(self):
        return json.loads(self.admin("GET", "/config/")[1])

    def load(self, config):
        status, reason = self.admin("POST", "/load", json.dumps(config).encode())
        if status != 200:
            raise SystemExit(f"Caddy refused a configuration made by hand: {reason}")
        until(lambda: request("/ready")[0] == 200, 60, 0.5)

    def mode(self, name):
        shutil.copyfile(f"{self.work}/{name}", MODE_FILE)
        crowdsec("restart")
        until(appsec_open, 90)
        until(lambda: request("/ready")[0] == 200, 60, 0.5)


def attacks(count):
    """An attack in the query, one in a form and one on an upgrade, each beside `count` small headers."""
    return {
        "GET": {"target": "?" + XSS, "headers": many(count)},
        "POST": {"target": "", "method": "POST", "headers": many(count) + [FORM], "body": b"q=<script>alert(1)</script>"},
        "WebSocket": {"target": "?" + XSS, "headers": many(count) + UPGRADE},
    }


def fire(lab, attack):
    mark = unique()
    asked = dict(attack)
    status, seconds = request(target=mark + asked.pop("target"), **asked)
    return status, seconds, lab.hits(mark)


def part_verdicts(lab, _):
    for count in (0, 480, 492, 600, 3000):
        for name, attack in attacks(count).items():
            status, _, hits = fire(lab, attack)
            wanted = 403 if count <= 480 else 500
            say(f"{name} attack with {count} headers: {status}, upstream {hits}")
            expect(f"{name} attack with {count} headers is refused {wanted} and never passed", status == wanted and hits == 0)
        say(f"honest request with {count} headers: {request('/ok', headers=many(count))[0]}")
    for name in ("X-Crowdsec-Appsec-User-Agent", "User-Agent", "X-Crowdsec-Appsec-Uri"):
        attack = {"target": "", "headers": [("User-Agent", "<script>alert(1)</script>"), ("Connection", name)]}
        status, _, hits = fire(lab, attack)
        expect(f"a payload in User-Agent is refused although Connection names {name}: {status}", status == 403 and hits == 0)


def part_detection(lab, _):
    lab.mode("crowdsec-mode.yaml")
    status, _, hits = fire(lab, attacks(0)["GET"])
    expect(f"detection mode lets an attack through once judged: {status}", status == 200 and hits == 1)
    before = len(text_of(lab.caddy_log))
    for name, attack in attacks(492).items():
        status, _, hits = fire(lab, attack)
        expect(f"detection mode: {name} attack with 492 headers is refused {status}", status == 500 and hits == 0)
    written = text_of(lab.caddy_log)[before:]
    say("lines written: " + " / ".join(line[:600] for line in written.splitlines() if '"level":"error"' in line))
    expect("each of them writes an 'appsec component' error line", written.count("appsec component") >= len(attacks(0)))
    lab.mode("crowdsec-mode-block.yaml")


def part_restart(lab, _):
    results, stop = [], threading.Event()

    def visitor(index):
        while not stop.is_set() and len(results) < 1_000_000:
            begun = time.monotonic()
            status, seconds = request("/visit", source=f"127.0.2.{index + 1}")
            results.append((begun, status, seconds))
            time.sleep(0.05)

    visitors = [threading.Thread(target=visitor, args=(index,)) for index in range(VISITORS)]
    for one in visitors:
        one.start()
    time.sleep(3)
    restart = threading.Thread(target=crowdsec, args=("restart",))
    restart.start()
    until(lambda: not appsec_open(), 30, 0.005)
    closed = time.monotonic()
    status, waited, hits = fire(lab, attacks(0)["GET"])
    restart.join()
    until(appsec_open, 90)
    time.sleep(5)
    stop.set()
    for one in visitors:
        one.join()
    after = [one for one in results if one[0] > closed]
    flying = [one for one in results if one[0] <= closed and one[1] != 200]
    say(f"{len(after)} requests after the stop, longest wait {max(one[2] for one in after):.1f} s, {len(flying)} in flight at the stop refused")
    expect("every request that arrives after the stop is served", all(one[1] == 200 for one in after))
    expect("at most one request per visitor was in flight and refused", len(flying) <= VISITORS)
    expect(f"an attack sent in the outage is refused 403: {status} after {waited:.1f} s", status == 403 and hits == 0)
    expect("the outage was felt", any(one[2] > 1 for one in after))


def part_stopped(lab, _):
    crowdsec("stop")
    before = len(text_of(lab.caddy_log))
    marks = {name: f"marker{name}{time.monotonic_ns()}" for name in ("key", "query", "cookie")}
    jobs = [lambda attack=attack: fire(lab, attack) for attack in attacks(0).values()]
    secret = [("X-Api-Key", marks["key"]), ("Cookie", f"session={marks['cookie']}")]
    jobs.append(lambda: (*request(f"/secret?code={marks['query']}", headers=secret), lab.hits("/secret")))
    for status, seconds, hits in in_parallel(jobs):
        expect(f"CrowdSec stopped: {status} after {seconds:.1f} s, upstream {hits}", status == 500 and between(seconds, 29, 34) and hits == 0)
    time.sleep(1)
    written = text_of(lab.caddy_log)[before:]
    expect("every refusal writes an 'appsec component' line", written.count("appsec component") >= len(jobs))
    say("one of them: " + next((line[:500] for line in written.splitlines() if "appsec component" in line), "none"))
    marks["bouncer"] = text_of(API_KEY_FILE).strip()
    logs = text_of(lab.caddy_log) + text_of(ACCESS_LOG) + text_of(f"{lab.out}/ostyr-waf.log")
    for name, value in marks.items():
        expect(f"the marker '{name}' is in no log", value not in logs)
    start_crowdsec()


def part_frozen(lab, _):
    crowdsec("kill", "-s", "STOP")
    for status, seconds, hits in in_parallel([lambda attack=attack: fire(lab, attack) for attack in attacks(0).values()]):
        expect(f"AppSec frozen: {status} after {seconds:.1f} s, upstream {hits}", status == 500 and between(seconds, 1.9, 3) and hits == 0)
    crowdsec("kill", "-s", "CONT")
    until(lambda: request("/ready")[0] == 200, 60, 0.5)


def part_unguarded(lab, _):
    shipped = lab.running()
    without_errors, without_refusal = json.loads(json.dumps(shipped)), json.loads(json.dumps(shipped))
    del without_errors["apps"]["http"]["servers"]["appsec"]["errors"]
    del without_refusal["apps"]["http"]["servers"]["appsec"]["routes"][0]["handle"][0]["handle_response"][1]
    lab.load(without_refusal)
    status, _, hits = fire(lab, attacks(492)["GET"])
    expect(f"without the refusal of other statuses an attack with 492 headers passes: {status}", status == 200 and hits == 1)
    lab.load(without_errors)
    crowdsec("stop")
    status, seconds, hits = fire(lab, attacks(0)["GET"])
    expect(f"without the errors route an attack passes when CrowdSec is stopped: {status} after {seconds:.1f} s", status == 200 and hits == 1)
    start_crowdsec()
    lab.load(shipped)
    status, _, hits = fire(lab, attacks(492)["GET"])
    expect("the shipped configuration is back", status == 500 and hits == 0)


def part_bans(lab, seconds):
    rule = ["ip", "daddr", APPSEC[0], "tcp", "dport", "8081", "reject"]
    subprocess.run(["cscli", "decisions", "add", "--ip", BANNED, "--duration", "2h"], check=True, capture_output=True)
    waited = until(lambda: request("/ban", source=BANNED)[0] == 403, 120, 1)
    expect(f"a banned source is refused {waited or 0:.0f} s after the decision", waited is not None)
    subprocess.run(["nft", "add", "table", "inet", "cut"], check=True)
    subprocess.run(["nft", "add", "chain", "inet", "cut", "out", "{ type filter hook output priority 0; }"], check=True)
    subprocess.run(["nft", "add", "rule", "inet", "cut", "out", *rule], check=True)
    try:
        time.sleep(float(seconds or 600))
        expect("the local API cut all that time: still refused", request("/ban", source=BANNED)[0] == 403)
        written = text_of(lab.routes).replace("interval_seconds: 10", "interval_seconds: 11")
        with open(f"{lab.routes}.next", "w", encoding="utf-8") as file:
            file.write(written)
        shutil.chown(f"{lab.routes}.next", "caddy", "caddy")
        os.rename(f"{lab.routes}.next", lab.routes)
        changed = until(lambda: request("/ban", source=BANNED)[0] == 200, 60, 0.5)
        say(f"after a route change made in the cut the banned source passes: {changed is not None}")
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "cut"], check=True)
    back = until(lambda: request("/ban", source=BANNED)[0] == 403, 180, 1)
    expect(f"refused again {back or 0:.0f} s after the local API is back", back is not None)
    subprocess.run(["cscli", "decisions", "delete", "--ip", BANNED], check=True, capture_output=True)


PARTS = {
    "verdicts": part_verdicts,
    "detection": part_detection,
    "restart": part_restart,
    "stopped": part_stopped,
    "frozen": part_frozen,
    "unguarded": part_unguarded,
    "bans": part_bans,
}


def open_terminal():
    link = socket.create_connection(("127.0.0.1", 8080), timeout=30, source_address=("127.0.3.1", 0))
    link.sendall(f"GET /terminal HTTP/1.1\r\nHost: {HOST}\r\n".encode() + "".join(f"{name}: {value}\r\n" for name, value in UPGRADE).encode() + b"\r\n")
    stream = link.makefile("rb")
    first = stream.readline()
    line = first
    while line.strip():
        line = stream.readline()
    return link, stream, first


def terminal_echoes(terminal):
    link, stream, _ = terminal
    try:
        link.sendall(b"typed line\n")
        return stream.readline() == b"typed line\n"
    except OSError:
        return False


def prove(work, out, routes, admin_socket, *parts):
    lab = Lab(work, out, routes, admin_socket)
    ready = until(lambda: os.path.exists(admin_socket) and request("/ready")[0] == 200, 90, 0.5)
    if ready is None:
        raise SystemExit("the firewall does not serve the route")
    terminal = open_terminal()
    expect("a terminal opens", b" 101 " in terminal[2] and terminal_echoes(terminal))
    judged = False
    for wanted in parts:
        name, _, value = wanted.partition(":")
        if name in ("unguarded", "bans") and not judged:
            judged = True
            expect("the terminal opened first is alive", terminal_echoes(terminal))
        say(f"--- {name}")
        PARTS[name](lab, value)
    if not judged:
        expect("the terminal opened first is alive", terminal_echoes(terminal))
    say(f"{len(FAILURES)} result(s) differ from the documented ones")
    raise SystemExit(1 if FAILURES else 0)


if __name__ == "__main__":
    {"upstream": upstream, "standin": standin, "prove": prove}[sys.argv[1]](*sys.argv[2:])
