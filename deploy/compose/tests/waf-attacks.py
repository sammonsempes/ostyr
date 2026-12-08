"""Usage: python3 -I waf-attacks.py <server-address> <ca-file> (on the client VM of the v0-pair lab)

Sends hostile requests to the WAF entry port 8443 and prints one "name result" line each; the verdict of every line is read by waf-lab.sh and the reviewer.
"""
import socket
import ssl
import sys
import time

HOST = "lab.example"
PORT = 8443
SLOW_HEADER_CONNECTIONS = 300
SLOW_BODY_CONNECTIONS = 100
HOLD_SECONDS = 12
READ_TIMEOUT = 5
READ_LIMIT = 65536


def context(minimum=None, maximum=None):
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    made.load_verify_locations(sys.argv[2])
    made.check_hostname = False
    if minimum:
        made.minimum_version = minimum
    if maximum:
        made.maximum_version = maximum
    return made


def connect(sni=HOST, tls=None):
    raw = socket.create_connection((sys.argv[1], PORT), timeout=READ_TIMEOUT)
    return (tls or context()).wrap_socket(raw, server_hostname=sni)


def exchange(payload, sni=HOST):
    try:
        link = connect(sni)
        link.sendall(payload)
        data = b""
        link.settimeout(READ_TIMEOUT)
        try:
            while len(data) < READ_LIMIT:
                chunk = link.recv(READ_LIMIT)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ssl.SSLError, OSError):
            pass
        link.close()
        return data
    except (ssl.SSLError, OSError) as error:
        return ("connect-failed: %s" % type(error).__name__).encode()


def statuses(data):
    return [line.decode("latin-1") for line in data.split(b"\r\n") if line.startswith(b"HTTP/")]


def show(name, data):
    print("%s %s" % (name, statuses(data) or data[:80]))


def request(extra="", path="/health", method="GET", host=HOST, body=""):
    return ("%s %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n%s" % (method, path, host, extra, body)).encode()


show("baseline", exchange(request()))
show("cl_and_te_with_pipelined_second_request", exchange(
    b"POST /health HTTP/1.1\r\nHost: lab.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: lab.example\r\nConnection: close\r\n\r\n"))
show("duplicate_content_length", exchange(
    b"POST /health HTTP/1.1\r\nHost: lab.example\r\nContent-Length: 4\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde"))
show("te_obfuscated", exchange(
    b"POST /health HTTP/1.1\r\nHost: lab.example\r\nContent-Length: 4\r\nTransfer-Encoding: xchunked\r\nConnection: close\r\n\r\n0\r\n\r\n"))
show("absolute_form_uri_other_host", exchange(request(path="https://evil.example/health")))
show("unknown_host", exchange(request(host="evil.example")))
show("host_and_sni_disagree_sni_unknown", exchange(request(), sni="evil.example"))
show("sni_ok_host_other", exchange(request(host="evil.example:8443")))
show("x_ostyr_proxied", exchange(request(extra="X-Ostyr-Proxied: 1\r\n")))
show("upgrade_h2c", exchange(request(extra="Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings\r\n").replace(b"Connection: close\r\n", b"")))
for name, version in (("tls1_0", ssl.TLSVersion.TLSv1), ("tls1_1", ssl.TLSVersion.TLSv1_1)):
    try:
        made = context(minimum=version, maximum=version)
        made.set_ciphers("DEFAULT:@SECLEVEL=0")
        link = connect(tls=made)
        print("%s ACCEPTED %s" % (name, link.version()))
    except (ssl.SSLError, OSError, ValueError) as error:
        print("%s refused %s" % (name, type(error).__name__))
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(READ_TIMEOUT)
udp.sendto(b"\x00" * 32, (sys.argv[1], PORT))
try:
    print("udp_8443 reply %r" % udp.recvfrom(64)[0][:16])
except (socket.timeout, OSError) as error:
    print("udp_8443 no reply (%s)" % type(error).__name__)

held = []
for number in range(SLOW_HEADER_CONNECTIONS):
    try:
        link = connect()
        link.sendall(b"GET /health HTTP/1.1\r\nHost: lab.example\r\nX-Slow: ")
        held.append(link)
    except (ssl.SSLError, OSError):
        break
for number in range(SLOW_BODY_CONNECTIONS):
    try:
        link = connect()
        link.sendall(b"POST /health HTTP/1.1\r\nHost: lab.example\r\nContent-Length: 1000\r\n\r\nab")
        held.append(link)
    except (ssl.SSLError, OSError):
        break
print("slow_connections_held %d" % len(held))
started = time.monotonic()
show("health_while_held", exchange(request()))
print("health_while_held_seconds %.1f" % (time.monotonic() - started))
time.sleep(HOLD_SECONDS)
for link in held:
    try:
        link.close()
    except OSError:
        pass
show("health_after_release", exchange(request()))
