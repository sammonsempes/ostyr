"""Usage (lab VM only): python3 -I lab-passkey.py enrol <rp-host> <enrol-address> <ca-file> <key-file> < link
       python3 -I lab-passkey.py sign <key-file> <origin> < start-reply   (prints the body of POST /auth/passkey/finish)
       python3 -I lab-passkey.py sign-wrong <key-file> <origin> < start-reply   (the same ids, signed by a fresh key)
enrol redeems an enrolment link on port 9445 with a software authenticator and writes its state (the key) to <key-file> with mode 0600; sign answers the start reply
of core-api or of the web service."""
import http.client
import json
import os
import socket
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import softauth  # noqa: E402

ENROL_PORT = 9445
TIMEOUT_SECONDS = 20
RESPONSE_LIMIT = 1048576
KEY_MODE = 0o600
ACCEPTED = (200, 201)
FAKE_CHALLENGE = "AAAAAAAAAAAAAAAAAAAAAA"
FAKE_USER = "AAAA"


class Pinned(http.client.HTTPSConnection):
    """Connects to a fixed address while the name (certificate, Host header) stays the given host."""

    def __init__(self, host, port, address, context):
        super().__init__(host, port, context=context, timeout=TIMEOUT_SECONDS)
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port), timeout=TIMEOUT_SECONDS)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def call(host, address, context, path, body):
    connection = Pinned(host, ENROL_PORT, address, context)
    connection.request("POST", path, body=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    response = connection.getresponse()
    raw = response.read(RESPONSE_LIMIT)
    connection.close()
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {}
    return response.status, parsed


def write_state(path, state):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, KEY_MODE)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        json.dump(state, handle)


def read_state(path):
    with open(path, encoding="ascii") as handle:
        return json.load(handle)


def enrol(rp_host, address, ca_file, key_file):
    link = sys.stdin.read().strip()
    context = ssl.create_default_context(cafile=ca_file)
    tenant, code = link.split("#", 1)[1].rsplit(".", 1)
    status, started = call(rp_host, address, context, "/enrol/start", {"tenant": tenant, "code": code})
    if status not in ACCEPTED:
        print("enrol_start_%d" % status)
        return 1
    credential, state = softauth.create(started["options"], "https://%s:%d" % (rp_host, ENROL_PORT))
    status, _ = call(rp_host, address, context, "/enrol/finish", {"ceremony_id": started["ceremony_id"], "credential": credential})
    if status not in ACCEPTED:
        print("enrol_finish_%d" % status)
        return 1
    write_state(key_file, state)
    print("enrolled")
    return 0


def finish_body(started, state, origin):
    options = started.get("options", started)
    return json.dumps({"challenge_id": started["challenge_id"], "response": softauth.assertion(options, origin, state)}, separators=(",", ":"))


def wrong_state(state):
    _, fresh_state = softauth.create({"rp": {"id": state["rp_id"]}, "challenge": FAKE_CHALLENGE, "user": {"id": FAKE_USER}}, "https://%s" % state["rp_id"])
    return dict(state, key=fresh_state["key"])


def main():
    mode = sys.argv[1]
    if mode == "enrol":
        return enrol(*sys.argv[2:6])
    state = read_state(sys.argv[2])
    started = json.load(sys.stdin)
    chosen = wrong_state(state) if mode == "sign-wrong" else state
    sys.stdout.write(finish_body(started, chosen, sys.argv[3]))
    return 0


sys.exit(main())
