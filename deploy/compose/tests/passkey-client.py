"""Usage: python3 -I passkey-client.py <rp-host> <enrol-address> <zitadel-address> <secrets-dir> <ca-file> <user-name>; the enrolment link is read from stdin and "name value" lines are printed (a client for the lab VM only)."""
import http.client
import json
import os
import socket
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import softauth  # noqa: E402

ENROL_PORT = 9445
WEB_PORT = 9443
ZITADEL_PORT = 8080
TIMEOUT_SECONDS = 20
RESPONSE_LIMIT = 1048576
ACCEPTED = (200, 201)


class Pinned(http.client.HTTPSConnection):
    """Connects to a fixed address while the name (certificate, Host header) stays the given host."""

    def __init__(self, host, port, address, context):
        super().__init__(host, port, context=context, timeout=TIMEOUT_SECONDS)
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port), timeout=TIMEOUT_SECONDS)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def call(host, port, address, context, method, path, body=None, headers=None):
    connection = Pinned(host, port, address, context)
    payload = None if body is None else json.dumps(body).encode()
    sent = {"Content-Type": "application/json"}
    sent.update(headers or {})
    connection.request(method, path, body=payload, headers=sent)
    response = connection.getresponse()
    raw = response.read(RESPONSE_LIMIT)
    connection.close()
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {}
    return response.status, parsed, response.getheaders()


def token(path):
    with open(path, encoding="ascii") as handle:
        return handle.read().strip()


def main():
    rp_host, enrol_address, zitadel_address, secrets, ca_file, user_name = sys.argv[1:7]
    link = sys.stdin.read().strip()
    context = ssl.create_default_context(cafile=ca_file)
    enrol_origin = "https://%s:%d" % (rp_host, ENROL_PORT)
    web_origin = "https://%s:%d" % (rp_host, WEB_PORT)

    def enrol(method, path, body=None, headers=None):
        return call(rp_host, ENROL_PORT, enrol_address, context, method, path, body, headers)

    def zitadel(method, path, body, pat):
        return call("zitadel", ZITADEL_PORT, zitadel_address, context, method, path, body, {"Authorization": "Bearer " + pat})

    fragment = link.split("#", 1)[1]
    tenant, code = fragment.rsplit(".", 1)
    status, _, headers = enrol("GET", "/enrol")
    print("page_status", status)
    print("page_security_headers", sorted(name.lower() for name, _ in headers if name.lower() in ("content-security-policy", "referrer-policy", "cache-control")))
    print("script_status", enrol("GET", "/enrol/enrol.js")[0])
    print("bad_code_start_status", enrol("POST", "/enrol/start", {"tenant": tenant, "code": "A" * len(code)})[0])
    status, started, _ = enrol("POST", "/enrol/start", {"tenant": tenant, "code": code})
    print("start_status", status)
    credential, state = softauth.create(started["options"], enrol_origin)
    status, _, _ = enrol("POST", "/enrol/finish", {"ceremony_id": started["ceremony_id"], "credential": credential})
    print("finish_status", status)
    print("reuse_start_status", enrol("POST", "/enrol/start", {"tenant": tenant, "code": code})[0])
    print("forged_forwarded_page_status", enrol("GET", "/enrol", headers={"Forwarded": "for=203.0.113.9", "X-Forwarded-For": "203.0.113.9"})[0])
    enrol_pat = token(os.path.join(secrets, "zitadel-passkey", "enrol-client.pat"))
    login_pat = token(os.path.join(secrets, "zitadel-out", "login-client.pat"))
    status, found, _ = zitadel("POST", "/v2/users", {"queries": [{"userNameQuery": {"userName": user_name, "method": "TEXT_QUERY_METHOD_EQUALS"}}]}, enrol_pat)
    login_name = found["result"][0]["preferredLoginName"]

    def sign_in(origin, signer):
        opened, session, _ = zitadel(
            "POST",
            "/v2/sessions",
            {
                "checks": {"user": {"loginName": login_name}},
                "challenges": {"webAuthN": {"domain": rp_host, "userVerificationRequirement": "USER_VERIFICATION_REQUIREMENT_REQUIRED"}},
                "lifetime": "60s",
            },
            login_pat,
        )
        if opened not in ACCEPTED:
            return "session_start_%d" % opened
        request = session["challenges"]["webAuthN"]["publicKeyCredentialRequestOptions"]
        checked, _, _ = zitadel(
            "PATCH",
            "/v2/sessions/%s" % session["sessionId"],
            {"sessionToken": session["sessionToken"], "checks": {"webAuthN": {"credentialAssertionData": softauth.assertion(request, origin, signer)}}},
            login_pat,
        )
        return "accepted" if checked in ACCEPTED else "refused_%d" % checked

    print("login_from_web_origin", sign_in(web_origin, state))
    other_credential, other_state = softauth.create(started["options"], enrol_origin)
    del other_credential
    print("login_with_unregistered_key", sign_in(web_origin, other_state))


main()
