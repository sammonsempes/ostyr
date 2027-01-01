"""Runs on the lab VM (T1128B2): the real Zitadel client against Zitadel v4.20.6 with the custom enrolment role. Usage: live_zitadel.py BINARY"""
import json, os, subprocess, sys, time
sys.path.insert(0, "/home/ubuntu/t1128cp")
from zl import call, ADMIN, D
import softauth
BIN = sys.argv[1]
ORIGIN = "https://zitadel.lab.test"
RP_ID = "ostyr.lab.test"
WEB_ORIGIN = "https://ostyr.lab.test"
TOKEN_FILE = "/tmp/enrol.token"
failures = []
def expect(label, got, want):
    ok = got == want
    print(("PASS " if ok else "FAIL ") + label + ": " + repr(got))
    if not ok:
        failures.append(label)
def lookup(name):
    s, o, _ = call("POST", "/admin/v1/orgs/_search", D(queries=[D(nameQuery=D(name=name, method="TEXT_QUERY_METHOD_EQUALS"))]), pat=ADMIN, show=False)
    return o["result"][0]["id"] if o.get("result") else None
ORG = lookup("ostyr-default")
ORGB = lookup("other-org") or call("POST", "/management/v1/orgs", D(name="other-org"), pat=ADMIN, show=False)[1]["id"]
tag = str(int(time.time()) % 100000)
def human(name, org):
    return call("POST", "/v2/users/human", D(username=name, organization=D(orgId=org), profile=D(givenName="T", familyName=name), email=D(email=name + "@lab.invalid", isVerified=True)), pat=ADMIN, show=False)[1]["userId"]
def machine(name):
    j = call("POST", "/management/v1/users/machine", D(userName=name, name=name, accessTokenType="ACCESS_TOKEN_TYPE_BEARER"), org=ORG, pat=ADMIN, show=False)[1]
    pat = call("POST", "/management/v1/users/%s/pats" % j["userId"], D(expirationDate="2030-01-01T00:00:00Z"), org=ORG, pat=ADMIN, show=False)[1]["token"]
    return j["userId"], pat
uid, pat = machine("enrol" + tag)
with open(TOKEN_FILE, "w") as handle:
    handle.write(pat)
os.chmod(TOKEN_FILE, 0o600)
call("POST", "/management/v1/orgs/me/members", D(userId=uid, roles=["ORG_ENROL_CRED"]), org=ORG, pat=ADMIN, show=False)
same = human("same" + tag, ORG); other = human("other" + tag, ORGB)
dead = human("dead" + tag, ORG); locked = human("lock" + tag, ORG); second = human("second" + tag, ORG)
mach, _ = machine("mach" + tag)
call("POST", "/v2/users/%s/deactivate" % dead, D(), pat=ADMIN, show=False)
call("POST", "/v2/users/%s/lock" % locked, D(), pat=ADMIN, show=False)
time.sleep(3)
def run(command, user, *extra, stdin=None, org=ORG):
    done = subprocess.run([BIN, ORIGIN, "/opt/z/ca.crt", TOKEN_FILE, org, RP_ID, command, user, *extra], input=stdin, capture_output=True, text=True)
    return done.stdout.strip() if done.returncode == 0 else "ERR " + done.stderr.strip()
expect("check same-org human", run("check", same), "Ok(())")
for label, user in [("other-org human", other), ("deactivated", dead), ("locked", locked), ("machine user", mach), ("unknown id", "402129559555670999")]:
    expect("check " + label, run("check", user), "Err(NotUsable)")
expect("check with a foreign organisation configured", run("check", same, org=ORGB), "Err(NotUsable)")
expect("start for the other-org human sends no registration", run("start", other), "ERR the user cannot be enrolled")
started = json.loads(run("start", same))
options = started["options"]
expect("rebuilt options carry no excludeCredentials", "excludeCredentials" in options, False)
expect("rebuilt options ask for a discoverable credential", options["authenticatorSelection"]["residentKey"], "required")
credential, state = softauth.create(options, WEB_ORIGIN)
verified = run("verify", same, started["passkeyId"], time.strftime("%Y-%m-%d"), stdin=json.dumps(credential))
expect("verify of a fresh credential", verified, "Verified")
s, found, _ = call("POST", "/v2/users/%s/passkeys/_search" % same, D(), pat=ADMIN, show=False)
rows = found.get("result", [])
expect("one READY passkey named by the service", [(r["state"], r["name"]) for r in rows], [("AUTH_FACTOR_STATE_READY", "Ostyr enrolment " + time.strftime("%Y-%m-%d"))])
expect("a second verify of the same passkey is not Verified", run("verify", same, started["passkeyId"], time.strftime("%Y-%m-%d"), stdin=json.dumps(credential)) != "Verified", True)
other_started = json.loads(run("start", second))
other_cred, _ = softauth.create(other_started["options"], WEB_ORIGIN)
expect("verify against another user's path is refused", run("verify", same, other_started["passkeyId"], "2026-12-02", stdin=json.dumps(other_cred)) in ("Refused", "Unknown"), True)
expect("verify with a path-shaped passkey id sends nothing", run("verify", same, "1/../2", "2026-12-02", stdin=json.dumps(other_cred)), "Refused")
print("FAILURES", failures)
sys.exit(1 if failures else 0)
