"""Usage: python3 -I mounts-check.py <compose.yaml> <compose-lab.sh>

Compares every exact mount list compose-lab.sh expects with what compose.yaml declares for that service.
"""
import os
import re
import sys

import yaml

LABEL_SERVICES = {"attack": "attackpaths"}
DESTINATION_SERVICES = {"attackpaths", "gateway", "grc", "hunt", "intel", "oncall", "sla", "vuln"}
SECRET_FILE_SERVICES = {"detection", "gateway", "metricalerts", "metrics", "nats", "playbooks", "relay", "siem", "web"}
INLINE = r'^expect "the (web|playbooks) service mounts exactly [^"]*" test "\$\(remote [^\n]*?grep \'/secrets\'[^\n]*?\)" = "([^"]*)"$'


def secret_entries(service):
    return [entry if isinstance(entry, dict) else {"source": entry} for entry in service.get("secrets", [])]


def destinations(service):
    volumes = [volume["target"] if isinstance(volume, dict) else volume.split(":")[1] for volume in service.get("volumes", [])]
    secrets = [os.path.join("/run/secrets", entry.get("target", entry["source"])) for entry in secret_entries(service)]
    return sorted(volumes + secrets)


def secret_files(compose, service):
    return sorted(os.path.basename(compose["secrets"][entry["source"]]["file"]) for entry in secret_entries(service))


def expectations(script):
    for label, listed in re.findall(r"'([a-z]+)_mounts (/[^']*)'", script):
        yield "destinations", LABEL_SERVICES.get(label, label), listed.split()
    for service, listed in re.findall(r'"\$\(service_secret_files ([a-z]+)\)" = "([^"]*)"', script):
        yield "files", service, listed.split()
    for service in re.findall(r'test -z "\$\(service_secret_files ([a-z]+)\)"', script):
        yield "files", service, []
    for service, listed in re.findall(INLINE, script, re.MULTILINE):
        yield "files", service, listed.split()


def main():
    with open(sys.argv[1], encoding="utf-8") as handle:
        compose = yaml.safe_load(handle)
    with open(sys.argv[2], encoding="utf-8") as handle:
        found = list(expectations(handle.read()))
    wanted = {("destinations", name) for name in DESTINATION_SERVICES} | {("files", name) for name in SECRET_FILE_SERVICES}
    failures = ["compose-lab.sh: no exact mount list recognised for %s (%s)" % (name, kind) for kind, name in sorted(wanted - {(k, n) for k, n, _ in found})]
    for kind, name, listed in found:
        service = compose["services"][name]
        declared = destinations(service) if kind == "destinations" else secret_files(compose, service)
        if sorted(listed) != declared:
            failures.append("compose-lab.sh: %s %s: expects %s, compose.yaml declares %s" % (name, kind, " ".join(sorted(listed)), " ".join(declared)))
    for failure in failures:
        sys.stdout.write("FAIL %s\n" % failure)
    sys.exit(1 if failures else 0)


main()
