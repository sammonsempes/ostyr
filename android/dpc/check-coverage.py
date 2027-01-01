"""Fails when the JaCoCo XML report holds a missed line or branch, lacks a source file of the tree, or is empty; names the class and line."""

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

KOTLIN_ROOT = Path(__file__).resolve().parent / "app" / "src" / "main" / "kotlin"


def expected_sources():
    return {path.relative_to(KOTLIN_ROOT).as_posix() for path in KOTLIN_ROOT.rglob("*.kt")}


def attribute(element, name):
    value = element.get(name)
    if value is None:
        raise ValueError(f"{element.tag} element without attribute {name}")
    return value


def uncovered(root):
    findings = []
    seen = set()
    for package in root.iter("package"):
        for source in package.iter("sourcefile"):
            name = attribute(package, "name") + "/" + attribute(source, "name")
            lines = list(source.iter("line"))
            seen.add(name)
            if not lines:
                findings.append(f"{name}: no line element in the report")
            for line in lines:
                missed_instructions = int(attribute(line, "mi"))
                missed_branches = int(attribute(line, "mb"))
                if missed_instructions > 0 or missed_branches > 0:
                    findings.append(
                        f"{name}:{attribute(line, 'nr')} missed instructions={missed_instructions} missed branches={missed_branches}"
                    )
    for missing in sorted(expected_sources() - seen):
        findings.append(f"{missing}: source file missing from the report")
    for extra in sorted(seen - expected_sources()):
        findings.append(f"{extra}: report names a source file absent from the tree")
    return findings


def root_counters(root):
    findings = []
    counters = {attribute(counter, "type"): counter for counter in root.findall("counter")}
    for kind in ("LINE", "BRANCH"):
        counter = counters.get(kind)
        if counter is None:
            findings.append(f"root {kind} counter missing")
        elif int(attribute(counter, "missed")) != 0 or int(attribute(counter, "covered")) < 1:
            findings.append(f"root {kind} counter missed={counter.get('missed')} covered={counter.get('covered')}")
    return findings


def main():
    try:
        root = ET.parse(sys.argv[1]).getroot()
        findings = uncovered(root) + root_counters(root)
    except (ET.ParseError, OSError, ValueError) as error:
        findings = [f"unusable report {sys.argv[1]}: {error}"]
    for finding in findings:
        print("coverage: " + finding, file=sys.stderr)
    if findings:
        sys.exit(1)
    print("coverage: 100% lines and branches")


main()
