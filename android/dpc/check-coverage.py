"""Fails when the JaCoCo XML report holds a missed line or a missed branch, naming the class and line."""

import sys
import xml.etree.ElementTree as ET


def uncovered(report_path):
    root = ET.parse(report_path).getroot()
    findings = []
    for package in root.iter("package"):
        for source in package.iter("sourcefile"):
            for line in source.iter("line"):
                missed_instructions = int(line.get("mi"))
                missed_branches = int(line.get("mb"))
                if missed_instructions > 0 or missed_branches > 0:
                    name = package.get("name") + "/" + source.get("name")
                    findings.append(f"{name}:{line.get('nr')} missed instructions={missed_instructions} missed branches={missed_branches}")
    return findings


def main():
    findings = uncovered(sys.argv[1])
    for finding in findings:
        print("coverage: " + finding, file=sys.stderr)
    if findings:
        sys.exit(1)
    print("coverage: 100% lines and branches")


main()
