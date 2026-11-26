import argparse
import json
import sys
from pathlib import Path


def load_report(path):

    report = json.loads(
        Path(path).read_text(encoding="utf-8")
    )

    if report.get("status") not in (
        "passed",
        "blocked",
    ):
        raise RuntimeError(
            f"Unsuccessful security scan: {path}"
        )

    findings = report.get("findings")

    if not isinstance(findings, list):
        raise RuntimeError(
            f"Invalid findings: {path}"
        )

    if report.get("total_findings") != len(findings):
        raise RuntimeError(
            f"Inconsistent finding count: {path}"
        )

    return report


def fingerprint(finding):

    category = finding.get("category")

    if category == "dependency":

        return (
            category,
            finding.get("package", "").lower(),
            finding.get("vulnerability_id"),
        )

    if category == "container":

        return (
            category,
            finding.get("package", "").lower(),
            finding.get("package_type"),
            finding.get("vulnerability_id"),
            finding.get("target"),
        )

    if category == "iac":

        return (
            category,
            finding.get("rule_id"),
            finding.get("resource"),
            finding.get("file"),
        )

    return (
        category,
        finding.get("rule_id"),
        finding.get("file"),
        finding.get("start_line"),
    )


def describe(finding):

    identifier = (
        finding.get("vulnerability_id")
        or finding.get("rule_id")
        or "unknown"
    )

    target = (
        finding.get("resource")
        or finding.get("package")
        or finding.get("file")
        or "unknown"
    )

    return f"{identifier} | {target}"


def main():

    parser = argparse.ArgumentParser(
        description="TrustGate Security Report Comparison"
    )

    parser.add_argument("before")
    parser.add_argument("after")

    args = parser.parse_args()

    before = load_report(args.before)
    after = load_report(args.after)

    if before.get("operation") != after.get("operation"):
        raise RuntimeError(
            "Reports must use the same scanner operation"
        )

    old = {
        fingerprint(item): item
        for item in before["findings"]
    }

    new = {
        fingerprint(item): item
        for item in after["findings"]
    }

    resolved = old.keys() - new.keys()
    introduced = new.keys() - old.keys()
    remaining = old.keys() & new.keys()

    print("=" * 65)
    print("TRUSTGATE SECURITY REMEDIATION COMPARISON")
    print("=" * 65)

    print("Scanner operation:", before.get("operation"))
    print("Original findings:", len(old))
    print("Current findings:", len(new))

    print("\nResolved fingerprints:", len(resolved))
    print("New fingerprints:", len(introduced))
    print("Remaining fingerprints:", len(remaining))

    if old:

        resolution_rate = (
            len(resolved) / len(old) * 100
        )

        print(
            f"Original finding resolution rate: "
            f"{resolution_rate:.2f}%"
        )

    sections = [
        ("RESOLVED", resolved, old),
        ("NEW", introduced, new),
        ("REMAINING", remaining, new),
    ]

    for title, keys, source in sections:

        print("\n" + title)
        print("-" * 40)

        if not keys:
            print("None")

        for key in sorted(keys, key=str):
            print(describe(source[key]))

    print("\nUpdated scan status:", after["status"])
    print("=" * 65)

    return 0


if __name__ == "__main__":

    try:
        sys.exit(main())

    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
    ) as error:

        print(f"[ERROR] {error}", file=sys.stderr)
        sys.exit(2)
