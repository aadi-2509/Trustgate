import argparse
import json
import sys
from collections import Counter

from trustgate.scanners.dependency_scanner import (
    scan_dependencies,
)
from trustgate.scanners.secret_scanner import (
    scan_secrets,
)
from trustgate.scanners.sast_scanner import (
    scan_sast,
)
from trustgate.scanners.container_scanner import (
    scan_container,
)
from trustgate.scanners.iac_scanner import (
    scan_iac,
)


SCANNERS = {
    "scan-dependencies": scan_dependencies,
    "scan-secrets": scan_secrets,
    "scan-sast": scan_sast,
    "scan-container": scan_container,
    "scan-iac": scan_iac,
}

SEVERITIES = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNKNOWN",
]


def display_finding(finding):

    print("-" * 60)

    category = finding.get("category", "unknown")

    print(f"Scanner: {finding['scanner']}")
    print(f"Category: {category}")

    fields = [
        ("package", "Package"),
        ("installed_version", "Installed version"),
        ("vulnerability_id", "Vulnerability"),
        ("rule_id", "Rule"),
        ("severity", "Severity"),
        ("severity_source", "Severity source"),
        ("resource", "Resource"),
        ("framework", "Framework"),
        ("file", "File"),
        ("start_line", "Start line"),
        ("end_line", "End line"),
        ("cwe", "CWE"),
        ("confidence", "Confidence"),
        ("target", "Target"),
        ("package_type", "Package type"),
    ]

    for key, label in fields:

        value = finding.get(key)

        if value is not None and value != "":
            print(f"{label}: {value}")

    aliases = finding.get("aliases", [])

    if aliases:
        print("Aliases: " + ", ".join(aliases))

    if "fix_versions" in finding:

        fixed = ", ".join(
            finding.get("fix_versions", [])
        )

        print(
            f"Fixed versions: "
            f"{fixed or 'No fix listed'}"
        )

    if "fixed_version" in finding:

        fixed = (
            finding.get("fixed_version")
            or "No fix listed"
        )

        print(f"Fixed version: {fixed}")

    if category == "secret":
        print("Secret value: [REDACTED]")

    if category != "dependency":

        description = finding.get("description")

        if description:
            print(f"Description: {description}")

    remediation = finding.get("remediation")

    if remediation:
        print(f"Remediation: {remediation}")

    reference = finding.get("reference")

    if reference:
        print(f"Reference: {reference}")


def build_summary(findings):

    counts = Counter()

    for finding in findings:

        severity = str(
            finding.get("severity") or "UNKNOWN"
        ).upper()

        if severity not in SEVERITIES:
            severity = "UNKNOWN"

        counts[severity] += 1

    return {
        severity: counts.get(severity, 0)
        for severity in SEVERITIES
    }


def main():

    parser = argparse.ArgumentParser(
        description=(
            "TrustGate - Software Supply Chain Security"
        )
    )

    parser.add_argument(
        "command",
        choices=list(SCANNERS),
        help="Security operation to perform",
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Target file, directory or image archive",
    )

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Security report output format",
    )

    args = parser.parse_args()

    try:

        scanner = SCANNERS[args.command]
        findings = scanner(args.target)

        if not isinstance(findings, list):
            raise RuntimeError(
                "Scanner returned invalid findings"
            )

        if not all(
            isinstance(item, dict)
            for item in findings
        ):
            raise RuntimeError(
                "Scanner returned invalid finding records"
            )

        summary = build_summary(findings)

    except (
        RuntimeError,
        OSError,
        TypeError,
        KeyError,
        ValueError,
        AttributeError,
        IndexError,
    ) as error:

        if args.format == "json":

            print(json.dumps({
                "schema_version": "1.0",
                "platform": "TrustGate",
                "operation": args.command,
                "target": args.target,
                "status": "error",
                "error": str(error),
            }, indent=2))

        else:

            print(
                f"[ERROR] {error}",
                file=sys.stderr,
            )

        return 2

    status = "blocked" if findings else "passed"

    report = {
        "schema_version": "1.0",
        "platform": "TrustGate",
        "operation": args.command,
        "target": args.target,
        "status": status,
        "total_findings": len(findings),
        "severity_summary": summary,
        "findings": findings,
    }

    if args.format == "json":

        print(json.dumps(report, indent=2))

    else:

        print("=" * 60)
        print(
            "TrustGate - Software Supply Chain Security"
        )
        print("=" * 60)

        print(f"[INFO] Operation: {args.command}")
        print(f"[INFO] Target: {args.target}")
        print(
            f"[INFO] Total findings: {len(findings)}"
        )

        print("-" * 60)
        print("SEVERITY SUMMARY")

        for severity, count in summary.items():
            print(f"{severity:10}: {count}")

        for finding in findings:
            display_finding(finding)

        print("-" * 60)

        if findings:
            print("[BLOCKED] Security policy failed")
        else:
            print("[PASSED] No security findings detected")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
