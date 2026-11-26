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


SCANNERS = {
    "scan-dependencies": scan_dependencies,
    "scan-secrets": scan_secrets,
    "scan-sast": scan_sast,
    "scan-container": scan_container,
}


def display_finding(finding):

    print("-" * 60)

    category = finding.get("category")

    print(f"Scanner: {finding['scanner']}")
    print(f"Category: {category}")

    if category == "dependency":

        print(f"Package: {finding['package']}")
        print(
            f"Version: "
            f"{finding['installed_version']}"
        )

        print(
            f"Vulnerability: "
            f"{finding['vulnerability_id']}"
        )

        aliases = ", ".join(
            finding.get("aliases", [])
        )

        if aliases:
            print(f"Aliases: {aliases}")

        fixed = ", ".join(
            finding.get("fix_versions", [])
        )

        print(
            f"Fixed versions: "
            f"{fixed or 'No fix listed'}"
        )

    elif category in ("secret", "sast"):

        print(f"Rule: {finding['rule_id']}")
        print(f"Severity: {finding['severity']}")
        print(f"File: {finding['file']}")
        print(f"Line: {finding['start_line']}")

        if category == "secret":
            print("Secret value: [REDACTED]")

        if category == "sast":

            print(f"CWE: {finding['cwe']}")

            print(
                f"Confidence: "
                f"{finding['confidence']}"
            )

        print(
            f"Description: "
            f"{finding['description']}"
        )

        print(
            f"Remediation: "
            f"{finding['remediation']}"
        )

    elif category == "container":

        print(f"Package: {finding['package']}")

        print(
            f"Installed version: "
            f"{finding['installed_version']}"
        )

        print(
            f"Vulnerability: "
            f"{finding['vulnerability_id']}"
        )

        print(f"Severity: {finding['severity']}")

        print(
            f"Severity source: "
            f"{finding['severity_source']}"
        )

        print(f"Target: {finding['target']}")

        print(
            f"Package type: "
            f"{finding['package_type']}"
        )

        print(
            f"Fixed version: "
            f"{finding['fixed_version'] or 'No fix listed'}"
        )

        print(
            f"Remediation: "
            f"{finding['remediation']}"
        )


def build_summary(findings):

    severity_counts = Counter(
        finding.get("severity", "UNKNOWN")
        for finding in findings
    )

    return {
        severity: severity_counts.get(severity, 0)
        for severity in [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "UNKNOWN",
        ]
    }


def main():

    parser = argparse.ArgumentParser(
        description=(
            "TrustGate - Software Supply Chain Security"
        )
    )

    parser.add_argument(
        "command",
        choices=list(SCANNERS.keys()),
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

        summary = build_summary(findings)

    except (
        RuntimeError,
        OSError,
        TypeError,
        KeyError,
        ValueError,
        AttributeError,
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
