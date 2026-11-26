import argparse
import json
import sys

from trustgate.scanners.dependency_scanner import (
    scan_dependencies,
)
from trustgate.scanners.secret_scanner import (
    scan_secrets,
)


SCANNERS = {
    "scan-dependencies": scan_dependencies,
    "scan-secrets": scan_secrets,
}


def display_finding(finding):

    print("-" * 60)

    category = finding.get("category")

    if category == "dependency":

        print(f"Scanner: {finding['scanner']}")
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

    elif category == "secret":

        print(f"Scanner: {finding['scanner']}")
        print(f"Rule: {finding['rule_id']}")
        print(f"Severity: {finding['severity']}")
        print(f"File: {finding['file']}")
        print(f"Line: {finding['start_line']}")
        print("Secret value: [REDACTED]")

        print(
            f"Remediation: "
            f"{finding['remediation']}"
        )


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
        help="Target file or directory",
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

    except (
        RuntimeError,
        OSError,
        TypeError,
        KeyError,
        ValueError,
    ) as error:

        if args.format == "json":

            print(json.dumps({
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
        "findings": findings,
    }

    if args.format == "json":

        print(json.dumps(report, indent=2))

    else:

        print("=" * 60)
        print("TrustGate - Software Supply Chain Security")
        print("=" * 60)

        print(f"[INFO] Operation: {args.command}")
        print(f"[INFO] Target: {args.target}")

        print(
            f"[INFO] Total findings: {len(findings)}"
        )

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
