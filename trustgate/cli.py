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

from trustgate.engine.orchestrator import (
    scan_repository,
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


def display_finding(finding):

    print("-" * 65)

    fields = [
        ("scanner", "Scanner"),
        ("category", "Category"),
        ("finding_id", "Finding ID"),
        ("scan_target", "Scan target"),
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
            "Fixed versions:",
            fixed or "No fix listed",
        )

    if "fixed_version" in finding:

        print(
            "Fixed version:",
            finding.get("fixed_version")
            or "No fix listed",
        )

    if finding.get("category") == "secret":
        print("Secret value: [REDACTED]")

    if finding.get("category") != "dependency":

        description = finding.get("description")

        if description:
            print(f"Description: {description}")

    remediation = finding.get("remediation")

    if remediation:
        print(f"Remediation: {remediation}")

    reference = finding.get("reference")

    if reference:
        print(f"Reference: {reference}")


def display_report(report, summary_only=False):

    print("=" * 65)
    print("TrustGate - Software Supply Chain Security")
    print("=" * 65)

    print("Operation:", report.get("operation"))
    print("Target:", report.get("target"))

    if "duration_seconds" in report:

        print(
            "Duration:",
            report["duration_seconds"],
            "seconds",
        )

    if "discovery" in report:

        discovery = report["discovery"]

        print("\nREPOSITORY DISCOVERY")
        print("-" * 65)

        print(
            "Files included:",
            discovery["total_files"],
        )

        print(
            "Requirements manifests:",
            len(discovery["requirements"]),
        )

        print(
            "Python files:",
            discovery["python_files"],
        )

        print(
            "Terraform files:",
            discovery["terraform_files"],
        )

        print(
            "Excluded directories:",
            len(discovery["excluded_directories"]),
        )

        print(
            "Skipped symbolic links:",
            len(discovery["skipped_symlinks"]),
        )

    if "scanner_results" in report:

        print("\nSCANNER EXECUTION RESULTS")
        print("-" * 65)

        for execution in report["scanner_results"]:

            print(
                f"{execution['operation']:20} "
                f"{execution['status'].upper():16} "
                f"findings={execution['total_findings']}"
            )

            if execution.get("target"):
                print("  Target:", execution["target"])

            if execution.get("reason"):
                print("  Reason:", execution["reason"])

            if execution.get("error"):
                print("  Error:", execution["error"])

    print("\nSEVERITY SUMMARY")
    print("-" * 65)

    for severity, count in report.get(
        "severity_summary", {}
    ).items():

        print(f"{severity:12}: {count}")

    print(
        "\nTotal findings:",
        report.get("total_findings", 0),
    )

    if not summary_only:

        for finding in report.get("findings", []):
            display_finding(finding)

    print("\n" + "=" * 65)

    status = report["status"]

    if status == "error":

        print(
            "[ERROR] Security assessment incomplete. "
            "Release must not continue."
        )

    elif status == "blocked":

        print(
            "[BLOCKED] Security findings detected"
        )

    else:

        print(
            "[PASSED] No findings detected "
            "by completed security checks"
        )

    print("=" * 65)


def main():

    parser = argparse.ArgumentParser(
        description=(
            "TrustGate - Software Supply Chain Security"
        )
    )

    parser.add_argument(
        "command",
        choices=["scan", *SCANNERS.keys()],
        help="Security operation to perform",
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Target repository, file or image archive",
    )

    parser.add_argument(
        "--image",
        help="Optional exported image for unified scanning",
    )

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
    )

    parser.add_argument(
        "--summary",
        action="store_true",
        help="Display a compact text report",
    )

    args = parser.parse_args()

    if args.image and args.command != "scan":

        parser.error(
            "--image is only supported with scan"
        )

    if args.summary and args.format == "json":

        parser.error(
            "--summary is only supported with text output"
        )

    try:

        if args.command == "scan":

            report = scan_repository(
                args.target,
                SCANNERS,
                image=args.image,
            )

            exit_code = report["exit_code"]

        else:

            findings = SCANNERS[args.command](
                args.target
            )

            if not isinstance(findings, list):
                raise RuntimeError(
                    "Scanner returned invalid findings"
                )

            if not all(
                isinstance(item, dict)
                for item in findings
            ):
                raise RuntimeError(
                    "Invalid finding records"
                )

            status = (
                "blocked" if findings else "passed"
            )

            exit_code = 1 if findings else 0

            report = {
                "schema_version": "1.0",
                "platform": "TrustGate",
                "operation": args.command,
                "target": args.target,
                "status": status,
                "total_findings": len(findings),

                "severity_summary": build_summary(
                    findings
                ),

                "findings": findings,
            }

    except Exception as error:

        report = {
            "schema_version": "1.1",
            "platform": "TrustGate",
            "operation": args.command,
            "target": args.target,
            "status": "error",
            "error": str(error),
        }

        if args.format == "json":

            print(json.dumps(report, indent=2))

        else:

            print(
                f"[ERROR] {error}",
                file=sys.stderr,
            )

        return 2

    if args.format == "json":

        print(json.dumps(report, indent=2))

    else:

        display_report(
            report,
            summary_only=args.summary,
        )

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
