import argparse
import json
import sys

from pathlib import Path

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
from trustgate.engine.findings import (
    summarize_findings,
)
from trustgate.engine.risk import (
    enrich_report,
)
from trustgate.integrations.intelligence import (
    IntelligenceClient,
)


SCANNERS = {
    "scan-dependencies": scan_dependencies,
    "scan-secrets": scan_secrets,
    "scan-sast": scan_sast,
    "scan-container": scan_container,
    "scan-iac": scan_iac,
}


def display_finding(finding):

    print("-" * 65)

    fields = [
        "scanner",
        "category",
        "finding_id",
        "scan_target",
        "identifier",
        "package",
        "installed_version",
        "vulnerability_id",
        "rule_id",
        "severity",
        "severity_source",
        "resource",
        "framework",
        "file",
        "start_line",
        "end_line",
        "cwe",
        "confidence",
        "target",
        "package_type",
        "fixed_version",
        "fix_versions",
        "aliases",
        "remediation",
        "reference",
    ]

    for field in fields:

        value = finding.get(field)

        if value is not None and value != "":

            if isinstance(value, list):
                value = ", ".join(map(str, value))

            label = field.replace("_", " ").title()

            print(f"{label}: {value}")

    if finding.get("category") == "secret":
        print("Secret value: [REDACTED]")

    if "risk" in finding:

        risk = finding["risk"]

        print(
            f"Risk score: {risk['score']}/100"
        )

        print("Priority:", risk["priority"])

        if risk["provisional"]:

            print(
                "Provisional assessment. "
                f"Upper bound: {risk['upper_bound']}"
            )

            print(
                "Possible priority:",
                risk["possible_priority"],
            )

            for reason in risk["missing_information"]:
                print("  Missing:", reason)

        for reason in risk["explanation"]:

            print(
                f"  {reason['factor']}: "
                f"+{reason['points']:.1f}"
            )


def display_report(report, summary_only=False):

    print("=" * 65)
    print("TrustGate - Software Supply Chain Security")
    print("=" * 65)

    print("Operation:", report["operation"])
    print("Target:", report.get("target"))

    if "duration_seconds" in report:
        print(
            "Scan duration:",
            report["duration_seconds"],
            "seconds",
        )

    if "discovery" in report:

        discovery = report["discovery"]

        print("\nREPOSITORY DISCOVERY")
        print("Files:", discovery["total_files"])
        print(
            "Requirements:",
            len(discovery["requirements"]),
        )
        print("Python files:", discovery["python_files"])
        print("Terraform files:", discovery["terraform_files"])

    if "scanner_results" in report:

        print("\nSCANNER EXECUTION RESULTS")
        print("-" * 65)

        for item in report["scanner_results"]:

            print(
                f"{item['operation']:20} "
                f"{item['status'].upper():16} "
                f"findings={item['total_findings']}"
            )

            if item.get("target"):
                print("  Target:", item["target"])

            if item.get("reason"):
                print("  Reason:", item["reason"])

            if item.get("error"):
                print("  Error:", item["error"])

    print("\nSEVERITY SUMMARY")
    print("-" * 65)

    for name, count in report.get(
        "severity_summary", {}
    ).items():

        print(f"{name:12}: {count}")

    print(
        "\nTotal findings:",
        report.get("total_findings", 0),
    )

    if "risk_summary" in report:

        print("\nVULNERABILITY INTELLIGENCE")
        print("-" * 65)

        for key, value in report[
            "intelligence_summary"
        ].items():

            print(f"{key}: {value}")

        print("\nRISK PRIORITY SUMMARY")
        print("-" * 65)

        for level, count in report["risk_summary"].items():
            print(f"{level}: {count}")

        print(
            "Provisional findings:",
            report["provisional_findings"],
        )

        print("\nTOP PRIORITIZED FINDINGS")
        print("-" * 65)

        for item in report["findings"][:10]:

            risk = item["risk"]

            identifier = (
                item.get("identifier")
                or item.get("vulnerability_id")
                or item.get("rule_id")
            )

            label = (
                item.get("package")
                or item.get("resource")
                or item.get("file")
                or "unknown"
            )

            marker = (
                " (provisional)"
                if risk["provisional"] else ""
            )

            print(
                f"{risk['priority']} | "
                f"{risk['score']:5.1f}-"
                f"{risk['upper_bound']:5.1f} | "
                f"{identifier} | {label}{marker}"
            )

    if not summary_only:

        for finding in report.get("findings", []):
            display_finding(finding)

    print("\n" + "=" * 65)

    status = report["status"]

    if status == "error":
        print("[ERROR] Security assessment incomplete")

    elif status == "blocked":
        print("[BLOCKED] Security findings detected")

    else:
        print("[PASSED] Completed checks reported no findings")

    print("=" * 65)


def main():

    parser = argparse.ArgumentParser(
        description="TrustGate Security Platform"
    )

    parser.add_argument(
        "command",
        choices=["scan", "enrich", *SCANNERS],
    )

    parser.add_argument(
        "--target",
        required=True,
    )

    parser.add_argument("--image")

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
    )

    parser.add_argument(
        "--summary",
        action="store_true",
    )

    parser.add_argument(
        "--asset-criticality",
        choices=["low", "medium", "high"],
        default="medium",
    )

    parser.add_argument(
        "--exposure",
        choices=["internal", "internet", "unknown"],
        default="unknown",
    )

    parser.add_argument(
        "--nvd-limit",
        type=int,
        default=8,
        help="Maximum CVEs to query from NVD (0-50)",
    )

    args = parser.parse_args()

    if args.image and args.command != "scan":
        parser.error("--image requires the scan command")

    if args.summary and args.format == "json":
        parser.error("--summary requires text output")

    if not 0 <= args.nvd_limit <= 50:
        parser.error("--nvd-limit must be between 0 and 50")

    try:

        if args.command == "scan":

            report = scan_repository(
                args.target,
                SCANNERS,
                image=args.image,
            )

            exit_code = report["exit_code"]

        elif args.command == "enrich":

            source = json.loads(
                Path(args.target).read_text(
                    encoding="utf-8"
                )
            )

            report = enrich_report(
                source,
                IntelligenceClient(),
                asset_criticality=args.asset_criticality,
                exposure=args.exposure,
                nvd_limit=args.nvd_limit,
            )

            exit_code = (
                1 if report["status"] == "blocked"
                else 0
            )

        else:

            findings = SCANNERS[args.command](
                args.target
            )

            if not isinstance(findings, list):
                raise RuntimeError("Invalid scanner findings")

            for finding in findings:

                if not isinstance(finding, dict):
                    raise RuntimeError("Invalid finding record")

                severity = str(
                    finding.get("severity") or "UNKNOWN"
                ).upper()

                if severity not in (
                    "CRITICAL", "HIGH", "MEDIUM",
                    "LOW", "UNKNOWN"
                ):
                    severity = "UNKNOWN"

                finding["severity"] = severity

            summary = summarize_findings(findings)

            exit_code = 1 if findings else 0

            report = {
                "schema_version": "1.0",
                "platform": "TrustGate",
                "operation": args.command,
                "target": args.target,
                "status": (
                    "blocked" if findings else "passed"
                ),
                "total_findings": len(findings),
                "severity_summary": summary["severity"],
                "findings": findings,
            }

    except Exception as error:

        report = {
            "schema_version": "1.2",
            "platform": "TrustGate",
            "operation": args.command,
            "target": args.target,
            "status": "error",
            "error": str(error),
        }

        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(f"[ERROR] {error}", file=sys.stderr)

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
