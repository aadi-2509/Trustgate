import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNKNOWN",
}


def parse_checkov_report(data, returncode):

    if isinstance(data, dict):
        reports = [data]
    elif isinstance(data, list):
        reports = data
    else:
        raise RuntimeError(
            "Unexpected Checkov report format"
        )

    if not reports:
        raise RuntimeError(
            "Checkov returned an empty report"
        )

    findings = []
    seen = set()
    total_resources = 0
    total_checks = 0

    for report in reports:

        if not isinstance(report, dict):
            raise RuntimeError(
                "Invalid Checkov report"
            )

        results = report.get("results")
        summary = report.get("summary")

        if not isinstance(results, dict):
            raise RuntimeError(
                "Missing infrastructure scan results"
            )

        if not isinstance(summary, dict):
            raise RuntimeError(
                "Missing infrastructure scan summary"
            )

        if (
            summary.get("parsing_errors", 0)
            or results.get("parsing_errors")
        ):
            raise RuntimeError(
                "Checkov reported Terraform parsing errors"
            )

        if (
            summary.get("skipped", 0)
            or results.get("skipped_checks")
        ):
            raise RuntimeError(
                "Infrastructure security checks were "
                "skipped. Review scanner suppressions."
            )

        failed_checks = results.get("failed_checks")

        if not isinstance(failed_checks, list):
            raise RuntimeError(
                "Missing failed security checks"
            )

        failed_count = summary.get("failed")
        passed_count = summary.get("passed")
        resource_count = summary.get("resource_count")

        counts = [
            failed_count,
            passed_count,
            resource_count,
        ]

        if not all(
            type(count) is int and count >= 0
            for count in counts
        ):
            raise RuntimeError(
                "Invalid infrastructure scan counts"
            )

        if failed_count != len(failed_checks):
            raise RuntimeError(
                "Checkov summary conflicts with findings"
            )

        total_resources += resource_count
        total_checks += passed_count + failed_count

        for item in failed_checks:

            if not isinstance(item, dict):
                raise RuntimeError(
                    "Invalid infrastructure finding"
                )

            check_id = item["check_id"]
            resource = item["resource"]
            file_path = item["file_path"]

            line_range = (
                item.get("file_line_range") or [0, 0]
            )

            if len(line_range) < 2:
                raise RuntimeError(
                    "Invalid finding line range"
                )

            severity = str(
                item.get("severity") or "UNKNOWN"
            ).upper()

            if severity not in VALID_SEVERITIES:
                severity = "UNKNOWN"

            description = item.get(
                "check_name",
                "Infrastructure security check failed",
            )

            guideline = item.get("guideline") or ""

            finding = {
                "scanner": "checkov",
                "category": "iac",
                "rule_id": check_id,
                "resource": resource,
                "framework": report.get(
                    "check_type", "terraform"
                ),
                "file": file_path,
                "start_line": line_range[0],
                "end_line": line_range[1],
                "severity": severity,
                "description": description,
                "reference": guideline,
                "remediation": (
                    "Update the Terraform resource to "
                    "satisfy the security control: "
                    + description
                ),
            }

            fingerprint = (
                check_id,
                resource,
                file_path,
                line_range[0],
            )

            if fingerprint not in seen:
                seen.add(fingerprint)
                findings.append(finding)

    if total_resources == 0 or total_checks == 0:
        raise RuntimeError(
            "No infrastructure resources or checks "
            "were successfully scanned"
        )

    if returncode == 1 and not findings:
        raise RuntimeError(
            "Checkov returned failure without findings"
        )

    if returncode == 0 and findings:
        raise RuntimeError(
            "Checkov status conflicts with report"
        )

    priority = {
        "CRITICAL": 5,
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "UNKNOWN": 1,
    }

    findings.sort(
        key=lambda item: (
            -priority[item["severity"]],
            item["rule_id"],
            item["file"],
        )
    )

    return findings


def scan_iac(target_path):

    target = Path(target_path).resolve()

    if not target.exists():
        raise RuntimeError(
            f"Infrastructure target not found: {target}"
        )

    if target.is_file() and target.suffix != ".tf":
        raise RuntimeError(
            "Target file must be a Terraform .tf file"
        )

    if not target.is_file() and not target.is_dir():
        raise RuntimeError(
            "Target must be a file or directory"
        )

    executable = shutil.which("checkov")

    if executable is None:
        raise RuntimeError(
            "Checkov is not installed or available in PATH"
        )

    target_option = (
        "--directory"
        if target.is_dir()
        else "--file"
    )

    env = os.environ.copy()

    for key in (
        "BC_API_KEY",
        "CKV_API_KEY",
        "PRISMA_API_KEY",
    ):
        env.pop(key, None)

    try:

        with tempfile.TemporaryDirectory(
            prefix="trustgate-iac-"
        ) as temp_dir:

            config_path = (
                Path(temp_dir) / "checkov.yml"
            )

            config_path.write_text(
                "{}\n",
                encoding="utf-8",
            )

            command = [
                executable,
                target_option, str(target),
                "--config-file", str(config_path),
                "--framework", "terraform",
                "--output", "json",
                "--skip-download",
                "--download-external-modules", "false",
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=300,
                cwd=temp_dir,
                env=env,
            )

    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "Infrastructure scan timed out"
        ) from error

    except OSError as error:
        raise RuntimeError(
            "Unable to execute Checkov"
        ) from error

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Checkov execution failed with "
            f"exit code {result.returncode}"
        )

    try:
        data = json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Checkov returned invalid JSON"
        ) from error

    return parse_checkov_report(
        data,
        result.returncode,
    )
