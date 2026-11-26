import shutil
import tempfile
import time

from datetime import datetime, timezone
from pathlib import Path

from trustgate.engine.discovery import (
    create_snapshot,
    prepare_requirements,
)

from trustgate.engine.findings import (
    normalize_finding,
    finalize_findings,
    summarize_findings,
)


def scan_repository(target, scanners, image=None):

    root = Path(target).resolve()

    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()

    all_findings = []
    executions = []

    def record_skipped(operation, reason, status):

        executions.append({
            "operation": operation,
            "status": status,
            "reason": reason,
            "total_findings": 0,
            "duration_seconds": 0,
        })

    def execute(
        operation,
        target_path,
        label,
        source_root=None,
        prepare=None,
    ):

        start = time.perf_counter()

        execution = {
            "operation": operation,
            "target": label,
            "total_findings": 0,
        }

        try:

            if prepare is not None:
                target_path = prepare()

            scanner = scanners[operation]

            raw_findings = scanner(str(target_path))

            if not isinstance(raw_findings, list):
                raise RuntimeError(
                    "Scanner returned invalid findings"
                )

            normalized = [
                normalize_finding(
                    item,
                    label,
                    source_root,
                )
                for item in raw_findings
            ]

            execution["status"] = (
                "blocked" if normalized else "passed"
            )

            execution["total_findings"] = len(normalized)

            all_findings.extend(normalized)

        except Exception as error:

            execution["status"] = "error"

            execution["error"] = (
                f"{type(error).__name__}: {error}"
            )

        finally:

            execution["duration_seconds"] = round(
                time.perf_counter() - start,
                3,
            )

            executions.append(execution)

    with tempfile.TemporaryDirectory(
        prefix="trustgate-repository-"
    ) as workspace:

        workspace = Path(workspace)
        snapshot = workspace / "source"

        discovery = create_snapshot(root, snapshot)

        # Dependency scanning

        if discovery["requirements"]:

            for index, manifest in enumerate(
                discovery["requirements"]
            ):

                sanitized = (
                    workspace
                    / "manifests"
                    / str(index)
                    / "requirements.txt"
                )

                execute(
                    "scan-dependencies",
                    sanitized,
                    manifest,
                    prepare=lambda: prepare_requirements(
                        snapshot / manifest,
                        sanitized,
                    ),
                )

        else:

            record_skipped(
                "scan-dependencies",
                "No requirements*.txt discovered",
                "not_applicable",
            )

        # Secret detection

        execute(
            "scan-secrets",
            snapshot,
            ".",
            source_root=snapshot,
        )

        # Source code security

        if discovery["python_files"]:

            python_root = workspace / "python"
            python_root.mkdir()

            for relative in discovery["python_files"]:

                destination = python_root / relative

                destination.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                shutil.copyfile(
                    snapshot / relative,
                    destination,
                )

            execute(
                "scan-sast",
                python_root,
                ".",
                source_root=python_root,
            )

        else:

            record_skipped(
                "scan-sast",
                "No Python source files discovered",
                "not_applicable",
            )

        # Infrastructure security

        if discovery["terraform_files"]:

            execute(
                "scan-iac",
                snapshot,
                ".",
                source_root=snapshot,
            )

        else:

            record_skipped(
                "scan-iac",
                "No Terraform .tf files discovered",
                "not_applicable",
            )

        # Container security

        if image is not None:

            image_path = Path(image).resolve()

            execute(
                "scan-container",
                image_path,
                f"image:{image_path.name}",
            )

        else:

            record_skipped(
                "scan-container",
                "No container image archive supplied",
                "not_run",
            )

    findings = finalize_findings(all_findings)

    summary = summarize_findings(findings)

    failed_scans = [
        item for item in executions
        if item["status"] == "error"
    ]

    if failed_scans:
        status = "error"
        exit_code = 2

    elif findings:
        status = "blocked"
        exit_code = 1

    else:
        status = "passed"
        exit_code = 0

    return {
        "schema_version": "1.1",
        "platform": "TrustGate",
        "operation": "scan",
        "target": str(root),
        "started_at": started_at.isoformat(),

        "duration_seconds": round(
            time.perf_counter() - started,
            3,
        ),

        "status": status,
        "exit_code": exit_code,

        "discovery": {
            "total_files": discovery["total_files"],
            "total_bytes": discovery["total_bytes"],
            "requirements": discovery["requirements"],
            "python_files": len(
                discovery["python_files"]
            ),
            "terraform_files": len(
                discovery["terraform_files"]
            ),
            "excluded_directories": (
                discovery["excluded_directories"]
            ),
            "skipped_symlinks": (
                discovery["skipped_symlinks"]
            ),
        },

        "scanner_results": executions,
        "scanner_errors": len(failed_scans),
        "total_findings": len(findings),

        "severity_summary": summary["severity"],
        "category_summary": summary["category"],

        "findings": findings,
    }
