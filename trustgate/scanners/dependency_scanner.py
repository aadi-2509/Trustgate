import json
import subprocess
import sys
from pathlib import Path


def scan_dependencies(requirements_file):

    target = Path(requirements_file).resolve()

    if not target.is_file():
        raise RuntimeError(
            f"Requirements file not found: {target}"
        )

    command = [
        sys.executable,
        "-m",
        "pip_audit",
        "-r",
        str(target),
        "--no-deps",
        "--disable-pip",
        "--format",
        "json",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
        )

    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "Dependency scan timed out"
        ) from error

    except OSError as error:
        raise RuntimeError(
            "Unable to execute dependency scanner"
        ) from error

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Scanner execution failed with "
            f"exit code {result.returncode}"
        )

    try:
        data = json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Scanner returned invalid JSON"
        ) from error

    if not isinstance(data, dict):
        raise RuntimeError(
            "Unexpected scanner response"
        )

    dependencies = data.get("dependencies")

    if not isinstance(dependencies, list):
        raise RuntimeError(
            "Missing dependency scan results"
        )

    unique_findings = {}

    for dependency in dependencies:

        if not isinstance(dependency, dict):
            raise RuntimeError(
                "Invalid dependency record"
            )

        if "skip_reason" in dependency:
            raise RuntimeError(
                f"Package could not be scanned: "
                f"{dependency.get('name', 'unknown')}"
            )

        vulnerabilities = dependency.get("vulns")

        if not isinstance(vulnerabilities, list):
            raise RuntimeError(
                "Incomplete vulnerability scan results"
            )

        for vulnerability in vulnerabilities:

            finding = {
                "scanner": "pip-audit",
                "category": "dependency",
                "package": dependency["name"],
                "installed_version": dependency["version"],
                "vulnerability_id": vulnerability["id"],
                "aliases": vulnerability.get("aliases", []),
                "fix_versions": vulnerability.get(
                    "fix_versions", []
                ),
                "description": vulnerability.get(
                    "description", ""
                ),
            }

            fingerprint = (
                finding["package"].lower(),
                finding["installed_version"],
                finding["vulnerability_id"],
            )

            if fingerprint not in unique_findings:
                unique_findings[fingerprint] = finding

    findings = list(unique_findings.values())

    if result.returncode == 1 and not findings:
        raise RuntimeError(
            "Scanner reported failure without findings"
        )

    return findings
