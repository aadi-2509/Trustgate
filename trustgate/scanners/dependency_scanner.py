import json
import subprocess
import sys
from pathlib import Path


def scan_dependencies(requirements_file):
    target = Path(requirements_file)

    if not target.is_file():
        raise RuntimeError(f"File not found: {target}")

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
        raise RuntimeError("Dependency scan timed out") from error

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Scanner execution failed: {result.stderr}"
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Scanner returned invalid JSON"
        ) from error

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected scanner response")

    dependencies = data.get("dependencies")

    if not isinstance(dependencies, list):
        raise RuntimeError("Missing dependency scan results")

    findings = []

    for dependency in dependencies:

        if "skip_reason" in dependency:
            raise RuntimeError(
                f"Package could not be scanned: "
                f"{dependency.get('name')}"
            )

        if "vulns" not in dependency:
            raise RuntimeError("Incomplete scan results")

        for vulnerability in dependency["vulns"]:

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

            findings.append(finding)

    if result.returncode == 1 and not findings:
        raise RuntimeError(
            "Scanner reported failure without findings"
        )

    return findings
