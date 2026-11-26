import json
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


def scan_container(target_path):

    target = Path(target_path).resolve()

    if not target.is_file():
        raise RuntimeError(
            "Target must be an exported container image archive"
        )

    executable = shutil.which("trivy")

    if executable is None:
        raise RuntimeError(
            "Trivy is not installed or available in PATH"
        )

    try:

        with tempfile.TemporaryDirectory(
            prefix="trustgate-container-"
        ) as temp_dir:

            temp_path = Path(temp_dir)

            config_path = temp_path / "trivy.yaml"
            config_path.write_text(
                "{}\n",
                encoding="utf-8",
            )

            ignore_path = temp_path / ".trivyignore"
            ignore_path.touch()

            command = [
                executable,
                "image",
                "--input", str(target),
                "--config", str(config_path),
                "--ignorefile", str(ignore_path),
                "--scanners", "vuln",
                "--format", "json",
                "--exit-code", "0",
                "--timeout", "10m",
                "--no-progress",
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=720,
                cwd=temp_dir,
            )

    except subprocess.TimeoutExpired as error:

        raise RuntimeError(
            "Container scan timed out"
        ) from error

    except OSError as error:

        raise RuntimeError(
            "Unable to execute Trivy"
        ) from error

    if result.returncode != 0:

        raise RuntimeError(
            f"Trivy execution failed with "
            f"exit code {result.returncode}"
        )

    try:

        data = json.loads(result.stdout)

    except json.JSONDecodeError as error:

        raise RuntimeError(
            "Trivy returned invalid JSON"
        ) from error

    if not isinstance(data, dict):

        raise RuntimeError(
            "Unexpected Trivy response format"
        )

    results = data.get("Results")

    if not isinstance(results, list) or not results:

        raise RuntimeError(
            "Trivy did not return usable scan results"
        )

    findings = []
    seen = set()
    supported_targets = 0

    for scan_result in results:

        if not isinstance(scan_result, dict):

            raise RuntimeError(
                "Invalid container scan result"
            )

        target_class = scan_result.get("Class")

        if target_class not in ("os-pkgs", "lang-pkgs"):
            continue

        supported_targets += 1

        scan_target = scan_result.get(
            "Target", "unknown"
        )

        package_type = scan_result.get(
            "Type", "unknown"
        )

        vulnerabilities = (
            scan_result.get("Vulnerabilities") or []
        )

        if not isinstance(vulnerabilities, list):

            raise RuntimeError(
                "Invalid vulnerability records"
            )

        for vulnerability in vulnerabilities:

            if not isinstance(vulnerability, dict):

                raise RuntimeError(
                    "Invalid vulnerability finding"
                )

            vulnerability_id = vulnerability[
                "VulnerabilityID"
            ]

            package = vulnerability["PkgName"]

            installed_version = vulnerability[
                "InstalledVersion"
            ]

            severity = vulnerability.get(
                "Severity", "UNKNOWN"
            ).upper()

            if severity not in VALID_SEVERITIES:
                severity = "UNKNOWN"

            fixed_version = vulnerability.get(
                "FixedVersion", ""
            )

            finding = {
                "scanner": "trivy",
                "category": "container",
                "vulnerability_id": vulnerability_id,
                "package": package,
                "installed_version": installed_version,
                "fixed_version": fixed_version,
                "severity": severity,
                "severity_source": vulnerability.get(
                    "SeveritySource", "unknown"
                ),
                "target": scan_target,
                "package_type": package_type,
                "title": vulnerability.get(
                    "Title", ""
                ),
                "description": vulnerability.get(
                    "Description", ""
                ),
                "reference": vulnerability.get(
                    "PrimaryURL", ""
                ),
                "remediation": (
                    f"Review and upgrade to a supported "
                    f"fixed version: {fixed_version}"
                    if fixed_version else
                    "Review vendor guidance and consider "
                    "a supported replacement or mitigation."
                ),
            }

            fingerprint = (
                vulnerability_id,
                package.lower(),
                installed_version,
                scan_target,
                package_type,
            )

            if fingerprint not in seen:

                seen.add(fingerprint)
                findings.append(finding)

    if supported_targets == 0:

        raise RuntimeError(
            "No supported package targets were scanned"
        )

    priority = {
        "CRITICAL": 5,
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "UNKNOWN": 1,
    }

    findings.sort(
        key=lambda item: priority[item["severity"]],
        reverse=True,
    )

    return findings
