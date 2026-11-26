import json
import shutil
import subprocess
import tempfile
from pathlib import Path


RULES_PATH = (
    Path(__file__).resolve().parents[1]
    / "rules"
    / "python.yml"
)

SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}


def scan_sast(target_path):

    target = Path(target_path).resolve()

    if not target.exists():
        raise RuntimeError(
            f"Target not found: {target}"
        )

    if not target.is_file() and not target.is_dir():
        raise RuntimeError(
            "Target must be a file or directory"
        )

    executable = shutil.which("semgrep")

    if executable is None:
        raise RuntimeError(
            "Semgrep is not installed or available in PATH"
        )

    if not RULES_PATH.is_file():
        raise RuntimeError(
            "TrustGate SAST rules are missing"
        )

    command = [
        executable,
        "scan",
        "--config", str(RULES_PATH),
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--strict",
        "--error",
        str(target),
    ]

    try:
        with tempfile.TemporaryDirectory(
            prefix="trustgate-sast-"
        ) as temp_dir:

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=180,
                cwd=temp_dir,
            )

    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "SAST scan timed out"
        ) from error

    except OSError as error:
        raise RuntimeError(
            "Unable to execute Semgrep"
        ) from error

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Semgrep execution failed with "
            f"exit code {result.returncode}"
        )

    try:
        data = json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Semgrep returned invalid JSON"
        ) from error

    if not isinstance(data, dict):
        raise RuntimeError(
            "Unexpected Semgrep response"
        )

    errors = data.get("errors")

    if not isinstance(errors, list):
        raise RuntimeError(
            "Missing scanner error information"
        )

    if errors:
        raise RuntimeError(
            f"Semgrep reported {len(errors)} "
            "scan or parsing errors"
        )

    results = data.get("results")

    if not isinstance(results, list):
        raise RuntimeError(
            "Missing SAST scan results"
        )

    findings = []
    seen = set()

    for item in results:

        extra = item.get("extra", {})
        metadata = extra.get("metadata", {})
        start = item.get("start", {})
        end = item.get("end", {})

        severity = SEVERITY_MAP.get(
            extra.get("severity"),
            "UNKNOWN",
        )

        finding = {
            "scanner": "semgrep",
            "category": "sast",
            "rule_id": item["check_id"],
            "file": item["path"],
            "start_line": start["line"],
            "end_line": end["line"],
            "severity": severity,
            "cwe": metadata.get("cwe", "Unknown"),
            "confidence": metadata.get(
                "confidence", "UNKNOWN"
            ),
            "description": extra["message"],
            "remediation": extra["message"],
        }

        fingerprint = (
            finding["rule_id"],
            finding["file"],
            finding["start_line"],
            start.get("col", 0),
        )

        if fingerprint not in seen:
            seen.add(fingerprint)
            findings.append(finding)

    if result.returncode == 1 and not findings:
        raise RuntimeError(
            "Semgrep reported findings "
            "but returned an empty report"
        )

    if result.returncode == 0 and findings:
        raise RuntimeError(
            "Semgrep status conflicts with report"
        )

    return findings
