import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def scan_secrets(target_path):

    target = Path(target_path).resolve()

    if not target.is_dir():
        raise RuntimeError(
            f"Target directory not found: {target}"
        )

    executable = shutil.which("gitleaks")

    if executable is None:
        raise RuntimeError(
            "Gitleaks is not installed or available in PATH"
        )

    with tempfile.TemporaryDirectory(
        prefix="trustgate-secrets-"
    ) as temp_dir:

        temp_path = Path(temp_dir)
        report_path = temp_path / "findings.json"
        config_path = temp_path / "gitleaks.toml"
        ignore_path = temp_path / ".gitleaksignore"

        config_path.write_text(
            "title = \"TrustGate Secret Scanner\"\n"
            "[extend]\n"
            "useDefault = true\n",
            encoding="utf-8",
        )

        ignore_path.touch()

        command = [
            executable,
            "dir",
            str(target),
            "--config", str(config_path),
            "--gitleaks-ignore-path", str(ignore_path),
            "--ignore-gitleaks-allow",
            "--report-format", "json",
            "--report-path", str(report_path),
            "--redact=100",
            "--exit-code", "10",
            "--no-banner",
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                cwd=temp_dir,
            )

        except subprocess.TimeoutExpired as error:
            raise RuntimeError(
                "Secret scan timed out"
            ) from error

        except OSError as error:
            raise RuntimeError(
                "Unable to execute Gitleaks"
            ) from error

        if result.returncode not in (0, 10):
            raise RuntimeError(
                f"Gitleaks execution failed with "
                f"exit code {result.returncode}"
            )

        if not report_path.is_file():
            raise RuntimeError(
                "Gitleaks did not produce a report"
            )

        try:
            data = json.loads(
                report_path.read_text(encoding="utf-8")
            )

        except (OSError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "Unable to read Gitleaks report"
            ) from error

        if data is None and result.returncode == 0:
            data = []

        if not isinstance(data, list):
            raise RuntimeError(
                "Unexpected Gitleaks report format"
            )

        findings = []
        seen = set()

        for item in data:

            if not isinstance(item, dict):
                raise RuntimeError(
                    "Invalid secret finding"
                )

            required_fields = [
                "RuleID",
                "File",
                "StartLine",
            ]

            if not all(
                field in item for field in required_fields
            ):
                raise RuntimeError(
                    "Incomplete secret finding"
                )

            finding = {
                "scanner": "gitleaks",
                "category": "secret",
                "rule_id": item["RuleID"],
                "file": item["File"],
                "start_line": item["StartLine"],
                "end_line": item.get(
                    "EndLine", item["StartLine"]
                ),
                "severity": "HIGH",
                "description": (
                    "Potential hardcoded secret detected"
                ),
                "remediation": (
                    "If genuine, revoke and rotate the "
                    "credential. Remove it from source "
                    "code and use secure secret management."
                ),
            }

            fingerprint = (
                finding["rule_id"],
                finding["file"],
                finding["start_line"],
                item.get("StartColumn", 0),
            )

            if fingerprint not in seen:
                seen.add(fingerprint)
                findings.append(finding)

        if result.returncode == 10 and not findings:
            raise RuntimeError(
                "Secret scan reported findings "
                "but the report was empty"
            )

        if result.returncode == 0 and findings:
            raise RuntimeError(
                "Scanner status conflicts with report"
            )

        return findings
