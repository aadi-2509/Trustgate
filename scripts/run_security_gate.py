import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


def run_stage(name, command, output):

    print(f"\n[START] {name}", flush=True)

    with output.open("w", encoding="utf-8") as handle:

        result = subprocess.run(
            command,
            stdout=handle,
            timeout=1200,
        )

    report = json.loads(
        output.read_text(encoding="utf-8")
    )

    if not isinstance(report, dict):
        raise RuntimeError(f"{name}: Invalid report")

    if result.returncode not in (0, 1):

        print("Scanner or execution error:", report.get("error"))

        for item in report.get("scanner_results", []):
            if item.get("status") == "error":
                print(
                    item.get("operation"),
                    item.get("error"),
                )

        raise RuntimeError(
            f"{name}: Exit code {result.returncode}"
        )

    expected = (
        "passed" if result.returncode == 0 else "blocked"
    )

    if report.get("status") != expected:
        raise RuntimeError(
            f"{name}: Report conflicts with exit code"
        )

    print(
        f"[COMPLETE] {name}: {expected.upper()}",
        flush=True,
    )

    print("Evidence:", output)

    return report


def main():

    parser = argparse.ArgumentParser(
        description="TrustGate automated release gate"
    )

    parser.add_argument("--target", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--image")
    parser.add_argument("--nvd-limit", type=int, default=8)

    args = parser.parse_args()

    executable = shutil.which("trustgate")

    if not executable:
        raise RuntimeError("TrustGate CLI is unavailable")

    target = Path(args.target).resolve()
    output = Path(args.output).resolve()
    policy_path = Path(args.policy).resolve()

    if not target.is_dir():
        raise RuntimeError("Invalid repository target")

    if output == target or target in output.parents:
        raise RuntimeError(
            "Reports must be stored outside the scan target"
        )

    output.mkdir(parents=True, exist_ok=True)

    policy = json.loads(
        policy_path.read_text(encoding="utf-8")
    )

    context = policy["required_context"]

    scan_path = output / "scan.json"
    risk_path = output / "risk.json"
    decision_path = output / "decision.json"

    for path in (scan_path, risk_path, decision_path):
        path.unlink(missing_ok=True)

    scan_command = [
        executable,
        "scan",
        "--target", str(target),
        "--format", "json",
    ]

    if args.image:
        scan_command.extend([
            "--image", str(Path(args.image).resolve()),
        ])

    run_stage(
        "Unified security scanning",
        scan_command,
        scan_path,
    )

    run_stage(
        "Vulnerability intelligence and risk scoring",
        [
            executable,
            "enrich",
            "--target", str(scan_path),
            "--asset-criticality",
            context["asset_criticality"],
            "--exposure",
            context["exposure"],
            "--nvd-limit",
            str(args.nvd_limit),
            "--format", "json",
        ],
        risk_path,
    )

    decision = run_stage(
        "Release policy evaluation",
        [
            executable,
            "evaluate",
            "--target", str(risk_path),
            "--policy", str(policy_path),
            "--format", "json",
        ],
        decision_path,
    )

    if decision.get("decision") not in ("allow", "block"):
        raise RuntimeError("Invalid release decision")

    expected_code = (
        0 if decision["decision"] == "allow" else 1
    )

    if decision.get("exit_code") != expected_code:
        raise RuntimeError("Inconsistent policy exit code")

    print("\n" + "=" * 65)
    print("TRUSTGATE RELEASE GATE")
    print("=" * 65)

    print("Policy:", decision["policy"])
    print("Decision:", decision["decision"].upper())
    print("Total findings:", decision["total_findings"])
    print("Blocking findings:", decision["blocked_findings"])
    print("Approved exceptions:", decision["excepted_findings"])
    print("Exit code:", expected_code)

    print("=" * 65)

    return expected_code


if __name__ == "__main__":

    try:
        sys.exit(main())

    except Exception as error:

        print(
            f"[DENIED] Security pipeline failed: {error}",
            file=sys.stderr,
        )

        sys.exit(2)
