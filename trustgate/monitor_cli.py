import argparse
import json
import shutil
import subprocess
import sys
import tempfile

from pathlib import Path

from trustgate.policy_cli import load_json

from trustgate.engine.monitor import (
    ingest_report,
    get_status,
    get_history,
)


def execute_stage(command, output):

    print(
        "[START]",
        command[1],
        file=sys.stderr,
    )

    with output.open("w", encoding="utf-8") as handle:

        result = subprocess.run(
            command,
            stdout=handle,
            timeout=1200,
        )

    report = load_json(output)

    if result.returncode not in (0, 1):

        raise RuntimeError(
            f"{command[1]} failed: "
            f"{report.get('error', result.returncode)}"
        )

    expected = (
        "passed" if result.returncode == 0
        else "blocked"
    )

    if report.get("status") != expected:
        raise RuntimeError(
            "Report status conflicts with command exit code"
        )

    if report.get("scanner_errors", 0):
        raise RuntimeError("Security scanner execution failed")

    return report


def run_monitor(args):

    executable = shutil.which("trustgate")

    if not executable:
        raise RuntimeError("TrustGate CLI not found")

    target = Path(args.target).resolve()

    if not target.is_dir():
        raise RuntimeError("Monitoring target must be a directory")

    db_path = Path(args.db).resolve()

    if target in db_path.parents:
        raise RuntimeError(
            "Monitoring database must be outside the scan target"
        )

    with tempfile.TemporaryDirectory(
        prefix="trustgate-monitor-"
    ) as workspace:

        root = Path(workspace)

        scan_path = root / "scan.json"
        risk_path = root / "risk.json"

        scan_command = [
            executable,
            "scan",
            "--target", str(target),
            "--format", "json",
        ]

        if args.image:

            scan_command.extend([
                "--image",
                str(Path(args.image).resolve()),
            ])

        execute_stage(
            scan_command,
            scan_path,
        )

        report = execute_stage(
            [
                executable,
                "enrich",
                "--target", str(scan_path),
                "--asset-criticality",
                args.asset_criticality,
                "--exposure",
                args.exposure,
                "--nvd-limit", str(args.nvd_limit),
                "--format", "json",
            ],
            risk_path,
        )

        return ingest_report(
            db_path,
            args.asset,
            report,
        )


def main(argv=None):

    parser = argparse.ArgumentParser(
        prog="trustgate monitor",
        description="Continuous vulnerability monitoring",
    )

    parser.add_argument(
        "--db",
        default="reports/monitoring/trustgate.db",
        help="SQLite monitoring database",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    run = commands.add_parser(
        "run",
        help="Execute and record a fresh assessment",
    )

    run.add_argument("--asset", required=True)
    run.add_argument("--target", required=True)
    run.add_argument("--image")

    run.add_argument(
        "--asset-criticality",
        choices=["low", "medium", "high"],
        default="medium",
    )

    run.add_argument(
        "--exposure",
        choices=["internal", "internet", "unknown"],
        default="internal",
    )

    run.add_argument(
        "--nvd-limit",
        type=int,
        default=8,
    )

    ingest = commands.add_parser(
        "ingest",
        help="Import an enriched security report",
    )

    ingest.add_argument("--asset", required=True)
    ingest.add_argument("--target", required=True)

    status = commands.add_parser(
        "status",
        help="Show active findings and SLA status",
    )

    status.add_argument("--asset")
    status.add_argument(
        "--summary",
        action="store_true",
    )

    history = commands.add_parser(
        "history",
        help="Show historical security assessments",
    )

    history.add_argument("--asset")

    args = parser.parse_args(argv)

    try:

        if args.command == "run":

            if not 0 <= args.nvd_limit <= 50:
                raise RuntimeError("Invalid NVD request limit")

            result = run_monitor(args)

        elif args.command == "ingest":

            result = ingest_report(
                args.db,
                args.asset,
                load_json(args.target),
            )

        elif args.command == "status":

            result = get_status(
                args.db,
                args.asset,
            )

            if args.summary:
                result.pop("active_findings", None)

        else:

            result = get_history(
                args.db,
                args.asset,
            )

        print(json.dumps(
            result,
            indent=2,
            allow_nan=False,
        ))

        return 0

    except Exception as error:

        print(
            f"[ERROR] Monitoring operation failed: {error}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    sys.exit(main())
