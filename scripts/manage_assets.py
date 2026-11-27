import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from trustgate.engine.monitor import (
    get_status,
    get_history,
)


ROOT = Path(__file__).resolve().parents[1]

DATABASE = ROOT / "reports/monitoring/trustgate.db"

REGISTRY = ROOT / "config/assets.json"

REPORT = ROOT / "reports/portfolio/assessment.json"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_assets():

    configuration = json.loads(
        REGISTRY.read_text(encoding="utf-8")
    )

    if not isinstance(configuration, dict):
        raise ValueError("Invalid asset registry")

    entries = configuration.get("assets")

    if not isinstance(entries, list):
        raise ValueError("Registry requires an asset list")

    names = set()
    assets = []

    for entry in entries:

        if not isinstance(entry, dict):
            raise ValueError("Invalid asset configuration")

        name = entry.get("name")

        if not isinstance(name, str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}",
            name,
        ):
            raise ValueError("Invalid asset name")

        if name in names:
            raise ValueError(f"Duplicate asset: {name}")

        names.add(name)

        if type(entry.get("enabled")) is not bool:
            raise ValueError(f"Invalid enabled state: {name}")

        if entry.get("criticality") not in (
            "low", "medium", "high"
        ):
            raise ValueError(f"Invalid criticality: {name}")

        if entry.get("exposure") not in (
            "internal", "internet", "unknown"
        ):
            raise ValueError(f"Invalid exposure: {name}")

        for field in ("target", "owner"):

            if not isinstance(entry.get(field), str):
                raise ValueError(f"Missing {field}: {name}")

            if not entry[field].strip():
                raise ValueError(f"Empty {field}: {name}")

        if not entry["enabled"]:
            continue

        target = (ROOT / entry["target"]).resolve()

        if not target.is_dir():
            raise ValueError(f"Target not found: {target}")

        if target in DATABASE.resolve().parents:
            raise ValueError(
                "Monitoring database cannot be inside a target"
            )

        if target in REPORT.resolve().parents:
            raise ValueError(
                "Portfolio report cannot be inside a target"
            )

        assets.append({
            **entry,
            "target": str(target),
        })

    return configuration.get(
        "organization", "TrustGate"
    ), assets


def scan_asset(asset):

    command = [
        sys.executable,
        "-m",
        "trustgate.entrypoint",
        "monitor",
        "--db", str(DATABASE),
        "run",
        "--asset", asset["name"],
        "--target", asset["target"],
        "--asset-criticality", asset["criticality"],
        "--exposure", asset["exposure"],
        "--nvd-limit", "8",
    ]

    print(
        f"[START] Scanning {asset['name']}",
        flush=True,
    )

    try:

        result = subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=2500,
        )

        if result.returncode != 0:

            print(
                result.stderr[-2000:],
                file=sys.stderr,
            )

            raise RuntimeError(
                f"Monitoring exited with {result.returncode}"
            )

        data = json.loads(result.stdout)

        if (
            not isinstance(data, dict)
            or data.get("asset") != asset["name"]
        ):
            raise RuntimeError("Unexpected monitoring response")

        print(
            f"[COMPLETE] {asset['name']}: "
            f"{data['active']} active findings"
        )

        return {
            "asset": asset["name"],
            "assessment_status": "completed",
            "result": data,
        }

    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        subprocess.TimeoutExpired,
    ) as error:

        print(f"[FAILED] {asset['name']}: {error}")

        return {
            "asset": asset["name"],
            "assessment_status": "failed",
            "error": type(error).__name__,
        }


def portfolio_status(organization, assets):

    rows = []

    for asset in assets:

        if DATABASE.is_file():

            status = get_status(
                DATABASE, asset["name"]
            )

            history = get_history(
                DATABASE, asset["name"]
            )

        else:

            status = {}
            history = []

        rows.append({
            "name": asset["name"],
            "owner": asset["owner"],
            "criticality": asset["criticality"],
            "exposure": asset["exposure"],
            "active": status.get("active", 0),
            "resolved": status.get("resolved", 0),
            "overdue": status.get("overdue", 0),
            "priorities": status.get(
                "priorities",
                {"P1": 0, "P2": 0, "P3": 0, "P4": 0},
            ),
            "scan_count": len(history),
            "last_scan": (
                history[-1]["observed_at"]
                if history else None
            ),
            "data_status": (
                "recorded" if history else "not_assessed"
            ),
        })

    return {
        "organization": organization,
        "generated_at": utc_now(),
        "registered_assets": len(rows),
        "assessed_assets": sum(
            row["scan_count"] > 0 for row in rows
        ),
        "active_findings": sum(
            row["active"] for row in rows
        ),
        "resolved_findings": sum(
            row["resolved"] for row in rows
        ),
        "overdue_findings": sum(
            row["overdue"] for row in rows
        ),
        "priorities": {
            priority: sum(
                row["priorities"].get(priority, 0)
                for row in rows
            )
            for priority in ("P1", "P2", "P3", "P4")
        },
        "assets": rows,
    }


def save_report(report):

    REPORT.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    temporary = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            dir=REPORT.parent,
            encoding="utf-8",
            delete=False,
        ) as handle:

            temporary = Path(handle.name)

            json.dump(report, handle, indent=2)

            handle.write("\n")

        os.replace(temporary, REPORT)

    finally:

        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():

    parser = argparse.ArgumentParser(
        description="TrustGate centralized asset management"
    )

    parser.add_argument(
        "operation",
        choices=["scan", "status"],
    )

    parser.add_argument(
        "--asset",
        help="Assess or view a single registered asset",
    )

    args = parser.parse_args()

    organization, assets = load_assets()

    if args.asset:

        assets = [
            asset for asset in assets
            if asset["name"] == args.asset
        ]

    if not assets:
        raise ValueError("No matching enabled assets")

    results = []

    if args.operation == "scan":

        REPORT.unlink(missing_ok=True)

        for asset in assets:
            results.append(scan_asset(asset))

    summary = portfolio_status(
        organization, assets
    )

    if args.operation == "status":

        print(json.dumps(summary, indent=2))

        return 0

    failed = sum(
        item["assessment_status"] == "failed"
        for item in results
    )

    report = {
        "operation": "portfolio-assessment",
        "status": "incomplete" if failed else "completed",
        "successful_assessments": len(results) - failed,
        "failed_assessments": failed,
        "assessments": results,
        "summary": summary,
    }

    save_report(report)

    print(json.dumps(report, indent=2))

    return 2 if failed else 0


if __name__ == "__main__":

    os.umask(0o077)

    try:
        sys.exit(main())

    except Exception as error:
        raise SystemExit(f"[ERROR] {error}")
