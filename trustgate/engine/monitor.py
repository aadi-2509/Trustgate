import hashlib
import json
import math
import sqlite3

from contextlib import contextmanager, closing
from datetime import datetime, timezone, timedelta
from pathlib import Path


SLA_DAYS = {
    "P1": 1,
    "P2": 7,
    "P3": 30,
    "P4": 90,
}

CATEGORY_OPERATIONS = {
    "dependency": "scan-dependencies",
    "secret": "scan-secrets",
    "sast": "scan-sast",
    "container": "scan-container",
    "iac": "scan-iac",
}

OPERATIONS = set(CATEGORY_OPERATIONS.values())


SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset TEXT PRIMARY KEY,
    target TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset TEXT NOT NULL REFERENCES assets(asset),
    observed_at TEXT NOT NULL,
    coverage TEXT NOT NULL,
    total_findings INTEGER NOT NULL,
    new_findings INTEGER NOT NULL,
    resolved_findings INTEGER NOT NULL,
    reopened_findings INTEGER NOT NULL,
    active_findings INTEGER NOT NULL,
    unconfirmed_absences INTEGER NOT NULL,
    UNIQUE(asset, observed_at)
);

CREATE TABLE IF NOT EXISTS findings (
    asset TEXT NOT NULL REFERENCES assets(asset),
    finding_id TEXT NOT NULL,
    identifier TEXT,
    category TEXT NOT NULL,
    priority TEXT NOT NULL,
    score REAL NOT NULL,
    provisional INTEGER NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('new', 'open', 'resolved', 'reopened')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    due_at TEXT NOT NULL,
    occurrences INTEGER NOT NULL,
    reopen_count INTEGER NOT NULL DEFAULT 0,
    coverage TEXT NOT NULL,
    observation TEXT NOT NULL DEFAULT 'detected',
    PRIMARY KEY(asset, finding_id)
);

CREATE INDEX IF NOT EXISTS idx_findings_status
ON findings(asset, status, priority);

CREATE INDEX IF NOT EXISTS idx_findings_deadline
ON findings(asset, due_at);

CREATE INDEX IF NOT EXISTS idx_scans_history
ON scans(asset, observed_at);
"""


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):

    if not isinstance(value, str):
        raise RuntimeError("Missing report timestamp")

    result = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if result.tzinfo is None:
        raise RuntimeError("Timestamp requires a timezone")

    return result.astimezone(timezone.utc)


def canonical_time(value):

    return value.astimezone(
        timezone.utc
    ).isoformat(timespec="microseconds")


def priority(score):

    if score >= 75:
        return "P1"

    if score >= 55:
        return "P2"

    if score >= 30:
        return "P3"

    return "P4"


def valid_score(value):

    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and 0 <= value <= 100
    )


@contextmanager
def database(path):

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    with closing(sqlite3.connect(
        path, timeout=30
    )) as connection:

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.executescript(SCHEMA)

        with connection:

            yield connection


def validate_report(report):

    if not isinstance(report, dict):
        raise RuntimeError("Invalid monitoring report")

    if (
        report.get("operation") != "enrich"
        or report.get("source_operation") != "scan"
        or report.get("schema_version") != "1.2"
    ):
        raise RuntimeError(
            "Expected an enriched unified scan report"
        )

    if (
        report.get("status") not in ("passed", "blocked")
        or type(report.get("scanner_errors")) is not int
        or report["scanner_errors"] != 0
    ):
        raise RuntimeError(
            "Incomplete scans cannot update vulnerability state"
        )

    observed = timestamp(report.get("started_at"))
    enriched = timestamp(report.get("enriched_at"))

    if not observed <= enriched <= utc_now() + timedelta(minutes=5):
        raise RuntimeError("Invalid report timestamp sequence")

    target = report.get("target")

    if not isinstance(target, str) or not target.strip():
        raise RuntimeError("Missing scan target")

    target = str(Path(target).resolve())

    executions = report.get("scanner_results")

    if not isinstance(executions, list):
        raise RuntimeError("Missing scanner execution records")

    coverage = []
    represented = set()
    blocked = set()
    executed = set()

    for item in executions:

        operation = item.get("operation")
        status = item.get("status")
        count = item.get("total_findings")

        if operation not in OPERATIONS:
            raise RuntimeError("Unknown scanner operation")

        if status not in (
            "passed",
            "blocked",
            "not_applicable",
            "not_run",
        ):
            raise RuntimeError("Invalid scanner execution state")

        if type(count) is not int or count < 0:
            raise RuntimeError("Invalid scanner finding count")

        if (status == "blocked") != (count > 0):
            raise RuntimeError(
                "Scanner status conflicts with finding count"
            )

        represented.add(operation)

        if status == "blocked":
            blocked.add(operation)

        if status in ("passed", "blocked"):
            executed.add(operation)
            coverage_state = "executed"
        else:
            coverage_state = status

        coverage.append({
            "operation": operation,
            "target": str(item.get("target") or ""),
            "state": coverage_state,
        })

    if represented != OPERATIONS or not executed:
        raise RuntimeError("Incomplete scanner coverage records")

    coverage.sort(
        key=lambda item: json.dumps(item, sort_keys=True)
    )

    coverage_id = hashlib.sha256(
        json.dumps(
            coverage,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()

    findings = report.get("findings")

    if (
        not isinstance(findings, list)
        or report.get("total_findings") != len(findings)
    ):
        raise RuntimeError("Inconsistent finding count")

    expected = "blocked" if findings else "passed"

    if report["status"] != expected:
        raise RuntimeError("Scan status conflicts with findings")

    identities = set()
    categories = set()

    for finding in findings:

        if not isinstance(finding, dict):
            raise RuntimeError("Invalid finding record")

        identity = finding.get("finding_id")

        if (
            not isinstance(identity, str)
            or not identity
            or identity in identities
        ):
            raise RuntimeError(
                "Missing or duplicate finding fingerprint"
            )

        identities.add(identity)

        category = finding.get("category")
        operation = CATEGORY_OPERATIONS.get(category)

        if operation not in blocked:
            raise RuntimeError(
                "Finding conflicts with scanner coverage"
            )

        categories.add(operation)

        risk = finding.get("risk")

        if not isinstance(risk, dict):
            raise RuntimeError("Missing risk assessment")

        score = risk.get("score")
        upper = risk.get("upper_bound")

        if (
            not valid_score(score)
            or not valid_score(upper)
            or upper < score
            or type(risk.get("provisional")) is not bool
        ):
            raise RuntimeError("Invalid risk assessment")

        if not risk["provisional"] and score != upper:
            raise RuntimeError("Invalid non-provisional risk range")

    if blocked != categories:
        raise RuntimeError("Blocked scanner findings are missing")

    return target, observed, coverage_id


def ingest_report(db_path, asset, report):

    if not isinstance(asset, str) or not asset.strip():
        raise RuntimeError("Asset name is required")

    target, observed, coverage = validate_report(report)

    observed_text = canonical_time(observed)

    counters = {
        "new": 0,
        "open": 0,
        "resolved": 0,
        "reopened": 0,
        "unconfirmed_absences": 0,
    }

    seen = set()

    with database(db_path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        existing_asset = connection.execute(
            "SELECT target FROM assets WHERE asset = ?",
            (asset,),
        ).fetchone()

        if existing_asset is None:

            connection.execute(
                "INSERT INTO assets(asset, target) VALUES (?, ?)",
                (asset, target),
            )

        elif existing_asset["target"] != target:

            raise RuntimeError(
                "Asset name is registered to a different target"
            )

        latest = connection.execute(
            """
            SELECT MAX(observed_at) AS latest
            FROM scans WHERE asset = ?
            """,
            (asset,),
        ).fetchone()["latest"]

        if latest and observed_text <= latest:
            raise RuntimeError(
                "Duplicate or out-of-order scan rejected"
            )

        existing = {
            row["finding_id"]: row
            for row in connection.execute(
                "SELECT * FROM findings WHERE asset = ?",
                (asset,),
            )
        }

        for finding in report["findings"]:

            identity = finding["finding_id"]
            seen.add(identity)

            risk = finding["risk"]

            score = (
                risk["upper_bound"]
                if risk["provisional"]
                else risk["score"]
            )

            level = priority(score)

            proposed_due = canonical_time(
                observed + timedelta(
                    days=SLA_DAYS[level]
                )
            )

            identifier = str(
                finding.get("identifier")
                or finding.get("vulnerability_id")
                or finding.get("rule_id")
                or "unknown"
            )

            previous = existing.get(identity)

            if previous is None:

                counters["new"] += 1

                connection.execute(
                    """
                    INSERT INTO findings (
                        asset, finding_id, identifier,
                        category, priority, score,
                        provisional, status,
                        first_seen, last_seen,
                        due_at, occurrences, coverage
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'new',
                            ?, ?, ?, 1, ?)
                    """,
                    (
                        asset,
                        identity,
                        identifier,
                        finding["category"],
                        level,
                        score,
                        int(risk["provisional"]),
                        observed_text,
                        observed_text,
                        proposed_due,
                        coverage,
                    ),
                )

            else:

                if previous["category"] != finding["category"]:
                    raise RuntimeError(
                        "Finding identity changed security category"
                    )

                if previous["status"] == "resolved":

                    status = "reopened"
                    due = proposed_due
                    reopened = 1

                else:

                    status = "open"
                    due = min(
                        previous["due_at"],
                        proposed_due,
                    )
                    reopened = 0

                counters[status] += 1

                connection.execute(
                    """
                    UPDATE findings
                    SET identifier = ?,
                        priority = ?,
                        score = ?,
                        provisional = ?,
                        status = ?,
                        last_seen = ?,
                        resolved_at = NULL,
                        due_at = ?,
                        occurrences = occurrences + 1,
                        reopen_count = reopen_count + ?,
                        coverage = ?,
                        observation = 'detected'
                    WHERE asset = ? AND finding_id = ?
                    """,
                    (
                        identifier,
                        level,
                        score,
                        int(risk["provisional"]),
                        status,
                        observed_text,
                        due,
                        reopened,
                        coverage,
                        asset,
                        identity,
                    ),
                )

        for identity, previous in existing.items():

            if identity in seen:
                continue

            if previous["status"] == "resolved":
                continue

            if previous["coverage"] != coverage:

                counters["unconfirmed_absences"] += 1

                connection.execute(
                    """
                    UPDATE findings
                    SET observation = 'coverage_changed'
                    WHERE asset = ? AND finding_id = ?
                    """,
                    (asset, identity),
                )

                continue

            counters["resolved"] += 1

            connection.execute(
                """
                UPDATE findings
                SET status = 'resolved',
                    resolved_at = ?,
                    observation = 'not_detected'
                WHERE asset = ? AND finding_id = ?
                """,
                (observed_text, asset, identity),
            )

        active = connection.execute(
            """
            SELECT COUNT(*) FROM findings
            WHERE asset = ? AND status != 'resolved'
            """,
            (asset,),
        ).fetchone()[0]

        connection.execute(
            """
            INSERT INTO scans (
                asset, observed_at, coverage,
                total_findings, new_findings,
                resolved_findings, reopened_findings,
                active_findings, unconfirmed_absences
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                asset,
                observed_text,
                coverage,
                len(seen),
                counters["new"],
                counters["resolved"],
                counters["reopened"],
                active,
                counters["unconfirmed_absences"],
            ),
        )

    return {
        "asset": asset,
        "observed_at": observed_text,
        "detected": len(seen),
        "active": active,
        **counters,
    }


def get_status(db_path, asset=None):

    now = canonical_time(utc_now())

    condition = "WHERE asset = ?" if asset else ""
    parameters = (asset,) if asset else ()

    with database(db_path) as connection:

        rows = [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT * FROM findings
                {condition}
                ORDER BY priority, due_at
                """,
                parameters,
            )
        ]

    active = [
        item for item in rows
        if item["status"] != "resolved"
    ]

    for item in active:

        item["overdue"] = item["due_at"] <= now

    return {
        "asset": asset or "all",
        "total_tracked": len(rows),
        "active": len(active),
        "resolved": len(rows) - len(active),
        "overdue": sum(
            item["overdue"] for item in active
        ),
        "unconfirmed_absences": sum(
            item["observation"] == "coverage_changed"
            for item in active
        ),
        "priorities": {
            level: sum(
                item["priority"] == level
                for item in active
            )
            for level in SLA_DAYS
        },
        "active_findings": active,
    }


def get_history(db_path, asset=None):

    condition = "WHERE asset = ?" if asset else ""
    parameters = (asset,) if asset else ()

    with database(db_path) as connection:

        return [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT * FROM scans
                {condition}
                ORDER BY observed_at, id
                """,
                parameters,
            )
        ]
