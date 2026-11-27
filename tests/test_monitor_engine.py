import copy
import tempfile
import unittest

from datetime import datetime, timezone, timedelta
from pathlib import Path

from trustgate.engine.monitor import (
    ingest_report,
    get_status,
    get_history,
)


NOW = datetime(
    2026, 1, 1,
    tzinfo=timezone.utc,
)

FINDING = {
    "finding_id": "a" * 64,
    "identifier": "TEST-VULNERABILITY-001",
    "category": "dependency",
    "risk": {
        "score": 80,
        "upper_bound": 80,
        "provisional": False,
    },
}


def sample_report(findings, day=0):

    observed = NOW + timedelta(days=day)

    findings = copy.deepcopy(findings)

    return {
        "schema_version": "1.2",
        "operation": "enrich",
        "source_operation": "scan",
        "target": "monitoring-test-application",
        "started_at": observed.isoformat(),
        "enriched_at": (
            observed + timedelta(minutes=5)
        ).isoformat(),
        "status": "blocked" if findings else "passed",
        "scanner_errors": 0,
        "total_findings": len(findings),
        "findings": findings,
        "scanner_results": [
            {
                "operation": "scan-dependencies",
                "status": "blocked" if findings else "passed",
                "total_findings": len(findings),
                "target": "requirements.txt",
            },
            {
                "operation": "scan-secrets",
                "status": "passed",
                "total_findings": 0,
                "target": ".",
            },
            {
                "operation": "scan-sast",
                "status": "passed",
                "total_findings": 0,
                "target": ".",
            },
            {
                "operation": "scan-iac",
                "status": "not_applicable",
                "total_findings": 0,
            },
            {
                "operation": "scan-container",
                "status": "not_run",
                "total_findings": 0,
            },
        ],
    }


class TestMonitorEngine(unittest.TestCase):

    def setUp(self):

        self.workspace = tempfile.TemporaryDirectory()

        self.addCleanup(self.workspace.cleanup)

        self.db = (
            Path(self.workspace.name) / "test.db"
        )

        self.asset = "test-application"

    def ingest(self, findings, day=0):

        return ingest_report(
            self.db,
            self.asset,
            sample_report(findings, day),
        )

    def test_new_finding_recorded(self):

        result = self.ingest([FINDING])

        self.assertEqual(result["new"], 1)
        self.assertEqual(result["active"], 1)

    def test_existing_finding_remains_open(self):

        self.ingest([FINDING])

        result = self.ingest([FINDING], day=1)

        self.assertEqual(result["open"], 1)
        self.assertEqual(result["new"], 0)

        status = get_status(self.db, self.asset)

        self.assertEqual(status["active"], 1)

        finding = status["active_findings"][0]

        self.assertEqual(finding["occurrences"], 2)
        self.assertEqual(finding["status"], "open")

    def test_missing_finding_resolved(self):

        self.ingest([FINDING])

        result = self.ingest([], day=1)

        self.assertEqual(result["resolved"], 1)
        self.assertEqual(result["active"], 0)

        status = get_status(self.db, self.asset)

        self.assertEqual(status["resolved"], 1)

    def test_resolved_finding_reopened(self):

        self.ingest([FINDING])
        self.ingest([], day=1)

        result = self.ingest([FINDING], day=2)

        self.assertEqual(result["reopened"], 1)

        status = get_status(self.db, self.asset)

        finding = status["active_findings"][0]

        self.assertEqual(finding["reopen_count"], 1)
        self.assertEqual(finding["status"], "reopened")

        self.assertEqual(
            finding["first_seen"],
            NOW.isoformat(timespec="microseconds"),
        )

    def test_failed_scan_preserves_existing_findings(self):

        self.ingest([FINDING])

        report = sample_report([], day=1)
        report["scanner_errors"] = 1

        with self.assertRaises(RuntimeError):

            ingest_report(
                self.db,
                self.asset,
                report,
            )

        status = get_status(self.db, self.asset)

        self.assertEqual(status["active"], 1)

    def test_changed_coverage_does_not_resolve(self):

        self.ingest([FINDING])

        report = sample_report([], day=1)

        report["scanner_results"][0]["status"] = (
            "not_applicable"
        )

        result = ingest_report(
            self.db,
            self.asset,
            report,
        )

        self.assertEqual(result["resolved"], 0)
        self.assertEqual(result["active"], 1)

        self.assertEqual(
            result["unconfirmed_absences"], 1
        )

    def test_duplicate_scan_rejected(self):

        self.ingest([FINDING])

        with self.assertRaises(RuntimeError):

            self.ingest([FINDING])

        history = get_history(
            self.db,
            self.asset,
        )

        self.assertEqual(len(history), 1)

    def test_risk_escalation_shortens_deadline(self):

        finding = copy.deepcopy(FINDING)

        finding["risk"]["score"] = 40
        finding["risk"]["upper_bound"] = 40

        self.ingest([finding])

        previous = get_status(
            self.db,
            self.asset,
        )["active_findings"][0]["due_at"]

        self.ingest([FINDING], day=1)

        current = get_status(
            self.db,
            self.asset,
        )["active_findings"][0]["due_at"]

        self.assertLess(current, previous)


if __name__ == "__main__":
    unittest.main()
