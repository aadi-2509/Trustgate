import copy
import json
import unittest

from datetime import datetime, timezone, timedelta
from pathlib import Path

from trustgate.engine.policy import evaluate_policy


NOW = datetime(
    2026, 1, 15, 12, 0,
    tzinfo=timezone.utc,
)

FINDING = {
    "finding_id": "a" * 64,
    "identifier": "TEST-SAST-001",
    "rule_id": "TEST-SAST-001",
    "scanner": "semgrep",
    "category": "sast",
    "severity": "HIGH",
    "file": "app.py",
    "cves": [],
    "intelligence": [],
    "risk": {
        "score": 78,
        "upper_bound": 78,
        "provisional": False,
    },
}


def sample_policy():

    path = (
        Path(__file__).resolve().parents[1]
        / "policies"
        / "production.json"
    )

    return json.loads(
        path.read_text(encoding="utf-8")
    )


def sample_report(findings=None):

    findings = copy.deepcopy(findings or [])

    operations = {
        "dependency": "scan-dependencies",
        "secret": "scan-secrets",
        "sast": "scan-sast",
        "container": "scan-container",
        "iac": "scan-iac",
    }

    results = []

    for category, operation in operations.items():

        count = sum(
            item["category"] == category
            for item in findings
        )

        results.append({
            "operation": operation,
            "status": "blocked" if count else "passed",
            "total_findings": count,
        })

    return {
        "schema_version": "1.2",
        "platform": "TrustGate",
        "operation": "enrich",
        "source_operation": "scan",
        "target": "simulated-policy-test",
        "started_at": (
            NOW - timedelta(hours=1)
        ).isoformat(),
        "enriched_at": (
            NOW - timedelta(minutes=30)
        ).isoformat(),
        "status": "blocked" if findings else "passed",
        "scanner_errors": 0,
        "risk_context": {
            "asset_criticality": "high",
            "exposure": "internet",
        },
        "scanner_results": results,
        "total_findings": len(findings),
        "findings": findings,
    }


def sample_exception(expired=False):

    approved = NOW - timedelta(days=5)

    expires = (
        NOW - timedelta(days=1)
        if expired
        else NOW + timedelta(days=10)
    )

    return {
        "finding_id": FINDING["finding_id"],
        "approved_by": "simulated-security-reviewer",
        "ticket": "SEC-TEST-001",
        "justification": (
            "Synthetic exception for regression testing."
        ),
        "approved_at": approved.isoformat(),
        "expires_at": expires.isoformat(),
    }


def sample_cve_finding():

    finding = copy.deepcopy(FINDING)

    cve = "CVE-2024-12345"

    finding.update({
        "category": "dependency",
        "scanner": "pip-audit",
        "identifier": cve,
        "vulnerability_id": cve,
        "package": "example-package",
        "cves": [cve],
        "intelligence": [{
            "cve": cve,
            "nvd": {
                "status": "available",
                "cvss_score": 7.5,
            },
            "epss": {
                "status": "available",
                "score": 0.45,
            },
            "kev": {
                "status": "available",
                "listed": True,
            },
        }],
    })

    return finding


class TestPolicyEngine(unittest.TestCase):

    def test_clean_release_allowed(self):

        result = evaluate_policy(
            sample_report(),
            sample_policy(),
            NOW,
        )

        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["exit_code"], 0)

    def test_risk_threshold_blocks_release(self):

        result = evaluate_policy(
            sample_report([FINDING]),
            sample_policy(),
            NOW,
        )

        self.assertEqual(result["decision"], "block")
        self.assertEqual(result["exit_code"], 1)

    def test_low_risk_finding_allowed(self):

        finding = copy.deepcopy(FINDING)

        finding["risk"]["score"] = 40
        finding["risk"]["upper_bound"] = 40

        result = evaluate_policy(
            sample_report([finding]),
            sample_policy(),
            NOW,
        )

        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["allowed_findings"], 1)

    def test_valid_exception_allows_release(self):

        policy = sample_policy()
        policy["exceptions"] = [sample_exception()]

        result = evaluate_policy(
            sample_report([FINDING]),
            policy,
            NOW,
        )

        self.assertEqual(result["decision"], "allow")
        self.assertEqual(result["excepted_findings"], 1)

    def test_expired_exception_blocks_release(self):

        policy = sample_policy()

        policy["exceptions"] = [
            sample_exception(expired=True)
        ]

        result = evaluate_policy(
            sample_report([FINDING]),
            policy,
            NOW,
        )

        self.assertEqual(result["decision"], "block")

        self.assertEqual(
            result["exception_audit"][0]["state"],
            "expired",
        )

    def test_secret_cannot_be_waived(self):

        policy = sample_policy()
        policy["exceptions"] = [sample_exception()]

        finding = copy.deepcopy(FINDING)
        finding["category"] = "secret"
        finding["scanner"] = "gitleaks"

        result = evaluate_policy(
            sample_report([finding]),
            policy,
            NOW,
        )

        self.assertEqual(result["decision"], "block")

        self.assertIn(
            "secret_exposure",
            result["finding_decisions"][0]["reasons"],
        )

    def test_known_exploitation_cannot_be_waived(self):

        policy = sample_policy()
        policy["exceptions"] = [sample_exception()]

        result = evaluate_policy(
            sample_report([sample_cve_finding()]),
            policy,
            NOW,
        )

        self.assertEqual(result["decision"], "block")

        self.assertIn(
            "known_exploited",
            result["finding_decisions"][0]["reasons"],
        )

    def test_critical_vulnerability_blocks(self):

        finding = copy.deepcopy(FINDING)
        finding["severity"] = "CRITICAL"

        result = evaluate_policy(
            sample_report([finding]),
            sample_policy(),
            NOW,
        )

        self.assertIn(
            "critical_vulnerability",
            result["finding_decisions"][0]["reasons"],
        )

    def test_provisional_upper_bound_used(self):

        finding = copy.deepcopy(FINDING)

        finding["risk"] = {
            "score": 40,
            "upper_bound": 85,
            "provisional": True,
        }

        result = evaluate_policy(
            sample_report([finding]),
            sample_policy(),
            NOW,
        )

        self.assertEqual(result["decision"], "block")

        self.assertEqual(
            result["finding_decisions"][0]["evaluated_score"],
            85,
        )

    def test_incomplete_intelligence_blocks(self):

        finding = sample_cve_finding()

        finding["intelligence"][0]["kev"] = {
            "status": "available",
            "listed": False,
        }

        finding["intelligence"][0]["epss"] = {
            "status": "error",
        }

        finding["risk"] = {
            "score": 40,
            "upper_bound": 60,
            "provisional": True,
        }

        result = evaluate_policy(
            sample_report([finding]),
            sample_policy(),
            NOW,
        )

        self.assertIn(
            "incomplete_intelligence",
            result["finding_decisions"][0]["reasons"],
        )

    def test_missing_required_scan_rejected(self):

        report = sample_report()

        for item in report["scanner_results"]:

            if item["operation"] == "scan-container":
                item["status"] = "not_run"

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                report,
                sample_policy(),
                NOW,
            )

    def test_scanner_error_rejected(self):

        report = sample_report()
        report["scanner_errors"] = 1

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                report,
                sample_policy(),
                NOW,
            )

    def test_stale_report_rejected(self):

        report = sample_report()

        report["started_at"] = (
            NOW - timedelta(days=2)
        ).isoformat()

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                report,
                sample_policy(),
                NOW,
            )

    def test_context_mismatch_rejected(self):

        report = sample_report()

        report["risk_context"]["exposure"] = "internal"

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                report,
                sample_policy(),
                NOW,
            )

    def test_invalid_policy_rejected(self):

        policy = sample_policy()
        policy["block"]["minimum_risk_score"] = 150

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                sample_report(),
                policy,
                NOW,
            )

    def test_invalid_risk_score_rejected(self):

        finding = copy.deepcopy(FINDING)
        finding["risk"]["score"] = -10

        with self.assertRaises(RuntimeError):

            evaluate_policy(
                sample_report([finding]),
                sample_policy(),
                NOW,
            )


if __name__ == "__main__":
    unittest.main()
