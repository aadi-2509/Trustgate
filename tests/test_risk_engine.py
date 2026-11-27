import unittest

from trustgate.engine.risk import (
    score_finding,
    enrich_report,
)

from trustgate.integrations.intelligence import (
    extract_cves,
)


def sample_finding():

    return {
        "finding_id": "example-finding",
        "scanner": "pip-audit",
        "category": "dependency",
        "identifier": "CVE-2024-12345",
        "vulnerability_id": "CVE-2024-12345",
        "package": "example-package",
        "severity": "HIGH",
    }


def sample_intelligence():

    return {
        "cve": "CVE-2024-12345",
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
    }


class FakeIntelligenceClient:

    def collect(self, cves, nvd_limit=8):

        return {
            cve: sample_intelligence()
            for cve in cves
        }


class TestRiskEngine(unittest.TestCase):

    def test_complete_risk_calculation(self):

        risk = score_finding(
            sample_finding(),
            sample_intelligence(),
            asset_criticality="high",
            exposure="internet",
        )

        self.assertEqual(risk["score"], 79.0)
        self.assertEqual(risk["priority"], "P1")
        self.assertFalse(risk["provisional"])

    def test_known_exploitation_priority_floor(self):

        intelligence = sample_intelligence()

        intelligence["nvd"]["cvss_score"] = 1.0
        intelligence["epss"]["score"] = 0.01

        risk = score_finding(
            sample_finding(),
            intelligence,
            asset_criticality="low",
            exposure="internal",
        )

        self.assertGreaterEqual(risk["score"], 75)
        self.assertEqual(risk["priority"], "P1")

    def test_missing_intelligence_is_provisional(self):

        risk = score_finding(
            sample_finding(),
            {},
            asset_criticality="high",
            exposure="internal",
        )

        self.assertTrue(risk["provisional"])

        self.assertGreater(
            risk["upper_bound"],
            risk["score"],
        )

    def test_secret_risk_without_cve(self):

        finding = {
            "category": "secret",
            "severity": "HIGH",
        }

        risk = score_finding(
            finding,
            asset_criticality="high",
            exposure="internet",
        )

        self.assertEqual(risk["score"], 84)
        self.assertEqual(risk["priority"], "P1")
        self.assertFalse(risk["provisional"])

    def test_cve_alias_extraction(self):

        finding = {
            "vulnerability_id": "PYSEC-EXAMPLE",
            "aliases": [
                "GHSA-example",
                "CVE-2024-12345",
                "CVE-2024-12345",
            ],
        }

        self.assertEqual(
            extract_cves(finding),
            ["CVE-2024-12345"],
        )

    def test_enrichment_preserves_scan_decision(self):

        report = {
            "operation": "scan",
            "status": "blocked",
            "total_findings": 1,
            "scanner_errors": 0,
            "findings": [sample_finding()],
        }

        result = enrich_report(
            report,
            FakeIntelligenceClient(),
            asset_criticality="high",
            exposure="internet",
        )

        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["risk_summary"]["P1"], 1)

        self.assertEqual(
            result["findings"][0]["finding_id"],
            "example-finding",
        )

    def test_unknown_exposure_is_provisional(self):

        risk = score_finding(
            sample_finding(),
            sample_intelligence(),
            exposure="unknown",
        )

        self.assertTrue(risk["provisional"])

        self.assertIn(
            "Asset exposure unknown",
            risk["missing_information"],
        )


if __name__ == "__main__":
    unittest.main()
