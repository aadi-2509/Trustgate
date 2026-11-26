import unittest

from trustgate.scanners.iac_scanner import (
    parse_checkov_report,
)


def sample_report(failed=False):

    finding = {
        "check_id": "CKV_AWS_EXAMPLE",
        "resource": "aws_s3_bucket.demo",
        "file_path": "/main.tf",
        "file_line_range": [1, 5],
        "check_name": "Example security control",
        "severity": None,
    }

    return {
        "check_type": "terraform",
        "results": {
            "failed_checks": (
                [finding] if failed else []
            ),
            "skipped_checks": [],
            "parsing_errors": [],
        },
        "summary": {
            "passed": 0 if failed else 1,
            "failed": 1 if failed else 0,
            "skipped": 0,
            "parsing_errors": 0,
            "resource_count": 1,
        },
    }


class TestIaCScanner(unittest.TestCase):

    def test_successful_scan(self):

        result = parse_checkov_report(
            sample_report(),
            0,
        )

        self.assertEqual(result, [])

    def test_security_finding(self):

        result = parse_checkov_report(
            sample_report(failed=True),
            1,
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["category"], "iac")
        self.assertEqual(
            result[0]["severity"],
            "UNKNOWN",
        )

    def test_duplicate_findings(self):

        report = sample_report(failed=True)

        report["results"]["failed_checks"].append(
            report["results"]["failed_checks"][0]
        )

        report["summary"]["failed"] = 2

        result = parse_checkov_report(report, 1)

        self.assertEqual(len(result), 1)

    def test_empty_scan_rejected(self):

        report = sample_report()

        report["summary"]["resource_count"] = 0
        report["summary"]["passed"] = 0

        with self.assertRaises(RuntimeError):
            parse_checkov_report(report, 0)

    def test_parsing_error_rejected(self):

        report = sample_report()

        report["summary"]["parsing_errors"] = 1

        with self.assertRaises(RuntimeError):
            parse_checkov_report(report, 0)

    def test_skipped_checks_rejected(self):

        report = sample_report()

        report["summary"]["skipped"] = 1

        with self.assertRaises(RuntimeError):
            parse_checkov_report(report, 0)

    def test_conflicting_exit_status(self):

        with self.assertRaises(RuntimeError):

            parse_checkov_report(
                sample_report(failed=True),
                0,
            )


if __name__ == "__main__":
    unittest.main()
