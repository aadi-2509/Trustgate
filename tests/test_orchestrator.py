import tempfile
import unittest

from pathlib import Path

from trustgate.engine.orchestrator import (
    scan_repository,
)


def no_findings(target):
    return []


def vulnerable_dependency(target):

    return [{
        "scanner": "pip-audit",
        "category": "dependency",
        "package": "example-package",
        "installed_version": "1.0.0",
        "vulnerability_id": "TEST-ADVISORY-001",
        "fix_versions": ["1.0.1"],
    }]


def scanner_failure(target):

    raise RuntimeError(
        "Simulated scanner execution failure"
    )


class TestOrchestrator(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        (self.root / "requirements.txt").write_text(
            "example-package==1.0.0\n"
        )

        (self.root / "app.py").write_text(
            "print('hello')\n"
        )

        self.scanners = {
            "scan-dependencies": no_findings,
            "scan-secrets": no_findings,
            "scan-sast": no_findings,
            "scan-iac": no_findings,
            "scan-container": no_findings,
        }

    def test_clean_repository_passes(self):

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["total_findings"], 0)

    def test_vulnerability_blocks_release(self):

        self.scanners[
            "scan-dependencies"
        ] = vulnerable_dependency

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(report["status"], "blocked")
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(report["total_findings"], 1)

    def test_scanner_failure_preserves_findings(self):

        self.scanners[
            "scan-dependencies"
        ] = vulnerable_dependency

        self.scanners[
            "scan-secrets"
        ] = scanner_failure

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(report["status"], "error")
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["scanner_errors"], 1)
        self.assertEqual(report["total_findings"], 1)

    def test_finding_id_is_repeatable(self):

        self.scanners[
            "scan-dependencies"
        ] = vulnerable_dependency

        first = scan_repository(
            self.root,
            self.scanners,
        )

        second = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(
            first["findings"][0]["finding_id"],
            second["findings"][0]["finding_id"],
        )

    def test_distinct_manifests_preserved(self):

        (self.root / "requirements-dev.txt").write_text(
            "example-package==1.0.0\n"
        )

        self.scanners[
            "scan-dependencies"
        ] = vulnerable_dependency

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(
            report["total_findings"],
            2,
        )

        ids = {
            item["finding_id"]
            for item in report["findings"]
        }

        self.assertEqual(len(ids), 2)

    def test_container_not_run_without_image(self):

        report = scan_repository(
            self.root,
            self.scanners,
        )

        result = next(
            item
            for item in report["scanner_results"]
            if item["operation"] == "scan-container"
        )

        self.assertEqual(
            result["status"],
            "not_run",
        )

    def test_virtual_environment_excluded(self):

        environment = self.root / ".venv"
        environment.mkdir()

        (environment / "ignored.py").write_text(
            "print('ignored')\n"
        )

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(
            report["discovery"]["python_files"],
            1,
        )

        self.assertIn(
            ".venv",
            report["discovery"]["excluded_directories"],
        )

    def test_unsupported_manifest_rejected(self):

        (self.root / "requirements.txt").write_text(
            "example-package>=1.0.0\n"
        )

        report = scan_repository(
            self.root,
            self.scanners,
        )

        self.assertEqual(report["status"], "error")
        self.assertEqual(report["exit_code"], 2)

    def test_empty_repository_rejected(self):

        empty = self.root / "empty"
        empty.mkdir()

        with self.assertRaises(RuntimeError):

            scan_repository(
                empty,
                self.scanners,
            )


if __name__ == "__main__":
    unittest.main()
