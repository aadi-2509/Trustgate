import copy
import tempfile
import unittest

from pathlib import Path

from trustgate.engine.remediation import (
    parse_manifest,
    choose_candidate,
    create_plan,
    apply_plan,
    compare_findings,
    RemediationBlocked,
)


PACKAGE = "example-package"
CURRENT = "2.0.0"


def advisory(identifier, fixes, version=CURRENT):

    return {
        "package": PACKAGE,
        "installed_version": version,
        "vulnerability_id": identifier,
        "fix_versions": fixes,
    }


def sample_scanner(target):

    packages = parse_manifest(
        Path(target).read_text()
    )

    version = packages[PACKAGE]["version"]

    if version == CURRENT:

        return [
            advisory("TEST-001", ["2.1.0"]),
            advisory("TEST-002", ["2.2.0"]),
        ]

    if version == "2.1.0":

        return [
            advisory(
                "TEST-002",
                ["2.2.0"],
                version="2.1.0",
            )
        ]

    return []


class TestRemediationEngine(unittest.TestCase):

    def setUp(self):

        self.workspace = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.workspace.cleanup
        )

        self.target = (
            Path(self.workspace.name)
            / "requirements.txt"
        )

        self.original = (
            "# Remediation fixture\n"
            "example-package==2.0.0\n"
        )

        self.target.write_text(
            self.original
        )

    def test_ready_plan_preserves_original(self):

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        self.assertEqual(
            plan["status"], "ready"
        )

        self.assertEqual(
            plan["changes"][0]["to_version"],
            "2.2.0",
        )

        self.assertEqual(
            self.target.read_text(),
            self.original,
        )

    def test_multiple_advisories(self):

        candidate = choose_candidate(
            CURRENT,
            [
                advisory("TEST-001", ["2.1.0"]),
                advisory("TEST-002", ["2.2.0"]),
            ],
        )

        self.assertEqual(candidate, "2.2.0")

    def test_major_upgrade_blocked(self):

        candidate = choose_candidate(
            CURRENT,
            [
                advisory("TEST-001", ["3.0.0"])
            ],
        )

        self.assertIsNone(candidate)

    def test_major_upgrade_explicitly_allowed(self):

        candidate = choose_candidate(
            CURRENT,
            [
                advisory("TEST-001", ["3.0.0"])
            ],
            allow_major=True,
        )

        self.assertEqual(candidate, "3.0.0")

    def test_prerelease_and_downgrade_rejected(self):

        candidate = choose_candidate(
            CURRENT,
            [
                advisory(
                    "TEST-001",
                    ["1.9.0", "2.1.0rc1"],
                )
            ],
        )

        self.assertIsNone(candidate)

    def test_missing_fixed_version_blocks_plan(self):

        def scanner(target):

            return [
                advisory("TEST-001", [])
            ]

        plan = create_plan(
            self.target,
            scanner=scanner,
        )

        self.assertEqual(plan["status"], "blocked")

        self.assertEqual(
            len(plan["manual_remediation"]), 1
        )

    def test_unsupported_manifest_rejected(self):

        with self.assertRaises(RuntimeError):

            parse_manifest(
                "example-package>=2.0.0\n"
            )

    def test_duplicate_dependencies_rejected(self):

        with self.assertRaises(RuntimeError):

            parse_manifest(
                "example-package==2.0.0\n"
                "example_package==2.1.0\n"
            )

    def test_valid_plan_applied(self):

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        result = apply_plan(
            self.target,
            plan,
            scanner=sample_scanner,
        )

        self.assertEqual(
            result["status"], "applied"
        )

        self.assertEqual(
            self.target.read_text(),
            "# Remediation fixture\n"
            "example-package==2.2.0\n",
        )

    def test_stale_plan_rejected(self):

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        self.target.write_text(
            self.original + "# changed\n"
        )

        with self.assertRaises(RuntimeError):

            apply_plan(
                self.target,
                plan,
                scanner=sample_scanner,
            )

    def test_modified_plan_rejected(self):

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        modified = copy.deepcopy(plan)

        modified["proposed_manifest"] += (
            "unexpected-package==1.0.0\n"
        )

        with self.assertRaises(RuntimeError):

            apply_plan(
                self.target,
                modified,
                scanner=sample_scanner,
            )

    def test_fresh_candidate_findings_block_apply(self):

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        def new_scanner(target):

            packages = parse_manifest(
                Path(target).read_text()
            )

            version = packages[PACKAGE]["version"]

            if version == "2.2.0":

                return [
                    advisory(
                        "TEST-NEW",
                        ["2.3.0"],
                        version="2.2.0",
                    )
                ]

            return sample_scanner(target)

        with self.assertRaises(RemediationBlocked):

            apply_plan(
                self.target,
                plan,
                scanner=new_scanner,
            )

        self.assertEqual(
            self.target.read_text(),
            self.original,
        )

    def test_new_findings_identified(self):

        result = compare_findings(
            [advisory("TEST-001", ["2.1.0"])],
            [advisory("TEST-NEW", ["2.3.0"])],
        )

        self.assertEqual(
            len(result["resolved"]), 1
        )

        self.assertEqual(
            len(result["introduced"]), 1
        )

        self.assertEqual(
            len(result["remaining"]), 0
        )

    def test_clean_manifest_requires_no_changes(self):

        self.target.write_text(
            "example-package==2.2.0\n"
        )

        plan = create_plan(
            self.target,
            scanner=sample_scanner,
        )

        self.assertEqual(
            plan["status"], "no_changes"
        )


if __name__ == "__main__":
    unittest.main()
