import json
import tempfile
import unittest

from pathlib import Path

from trustgate.engine.artifact import (
    sha256_file,
    load_sbom,
    create_manifest,
    verify_content,
    VerificationError,
)


class TestArtifactEngine(unittest.TestCase):

    def setUp(self):

        self.workspace = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.workspace.cleanup
        )

        self.root = Path(self.workspace.name)

        self.artifact = self.root / "image.tar"
        self.sbom = self.root / "sbom.cdx.json"

        self.artifact.write_bytes(b"abc")

        self.sbom.write_text(
            json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "name": "example-package",
                        "version": "1.0.0",
                    }
                ],
            }),
            encoding="utf-8",
        )

        self.manifest = create_manifest(
            self.artifact,
            self.sbom,
        )

    def test_known_sha256_digest(self):

        expected = (
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad"
        )

        self.assertEqual(
            sha256_file(self.artifact),
            expected,
        )

    def test_valid_artifact_and_sbom(self):

        self.assertTrue(
            verify_content(
                self.manifest,
                self.artifact,
                self.sbom,
            )
        )

    def test_modified_artifact_rejected(self):

        self.artifact.write_bytes(
            b"modified content"
        )

        with self.assertRaises(VerificationError):

            verify_content(
                self.manifest,
                self.artifact,
                self.sbom,
            )

    def test_modified_sbom_rejected(self):

        with self.sbom.open("a") as handle:

            handle.write("\n")

        with self.assertRaises(VerificationError):

            verify_content(
                self.manifest,
                self.artifact,
                self.sbom,
            )

    def test_empty_sbom_rejected(self):

        self.sbom.write_text(
            json.dumps({
                "bomFormat": "CycloneDX",
                "components": [],
            }),
            encoding="utf-8",
        )

        with self.assertRaises(RuntimeError):

            load_sbom(self.sbom)

    def test_invalid_manifest_rejected(self):

        self.manifest["schema_version"] = "999"

        with self.assertRaises(VerificationError):

            verify_content(
                self.manifest,
                self.artifact,
                self.sbom,
            )


if __name__ == "__main__":
    unittest.main()
