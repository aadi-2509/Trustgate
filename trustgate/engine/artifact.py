import hashlib
import json
import shutil
import subprocess
import tempfile

from datetime import datetime, timezone
from pathlib import Path


class VerificationError(RuntimeError):
    pass


def sha256_file(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:

        for chunk in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):
            digest.update(chunk)

    return digest.hexdigest()


def file_record(path):

    path = Path(path)

    if not path.is_file():
        raise RuntimeError(f"File not found: {path}")

    return {
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def load_sbom(path):

    data = json.loads(
        Path(path).read_text(encoding="utf-8")
    )

    if not isinstance(data, dict):
        raise RuntimeError("Invalid SBOM document")

    if data.get("bomFormat") != "CycloneDX":
        raise RuntimeError("Expected CycloneDX SBOM")

    components = data.get("components")

    if not isinstance(components, list):
        raise RuntimeError("Invalid SBOM component list")

    if not components:
        raise RuntimeError(
            "SBOM has no discovered components"
        )

    if not all(
        isinstance(item, dict)
        and item.get("name")
        for item in components
    ):
        raise RuntimeError("Invalid SBOM component")

    return data


def run_tool(name, arguments, timeout=600):

    executable = shutil.which(name)

    if not executable:
        raise RuntimeError(
            f"Required tool unavailable: {name}"
        )

    result = subprocess.run(
        [executable, *arguments],
        timeout=timeout,
    )

    if result.returncode != 0:

        raise RuntimeError(
            f"{name} failed with exit code "
            f"{result.returncode}"
        )


def generate_sbom(artifact, output):

    artifact = Path(artifact).resolve()
    output = Path(output).resolve()

    if not artifact.is_file():
        raise RuntimeError("Container archive not found")

    if artifact == output:
        raise RuntimeError(
            "SBOM output cannot overwrite the artifact"
        )

    if output.exists():
        raise RuntimeError(
            "SBOM output already exists"
        )

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    run_tool(
        "syft",
        [
            "scan",
            f"docker-archive:{artifact}",
            "-o",
            f"cyclonedx-json={output}",
        ],
    )

    return load_sbom(output)


def create_manifest(artifact, sbom):

    inventory = load_sbom(sbom)

    return {
        "schema_version": "1.0",
        "platform": "TrustGate",
        "purpose": "artifact-integrity",
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "artifact": file_record(artifact),
        "sbom": {
            **file_record(sbom),
            "format": "CycloneDX",
            "spec_version": inventory.get(
                "specVersion"
            ),
            "component_count": len(
                inventory["components"]
            ),
        },
    }


def create_bundle(artifact, output, key):

    artifact = Path(artifact).resolve()
    output = Path(output).resolve()
    key = Path(key).resolve()

    if not artifact.is_file():
        raise RuntimeError("Container archive not found")

    if not key.is_file():
        raise RuntimeError("Private signing key not found")

    if output.exists():
        raise RuntimeError(
            "Bundle output already exists. "
            "Choose a new output directory."
        )

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    initial = file_record(artifact)

    with tempfile.TemporaryDirectory(
        prefix=".trustgate-bundle-",
        dir=output.parent,
    ) as workspace:

        bundle = Path(workspace) / "bundle"
        bundle.mkdir()

        sbom = bundle / "sbom.cdx.json"
        manifest = bundle / "manifest.json"
        signature = bundle / "manifest.sig"

        print("[START] Software inventory generation")

        generate_sbom(artifact, sbom)

        evidence = create_manifest(
            artifact,
            sbom,
        )

        if evidence["artifact"] != initial:
            raise RuntimeError(
                "Artifact changed during SBOM generation"
            )

        manifest.write_text(
            json.dumps(
                evidence,
                indent=2,
                sort_keys=True,
            ) + "\n",
            encoding="utf-8",
        )

        print("[START] Cryptographic manifest signing")

        run_tool(
            "cosign",
            [
                "sign-blob",
                "--key", str(key),
                "--tlog-upload=false",
                "--output-signature", str(signature),
                str(manifest),
            ],
            timeout=300,
        )

        if (
            not signature.is_file()
            or signature.stat().st_size == 0
        ):
            raise RuntimeError(
                "Cosign did not produce a signature"
            )

        verify_content(
            evidence,
            artifact,
            sbom,
        )

        bundle.rename(output)

    return evidence


def verify_file_record(path, expected, label):

    if not isinstance(expected, dict):
        raise VerificationError(
            f"Invalid signed {label} record"
        )

    current = file_record(path)

    if current["sha256"] != expected.get("sha256"):
        raise VerificationError(
            f"{label} SHA-256 mismatch"
        )

    if current["size_bytes"] != expected.get(
        "size_bytes"
    ):
        raise VerificationError(
            f"{label} file size mismatch"
        )


def verify_content(manifest, artifact, sbom):

    if not isinstance(manifest, dict):
        raise VerificationError("Invalid manifest")

    if (
        manifest.get("schema_version") != "1.0"
        or manifest.get("platform") != "TrustGate"
        or manifest.get("purpose") != "artifact-integrity"
    ):
        raise VerificationError(
            "Unsupported release manifest"
        )

    verify_file_record(
        artifact,
        manifest.get("artifact"),
        "Container artifact",
    )

    verify_file_record(
        sbom,
        manifest.get("sbom"),
        "SBOM",
    )

    inventory = load_sbom(sbom)
    record = manifest["sbom"]

    if record.get("format") != "CycloneDX":
        raise VerificationError("Invalid signed SBOM format")

    if record.get("spec_version") != inventory.get(
        "specVersion"
    ):
        raise VerificationError(
            "SBOM specification mismatch"
        )

    if record.get("component_count") != len(
        inventory["components"]
    ):
        raise VerificationError(
            "SBOM component count mismatch"
        )

    return True


def verify_bundle(artifact, bundle, public_key):

    artifact = Path(artifact).resolve()
    bundle = Path(bundle).resolve()
    public_key = Path(public_key).resolve()

    manifest_path = bundle / "manifest.json"
    signature = bundle / "manifest.sig"
    sbom = bundle / "sbom.cdx.json"

    for path in (
        artifact,
        manifest_path,
        signature,
        sbom,
        public_key,
    ):

        if not path.is_file():
            raise VerificationError(
                f"Required verification input missing: {path}"
            )

    executable = shutil.which("cosign")

    if not executable:
        raise RuntimeError("Cosign is unavailable")

    with tempfile.TemporaryDirectory(
        prefix="trustgate-verification-"
    ) as workspace:

        signed_manifest = (
            Path(workspace) / "manifest.json"
        )

        signed_manifest.write_bytes(
            manifest_path.read_bytes()
        )

        result = subprocess.run(
            [
                executable,
                "verify-blob",
                "--key", str(public_key),
                "--signature", str(signature),
                "--insecure-ignore-tlog=true",
                str(signed_manifest),
            ],
            timeout=120,
        )

        if result.returncode != 0:
            raise VerificationError(
                "Cosign signature verification unsuccessful"
            )

        manifest = json.loads(
            signed_manifest.read_text(
                encoding="utf-8"
            )
        )

        verify_content(
            manifest,
            artifact,
            sbom,
        )

    return {
        "platform": "TrustGate",
        "operation": "artifact-verify",
        "status": "verified",
        "verified_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "artifact_sha256": manifest[
            "artifact"
        ]["sha256"],
        "sbom_sha256": manifest["sbom"]["sha256"],
        "component_count": manifest[
            "sbom"
        ]["component_count"],
    }
