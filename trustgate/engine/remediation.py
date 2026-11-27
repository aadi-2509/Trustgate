import hashlib
import os
import re
import stat
import tempfile

from datetime import datetime, timezone
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

from trustgate.scanners.dependency_scanner import (
    scan_dependencies,
)


PIN = re.compile(
    r"[ \t]*"
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"[ \t]*==[ \t]*"
    r"(?P<version>[A-Za-z0-9.!+_-]+)"
    r"[ \t]*(?:#.*)?"
)


class RemediationBlocked(RuntimeError):
    pass


def sha256_text(text):

    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


def read_manifest(path):

    path = Path(path)

    if path.is_symlink() or not path.is_file():

        raise RuntimeError(
            "Target must be a regular requirements file"
        )

    return path.read_bytes().decode("utf-8")


def parse_manifest(text):

    packages = {}

    for index, line in enumerate(
        text.splitlines(keepends=True)
    ):

        body = line.rstrip("\r\n")

        if not body.strip():
            continue

        if body.lstrip().startswith("#"):
            continue

        match = PIN.fullmatch(body)

        if match is None:

            raise RuntimeError(
                f"Unsupported dependency declaration "
                f"at line {index + 1}. "
                "Only package==version is supported."
            )

        name = canonicalize_name(
            match.group("name")
        )

        try:

            version = Version(
                match.group("version")
            )

        except InvalidVersion as error:

            raise RuntimeError(
                f"Invalid version at line {index + 1}"
            ) from error

        if name in packages:

            raise RuntimeError(
                f"Duplicate dependency: {name}"
            )

        packages[name] = {
            "name": match.group("name"),
            "version": str(version),
            "line": index,
            "start": match.start("version"),
            "end": match.end("version"),
        }

    if not packages:

        raise RuntimeError(
            "No pinned dependencies found"
        )

    return packages


def eligible_upgrade(
    current,
    proposed,
    allow_major=False,
):

    current = Version(str(current))
    proposed = Version(str(proposed))

    if proposed <= current:
        return False

    if (
        proposed.is_prerelease
        or proposed.is_devrelease
        or proposed.local is not None
    ):
        return False

    if proposed.epoch != current.epoch:
        return False

    if (
        not allow_major
        and proposed.major != current.major
    ):
        return False

    return True


def choose_candidate(
    current,
    findings,
    allow_major=False,
):

    minimum_fixes = []

    for finding in findings:

        fixes = finding.get("fix_versions", [])

        if not isinstance(fixes, list):

            raise RuntimeError(
                "Invalid advisory fix-version list"
            )

        eligible = []

        for value in fixes:

            try:
                version = Version(str(value))

            except InvalidVersion:
                continue

            if eligible_upgrade(
                current,
                version,
                allow_major,
            ):
                eligible.append(version)

        if not eligible:
            return None

        minimum_fixes.append(min(eligible))

    if not minimum_fixes:
        return None

    return str(max(minimum_fixes))


def render_manifest(text, updates):

    packages = parse_manifest(text)

    lines = text.splitlines(keepends=True)

    for name, version in updates.items():

        if name not in packages:

            raise RuntimeError(
                f"Unknown dependency: {name}"
            )

        item = packages[name]

        index = item["line"]

        line = lines[index]

        lines[index] = (
            line[:item["start"]]
            + version
            + line[item["end"]:]
        )

    return "".join(lines)


def audit_manifest(
    text,
    scanner=scan_dependencies,
):

    packages = parse_manifest(text)

    with tempfile.TemporaryDirectory(
        prefix="trustgate-remediation-"
    ) as workspace:

        target = (
            Path(workspace) / "requirements.txt"
        )

        # Send only validated, pinned requirements
        # to the dependency scanner.

        target.write_text(
            "".join(
                f"{item['name']}=={item['version']}\n"
                for item in packages.values()
            ),
            encoding="utf-8",
        )

        findings = scanner(str(target))

    if not isinstance(findings, list):

        raise RuntimeError(
            "Dependency scanner returned invalid findings"
        )

    normalized = {}

    for item in findings:

        if not isinstance(item, dict):

            raise RuntimeError(
                "Invalid dependency finding"
            )

        name = canonicalize_name(
            str(item.get("package") or "")
        )

        if name not in packages:

            raise RuntimeError(
                "Finding does not match a pinned package"
            )

        installed = (
            item.get("installed_version")
            or item.get("version")
        )

        if installed is None:

            raise RuntimeError(
                "Finding is missing installed version"
            )

        if Version(str(installed)) != Version(
            packages[name]["version"]
        ):

            raise RuntimeError(
                "Finding version conflicts with manifest"
            )

        identifier = (
            item.get("vulnerability_id")
            or item.get("identifier")
            or item.get("id")
        )

        if not isinstance(identifier, str) or not identifier:

            raise RuntimeError(
                "Finding has no vulnerability identifier"
            )

        fixes = item.get("fix_versions", [])

        if (
            not isinstance(fixes, list)
            or not all(isinstance(x, str) for x in fixes)
        ):

            raise RuntimeError(
                "Invalid fixed-version information"
            )

        key = (
            name,
            packages[name]["version"],
            identifier,
        )

        previous = normalized.get(key)

        if previous:

            previous["fix_versions"] = sorted(
                set(previous["fix_versions"]) | set(fixes)
            )

        else:

            normalized[key] = {
                "package": name,
                "installed_version": packages[
                    name
                ]["version"],
                "vulnerability_id": identifier,
                "fix_versions": sorted(set(fixes)),
            }

    return list(normalized.values())


def finding_keys(findings):

    return {
        (
            item["package"],
            item["vulnerability_id"],
        )
        for item in findings
    }


def compare_findings(before, after):

    old = finding_keys(before)
    new = finding_keys(after)

    def describe(keys):

        return [
            {
                "package": package,
                "vulnerability_id": identifier,
            }
            for package, identifier in sorted(keys)
        ]

    return {
        "before": len(old),
        "after": len(new),
        "resolved": describe(old - new),
        "remaining": describe(old & new),
        "introduced": describe(new - old),
    }


def create_plan(
    target,
    allow_major=False,
    scanner=scan_dependencies,
):

    target = Path(target)

    original = read_manifest(target)

    packages = parse_manifest(original)

    before = audit_manifest(
        original,
        scanner,
    )

    grouped = {}

    for finding in before:

        grouped.setdefault(
            finding["package"], []
        ).append(finding)

    updates = {}
    changes = []
    manual = []

    for name, findings in sorted(grouped.items()):

        current = packages[name]["version"]

        candidate = choose_candidate(
            current,
            findings,
            allow_major,
        )

        identifiers = sorted({
            item["vulnerability_id"]
            for item in findings
        })

        if candidate is None:

            manual.append({
                "package": name,
                "current_version": current,
                "vulnerabilities": identifiers,
                "reason": (
                    "No eligible fixed version "
                    "for every reported advisory"
                ),
            })

            continue

        updates[name] = candidate

        changes.append({
            "package": name,
            "from_version": current,
            "to_version": candidate,
            "vulnerabilities": identifiers,
        })

    proposed = render_manifest(
        original,
        updates,
    )

    after = (
        audit_manifest(proposed, scanner)
        if updates else before
    )

    comparison = compare_findings(
        before,
        after,
    )

    if not before:

        status = "no_changes"

    elif manual or after or not changes:

        status = "blocked"

    else:

        status = "ready"

    return {
        "schema_version": "1.0",
        "platform": "TrustGate",
        "operation": "remediation-plan",
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "target": str(target.resolve()),
        "status": status,
        "allow_major": allow_major,
        "original_sha256": sha256_text(original),
        "proposed_sha256": sha256_text(proposed),
        "changes": changes,
        "manual_remediation": manual,
        "comparison": comparison,
        "proposed_manifest": proposed,
    }


def validate_plan(target, plan, original):

    if not isinstance(plan, dict):

        raise RuntimeError("Invalid remediation plan")

    if (
        plan.get("schema_version") != "1.0"
        or plan.get("platform") != "TrustGate"
        or plan.get("operation") != "remediation-plan"
    ):

        raise RuntimeError(
            "Unsupported remediation plan"
        )

    if plan.get("status") != "ready":

        raise RemediationBlocked(
            "Only a ready remediation plan may be applied"
        )

    if plan.get("target") != str(target.resolve()):

        raise RuntimeError(
            "Plan belongs to a different manifest"
        )

    if sha256_text(original) != plan.get(
        "original_sha256"
    ):

        raise RuntimeError(
            "Original manifest changed. "
            "Generate a new remediation plan."
        )

    proposed = plan.get("proposed_manifest")

    if not isinstance(proposed, str):

        raise RuntimeError(
            "Proposed manifest is missing"
        )

    if sha256_text(proposed) != plan.get(
        "proposed_sha256"
    ):

        raise RuntimeError(
            "Proposed manifest integrity mismatch"
        )

    old = parse_manifest(original)
    new = parse_manifest(proposed)

    if set(old) != set(new):

        raise RuntimeError(
            "Plan adds or removes dependencies"
        )

    allow_major = plan.get("allow_major")

    if type(allow_major) is not bool:

        raise RuntimeError(
            "Invalid major-upgrade setting"
        )

    changes = {}

    for name in old:

        current = old[name]["version"]
        candidate = new[name]["version"]

        if Version(current) == Version(candidate):
            continue

        if not eligible_upgrade(
            current,
            candidate,
            allow_major,
        ):

            raise RuntimeError(
                f"Ineligible upgrade: {name}"
            )

        changes[name] = candidate

    if not changes:

        raise RuntimeError(
            "Plan contains no dependency upgrades"
        )

    if render_manifest(
        original,
        changes,
    ) != proposed:

        raise RuntimeError(
            "Plan modifies content outside version pins"
        )

    return proposed, changes


def atomic_replace(target, content):

    mode = stat.S_IMODE(
        target.stat().st_mode
    )

    temporary = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".trustgate-remediation-",
            dir=target.parent,
            delete=False,
        ) as handle:

            temporary = Path(handle.name)

            handle.write(content.encode("utf-8"))

            handle.flush()
            os.fsync(handle.fileno())

        temporary.chmod(mode)

        os.replace(temporary, target)

    finally:

        if temporary is not None:

            temporary.unlink(missing_ok=True)


def apply_plan(
    target,
    plan,
    scanner=scan_dependencies,
):

    target = Path(target)

    original = read_manifest(target)

    proposed, changes = validate_plan(
        target,
        plan,
        original,
    )

    # Never trust an old candidate scan.
    # Audit again immediately before applying.

    before = audit_manifest(
        original,
        scanner,
    )

    affected = {
        item["package"]
        for item in before
    }

    if not set(changes).issubset(affected):

        raise RemediationBlocked(
            "Plan changes packages that are not "
            "currently reported as vulnerable"
        )

    after = audit_manifest(
        proposed,
        scanner,
    )

    if after:

        raise RemediationBlocked(
            "Fresh candidate scan still contains findings. "
            "No changes applied."
        )

    if read_manifest(target) != original:

        raise RuntimeError(
            "Manifest changed during remediation"
        )

    atomic_replace(target, proposed)

    return {
        "platform": "TrustGate",
        "operation": "remediation-apply",
        "status": "applied",
        "applied_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "target": str(target.resolve()),
        "updated_packages": changes,
        "original_sha256": sha256_text(original),
        "applied_sha256": sha256_text(proposed),
        "comparison": compare_findings(before, after),
    }
