import hashlib
import json

from collections import Counter
from pathlib import Path


SEVERITIES = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNKNOWN",
)

CATEGORIES = {
    "dependency",
    "secret",
    "sast",
    "container",
    "iac",
}


def normalize_file_path(value, root):

    root = Path(root).resolve()
    path = Path(str(value))

    if path.is_absolute():

        try:
            relative = path.relative_to(root)

            if (root / relative).is_file():
                return relative.as_posix()

        except ValueError:
            pass

    relative = str(value).lstrip("/")

    if ".." not in Path(relative).parts:

        if (root / relative).is_file():
            return Path(relative).as_posix()

    parts = path.parts

    for index in range(len(parts) - 1):

        if (
            parts[index] == root.parent.name
            and parts[index + 1] == root.name
        ):

            remaining = Path(*parts[index + 2:])

            if (
                ".." not in remaining.parts
                and (root / remaining).is_file()
            ):
                return remaining.as_posix()

    raise RuntimeError(
        "Unable to map scanner finding to repository file"
    )


def normalize_finding(raw, scan_target, source_root=None):

    if not isinstance(raw, dict):
        raise RuntimeError("Invalid finding record")

    finding = dict(raw)

    category = finding.get("category")
    scanner = finding.get("scanner")

    if category not in CATEGORIES or not scanner:
        raise RuntimeError(
            "Finding is missing a supported category or scanner"
        )

    identifier = (
        finding.get("vulnerability_id")
        or finding.get("rule_id")
    )

    if not isinstance(identifier, str) or not identifier:
        raise RuntimeError(
            "Finding has no valid security identifier"
        )

    severity = str(
        finding.get("severity") or "UNKNOWN"
    ).upper()

    if severity not in SEVERITIES:
        severity = "UNKNOWN"

    finding["severity"] = severity
    finding["identifier"] = identifier
    finding["scan_target"] = scan_target

    if finding.get("file") and source_root is not None:

        finding["file"] = normalize_file_path(
            finding["file"],
            source_root,
        )

    for sensitive_field in (
        "secret",
        "Secret",
        "match",
        "Match",
        "code_block",
        "lines",
    ):
        finding.pop(sensitive_field, None)

    return finding


def fingerprint(finding, occurrence=0):

    identity = [
        finding.get("scanner"),
        finding.get("category"),
        finding.get("scan_target"),
        finding.get("identifier"),
        finding.get("package", "").lower(),
        finding.get("installed_version"),
        finding.get("package_type"),
        finding.get("target"),
        finding.get("resource"),
        finding.get("file"),
        finding.get("start_line"),
        finding.get("end_line"),
        occurrence,
    ]

    encoded = json.dumps(
        identity,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def finalize_findings(findings):

    output = []
    seen = set()
    occurrences = Counter()

    for raw in findings:

        finding = dict(raw)
        base_id = fingerprint(finding)

        if finding["category"] in ("secret", "sast"):

            occurrence = occurrences[base_id]
            occurrences[base_id] += 1

            finding_id = fingerprint(
                finding,
                occurrence,
            )

        else:

            finding_id = base_id

            if finding_id in seen:
                continue

        seen.add(finding_id)

        finding["finding_id"] = finding_id

        output.append(finding)

    priority = {
        severity: index
        for index, severity in enumerate(SEVERITIES)
    }

    output.sort(
        key=lambda item: (
            priority[item["severity"]],
            item["category"],
            item["identifier"],
            item["finding_id"],
        )
    )

    return output


def summarize_findings(findings):

    severity_counts = Counter(
        item.get("severity", "UNKNOWN")
        for item in findings
    )

    category_counts = Counter(
        item.get("category", "unknown")
        for item in findings
    )

    return {
        "severity": {
            severity: severity_counts.get(severity, 0)
            for severity in SEVERITIES
        },
        "category": dict(category_counts),
    }
