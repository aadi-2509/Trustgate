import json
import sys
from pathlib import Path


def load_report(path):

    report = json.loads(
        Path(path).read_text()
    )

    if report.get("status") not in (
        "passed", "blocked"
    ):
        raise RuntimeError(
            f"Scan was unsuccessful: {path}"
        )

    return report


def main():

    if len(sys.argv) != 3:

        print(
            "Usage: compare_container_scans.py "
            "<before.json> <after.json>"
        )

        return 2

    before = load_report(sys.argv[1])
    after = load_report(sys.argv[2])

    old_count = before["total_findings"]
    new_count = after["total_findings"]

    print("=" * 60)
    print("TRUSTGATE CONTAINER REMEDIATION COMPARISON")
    print("=" * 60)

    print(f"{'Severity':12}{'Before':>10}{'After':>10}")
    print("-" * 32)

    for severity in [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "UNKNOWN",
    ]:

        old = before.get(
            "severity_summary", {}
        ).get(severity, 0)

        new = after.get(
            "severity_summary", {}
        ).get(severity, 0)

        print(
            f"{severity:12}{old:>10}{new:>10}"
        )

    print("-" * 32)

    print(
        f"{'TOTAL':12}"
        f"{old_count:>10}"
        f"{new_count:>10}"
    )

    if old_count > 0:

        reduction = (
            (old_count - new_count)
            / old_count * 100
        )

        print(
            f"\nNet change in finding count: "
            f"{reduction:.2f}% reduction"
        )

    print(
        "\nUpdated image status:",
        after.get("status"),
    )

    print("=" * 60)

    return 0


if __name__ == "__main__":

    try:
        sys.exit(main())

    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
    ) as error:

        print(f"[ERROR] {error}")

        sys.exit(2)
