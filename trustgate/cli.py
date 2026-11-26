import argparse
import json
import sys

from trustgate.scanners.dependency_scanner import (
    scan_dependencies,
)


def main():

    parser = argparse.ArgumentParser(
        description="TrustGate Security Platform"
    )

    parser.add_argument(
        "command",
        choices=["scan-dependencies"],
        help="Security operation to perform",
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Path to the target requirements file",
    )

    args = parser.parse_args()

    print("=" * 55)
    print("TrustGate - Software Supply Chain Security")
    print("=" * 55)

    print(f"[INFO] Operation: {args.command}")
    print(f"[INFO] Target: {args.target}")

    try:
        findings = scan_dependencies(args.target)
    except (RuntimeError, OSError, TypeError, KeyError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 2

    print(f"[INFO] Vulnerabilities detected: {len(findings)}")

    if findings:

        for finding in findings:

            print("-" * 55)
            print(f"Package: {finding['package']}")
            print(f"Version: {finding['installed_version']}")
            print(f"Vulnerability: {finding['vulnerability_id']}")

            print(
                "Fixed versions: "
                + ", ".join(finding["fix_versions"])
            )

        print("-" * 55)
        print("[BLOCKED] Security policy failed")

        return 1

    print("[PASSED] No known vulnerabilities detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
