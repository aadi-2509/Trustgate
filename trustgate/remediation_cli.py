import argparse
import json
import sys

from pathlib import Path

from trustgate.engine.remediation import (
    create_plan,
    apply_plan,
    RemediationBlocked,
)


def display_plan(plan):

    print("=" * 65)
    print("TRUSTGATE AUTOMATED REMEDIATION PLAN")
    print("=" * 65)

    print("Target:", plan["target"])
    print("Status:", plan["status"].upper())

    print("\nPROPOSED DEPENDENCY UPDATES")
    print("-" * 65)

    for item in plan["changes"]:

        print(
            f"{item['package']:20} "
            f"{item['from_version']:12} -> "
            f"{item['to_version']}"
        )

        for identifier in item["vulnerabilities"]:
            print("  Advisory:", identifier)

    if not plan["changes"]:
        print("No eligible dependency updates")

    print("\nREMEDIATION COMPARISON")
    print("-" * 65)

    comparison = plan["comparison"]

    print("Original findings:", comparison["before"])
    print("Candidate findings:", comparison["after"])
    print("Resolved:", len(comparison["resolved"]))
    print("Remaining:", len(comparison["remaining"]))
    print("Introduced:", len(comparison["introduced"]))

    if plan["manual_remediation"]:

        print("\nMANUAL REMEDIATION REQUIRED")
        print("-" * 65)

        for item in plan["manual_remediation"]:

            print(
                item["package"],
                item["current_version"],
                item["reason"],
            )

    print("\n" + "=" * 65)

    if plan["status"] == "ready":

        print(
            "[READY] Candidate scan is clean. "
            "Explicit approval required."
        )

    elif plan["status"] == "no_changes":

        print(
            "[CLEAN] No dependency vulnerabilities detected"
        )

    else:

        print(
            "[BLOCKED] Automatic remediation "
            "cannot safely proceed"
        )

    print("=" * 65)


def main(argv=None):

    parser = argparse.ArgumentParser(
        prog="trustgate remediate",
        description="Controlled dependency remediation",
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    plan = commands.add_parser(
        "plan",
        help="Generate a dependency remediation plan",
    )

    plan.add_argument("--target", required=True)
    plan.add_argument("--output", required=True)

    plan.add_argument(
        "--allow-major",
        action="store_true",
        help="Permit major-version upgrades",
    )

    apply = commands.add_parser(
        "apply",
        help="Apply an approved remediation plan",
    )

    apply.add_argument("--target", required=True)
    apply.add_argument("--plan", required=True)

    apply.add_argument(
        "--approve",
        action="store_true",
        help="Explicitly approve the proposed changes",
    )

    args = parser.parse_args(argv)

    try:

        if args.command == "plan":

            output = Path(args.output)

            if output.exists() or output.is_symlink():

                raise RuntimeError(
                    "Plan output already exists. "
                    "Choose a new output file."
                )

            result = create_plan(
                args.target,
                allow_major=args.allow_major,
            )

            output.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            with output.open(
                "x", encoding="utf-8"
            ) as handle:

                json.dump(
                    result,
                    handle,
                    indent=2,
                    allow_nan=False,
                )

                handle.write("\n")

            display_plan(result)

            print("Plan saved:", output)

            return (
                1 if result["status"] == "blocked"
                else 0
            )

        if not args.approve:

            raise RemediationBlocked(
                "Explicit --approve is required"
            )

        from trustgate.policy_cli import load_json

        result = apply_plan(
            args.target,
            load_json(args.plan),
        )

        print(json.dumps(result, indent=2))

        print(
            "[APPLIED] Verified dependency upgrades applied",
            file=sys.stderr,
        )

        return 0

    except RemediationBlocked as error:

        print(
            f"[BLOCKED] {error}",
            file=sys.stderr,
        )

        return 1

    except Exception as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr,
        )

        return 2


if __name__ == "__main__":
    sys.exit(main())
